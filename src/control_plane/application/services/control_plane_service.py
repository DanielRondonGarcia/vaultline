import copy
import hashlib
import hmac
import json
import logging
import math
import os
import posixpath
import re
import smtplib
import ssl
import threading
import time
import urllib.request
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from src.control_plane.application.ports.ports import (
    CacheRepository,
    IndexRepository,
    InventoryRepository,
    JobRepository,
    NotificationChannelRepository,
    RetentionPolicyRepository,
    SecretRepository,
    SettingsRepository,
    SnapshotRepository,
    StorageProfileRepository,
    TargetStatsRepository,
    TargetRepository,
    WorkerRepository,
    WorkerScheduleClaimRepository,
)
from src.control_plane.application.services.job_event_broker import JobEventBroker
from src.control_plane.domain.models import (
    BackupTargetRecord,
    InventorySnapshot,
    JobLogPruneConflict,
    JobRecord,
    JobStatus,
    NotificationChannelRecord,
    RetentionPolicyRecord,
    SecretRecord,
    SettingsRecord,
    SnapshotReadRequest,
    SnapshotRecord,
    StorageProfileRecord,
    TargetStatsRecord,
    UNCONFIRMED_OUTCOME_LOG,
    UNCONFIRMED_OUTCOME_RECOVERY,
    WorkerRecord,
    WorkerScheduleClaimRecord,
    WorkerStatus,
    effective_job_log_quota_enabled,
    utcnow,
)
from src.control_plane.application.services.backup_audit_report import build_backup_audit_report, parse_audit_period
from src.restic_retention import apply_target_retention_policy, build_restic_forget_command
from src.native_file_filter import (
    NATIVE_FILE_FILTER_COMMAND_MARKER,
    NATIVE_FILE_REGEX_ENV,
)

logger = logging.getLogger(__name__)

# T3 S4: clear, fixed prune semantics shipped with every prune public state;
# no historical counts are fabricated and nothing is scanned synchronously.
JOB_LOG_PRUNE_SEMANTICS = (
    "Removes the stored log bodies of jobs finished before or on the selected "
    "date (UTC); jobs, result summaries, snapshots and backups are kept. The "
    "removal is irreversible and freed disk space is only reclaimed as the "
    "SQLite file is rewritten (no automatic VACUUM)."
)

# T2 S3 PATCH sentinel: omitted Global Settings keys keep the stored value,
# while an explicit JSON null for the nullable job-log quota disables it.
SETTINGS_UNSET = object()
_TARGET_FIELD_UNSET = object()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


class WorkerDeletionConflict(ValueError):
    """Raised when deleting a worker would orphan active work."""


# Distinguishes an omitted `recipients` argument (send to the configured
# recipients, legacy behavior) from an explicit list (send exactly to those,
# validated first) on the SMTP test path. JSON null must not collapse into the
# omitted case.
SMTP_TEST_RECIPIENTS_OMITTED = object()


# Worker schedule ownership (worker autonomous scheduling): the same
# environment settings the SchedulerService uses; declared locally because a
# module-level import of scheduler_service would be circular.
SCHEDULER_TIMEZONE_ENV = "CONTROL_PLANE_TIMEZONE"
DEFAULT_WORKER_SCHEDULE_TIMEZONE = "America/Bogota"
# Journal-format version the worker schedule journal normalizes (1).
WORKER_SCHEDULE_STATE_VERSION = 1
# The worker journal accepts at most 32 entries; remaining scheduled targets
# are still claimed (no double scheduling) with an explicit error recorded.
MAX_SCHEDULE_STATE_ENTRIES = 32
# The worker journal caps one encoded entry at 256 KiB; stay below it.
MAX_SCHEDULE_ENTRY_BYTES = 192 * 1024
# Each offline result is one bounded record; the worker outbox already
# trims to 192 KiB, so anything larger is a protocol violation.
MAX_OFFLINE_RESULT_BYTES = 192 * 1024
MAX_WORKER_SCHEDULE_ERROR_TEXT = 512
OFFLINE_RESULT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$")
OFFLINE_SCHEDULE_TRIGGER = "offline_schedule"


class ControlPlaneService:
    SUPPORTED_SECRET_TYPES = {"generic", "env", "file"}
    SUPPORTED_RUNTIME_TYPES = frozenset({"docker", "kubernetes", "native"})
    KUBERNETES_NAME_PATTERN = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
    STABLE_VOLUME_PART_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    STABLE_VOLUME_KEY_PATTERN = re.compile(
        r"^compose:[A-Za-z0-9][A-Za-z0-9_.-]*:[A-Za-z0-9][A-Za-z0-9_.-]*$"
    )
    GENERATED_VOLUME_NAME_PATTERN = re.compile(r"^[0-9a-f]{32,64}$", re.IGNORECASE)
    KUBERNETES_CREDENTIAL_KEY_NAMES = frozenset(
        {
            "bearer_token",
            "cluster_credentials",
            "cluster_token",
            "kube_config",
            "kubeconfig",
            "kubernetes_bearer_token",
            "kubernetes_credentials",
            "kubernetes_token",
        }
    )
    DEFAULT_WORKER_OFFLINE_AFTER_SECONDS = 90.0
    MIN_WORKER_OFFLINE_AFTER_SECONDS = 1.0
    MAX_WORKER_OFFLINE_AFTER_SECONDS = 3600.0
    JOB_LEASE_DURATION_SECONDS = 300
    LEASE_DIAGNOSTIC_CODE = "worker_lease_expired"
    # S7: deadline after which an unconfirmed outcome is recorded as unknown.
    JOB_UNCONFIRMED_AFTER_SECONDS = 24 * 3600
    CONFIRMATION_DEADLINE_KEY = "confirmation_deadline_at"
    LEASE_DIAGNOSTIC_CATEGORY = "worker_interrupted"
    LEASE_DIAGNOSTIC_MESSAGE = (
        "Control Plane observed that the worker lease expired before a terminal result arrived; "
        "the worker or runtime cause is unknown."
    )
    LEASE_CONTEXT_OUTCOMES = frozenset({"renewed", "failed", "unknown"})
    LEASE_CONTEXT_ERROR_CATEGORIES = frozenset(
        {"connectivity", "control_plane_rejection", "control_plane_unavailable", "unknown"}
    )
    LEASE_CONTEXT_STATUS_CATEGORIES = frozenset({"1xx", "2xx", "3xx", "4xx", "5xx", "unknown"})
    LEASE_CONTEXT_WORKER_STATUSES = frozenset(
        {WorkerStatus.PENDING, WorkerStatus.ONLINE, WorkerStatus.OFFLINE, WorkerStatus.DISABLED, "missing"}
    )
    MAX_LEASE_CONTEXT_TEXT = 256
    MAX_LEASE_CONTEXT_TYPE = 96
    MAX_SNAPSHOT_ENTRIES = 10_000
    MAX_PROGRESS_LOG_LINES = 100
    MAX_PROGRESS_LOG_CHARS = 64 * 1024
    MAX_JOB_LOG_LINES = 1000
    MAX_JOB_LOG_CHARS = 512 * 1024
    MAX_LOG_TIMESTAMP_CHARS = 64
    LOG_TIMESTAMP_PATTERN = re.compile(
        r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
    )
    MAX_REPOSITORY_DISPLAY_LENGTH = 256
    MAX_PATH_STORAGE_LENGTH = 4096
    MAX_FILESYSTEM_PATHS = 256
    MAX_FILESYSTEM_PATH_LENGTH = 4096
    MAX_PUBLIC_SUMMARY_ITEMS = 200
    MAX_REQUEST_ID_LENGTH = 128
    MAX_SEARCH_QUERY_LENGTH = 256
    MAX_SNAPSHOT_LISTING_DIAGNOSTIC_COUNT = MAX_SNAPSHOT_ENTRIES + 1
    MAX_SNAPSHOT_LISTING_OUTPUT_BYTES = 16 * 1024 * 1024
    DEFAULT_RESTORE_RUNTIME_TIMEOUT_SECONDS = 6 * 60 * 60
    MAX_RUNTIME_TIMEOUT_SECONDS = 24 * 60 * 60
    MAX_RESTORE_READ_ONLY_PATHS = 256
    MAX_RESTORE_READ_ONLY_PATH_LENGTH = 4096
    MAX_RESTORE_READ_ONLY_PATHS_BYTES = 16 * 1024
    LIVE_REVISION_SCHEMA_VERSION = 1
    SNAPSHOT_ID_PATTERN = re.compile(r"^[0-9a-f]{8,64}$", re.IGNORECASE)
    REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    SNAPSHOT_LISTING_MODES = frozenset({"tree", "ls", "direct"})
    SNAPSHOT_LISTING_ERROR_CODES = frozenset(
        {
            "output_limit",
            "entry_limit",
            "timeout",
            "malformed_tree",
            "path_failure",
            "runtime_failure",
            "repository",
            "authentication",
        }
    )
    SNAPSHOT_ABOUT_STAT_FIELDS = frozenset({"total_size", "total_file_count", "snapshots_count"})
    MAX_SNAPSHOT_ABOUT_STAT = (1 << 63) - 1
    TARGET_STATS_MODES = ("raw-data", "blobs-per-file")
    MAX_TARGET_STATS_FIELDS = 64
    MAX_TARGET_STATS_VALUE = (1 << 63) - 1
    TARGET_STATS_FIELD_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
    SNAPSHOT_READ_COMMANDS = {
        "browse": "snapshot.ls",
        "search": "snapshot.search",
        "find": "snapshot.search",
        "dump": "snapshot.dump",
    }
    CACHE_INVALIDATING_COMMANDS = frozenset(
        {"backup.run", "retention.run", "forget", "prune", "restore.run", "restore.write", "write"}
    )
    CATALOG_MUTATING_COMMANDS = frozenset({"backup.run", "retention.run", "forget", "prune"})
    SCHEDULED_BACKUP_TRIGGERS = frozenset({"schedule", "scheduled"})
    PROGRESS_FIELDS = frozenset(
        {
            "percent_done",
            "files_done",
            "total_files",
            "bytes_done",
            "total_bytes",
            "current_file",
            "phase",
        }
    )

    def __init__(
        self,
        worker_repository: WorkerRepository,
        inventory_repository: InventoryRepository,
        target_repository: TargetRepository,
        job_repository: JobRepository,
        storage_profile_repository: StorageProfileRepository,
        secret_repository: SecretRepository,
        snapshot_repository: SnapshotRepository,
        retention_policy_repository: RetentionPolicyRepository,
        target_stats_repository: TargetStatsRepository,
        secret_codec,
        settings_repository: Optional[SettingsRepository] = None,
        cache_repository: Optional[CacheRepository] = None,
        index_repository: Optional[IndexRepository] = None,
        job_event_broker: Optional[JobEventBroker] = None,
        notification_channel_repository: Optional[NotificationChannelRepository] = None,
        worker_schedule_claim_repository: Optional[WorkerScheduleClaimRepository] = None,
    ):
        self.worker_repository = worker_repository
        self.inventory_repository = inventory_repository
        self.target_repository = target_repository
        self.job_repository = job_repository
        self.storage_profile_repository = storage_profile_repository
        self.secret_repository = secret_repository
        self.snapshot_repository = snapshot_repository
        self.retention_policy_repository = retention_policy_repository
        self.target_stats_repository = target_stats_repository
        self.secret_codec = secret_codec
        self.settings_repository = settings_repository
        self.cache_repository = cache_repository
        self.index_repository = index_repository
        self.job_event_broker = job_event_broker or JobEventBroker()
        self.notification_channel_repository = notification_channel_repository
        self.worker_schedule_claim_repository = worker_schedule_claim_repository
        self._schedule_claim_lock = threading.RLock()
        self.worker_auth = None

    def register_worker(
        self,
        name: str,
        host_name: str,
        version: str = "dev",
        labels: Optional[Dict[str, str]] = None,
        worker_id: Optional[str] = None,
    ) -> WorkerRecord:
        existing = self.worker_repository.get(worker_id) if worker_id else self.worker_repository.find_by_name(name)
        if existing:
            existing.host_name = host_name
            existing.version = version
            existing.labels = labels or existing.labels or {}
            if existing.status != WorkerStatus.DISABLED:
                existing.status = WorkerStatus.PENDING
            existing.updated_at = utcnow()
            return self.worker_repository.save(existing)
        worker = WorkerRecord(
            name=name,
            host_name=host_name,
            version=version,
            labels=labels or {},
            id=worker_id or str(uuid4()),
            status=WorkerStatus.PENDING,
        )
        return self.worker_repository.save(worker)

    def create_worker_enrollment(
        self,
        worker_id: str,
        secret: str,
        ttl_minutes: int = 30,
    ) -> Dict[str, Any]:
        worker = self.worker_repository.get(worker_id)
        if worker is None:
            raise ValueError(f"worker not found: {worker_id}")
        worker_auth = getattr(self, "worker_auth", None)
        if worker_auth is None:
            raise ValueError("worker authentication is not configured")
        enrollment = worker_auth.create_enrollment(
            name=worker.name,
            host_name=worker.host_name,
            labels=dict(worker.labels or {}),
            secret=secret,
            worker_id=worker.id,
            ttl_minutes=ttl_minutes,
            replace_pending=True,
        )
        return {
            **enrollment,
            "worker_id": worker.id,
            "name": worker.name,
            "host_name": worker.host_name,
            "labels": dict(worker.labels or {}),
        }

    def heartbeat(self, worker_id: str, version: Optional[str] = None, labels: Optional[Dict[str, str]] = None) -> WorkerRecord:
        worker = self._require_worker(worker_id)
        if worker.status != WorkerStatus.DISABLED:
            worker.status = WorkerStatus.ONLINE
        worker.last_seen_at = utcnow()
        worker.updated_at = utcnow()
        if version:
            worker.version = version
        if labels:
            worker.labels.update(labels)
        return self.worker_repository.save(worker)

    def update_worker(self, worker_id: str, labels: Optional[Dict[str, str]] = None) -> WorkerRecord:
        worker = self._require_worker(worker_id)
        if labels is not None:
            worker.labels = self._validate_worker_labels(labels)
        worker.updated_at = utcnow()
        return self.worker_repository.save(worker)

    @staticmethod
    def _validate_worker_labels(labels: Dict[str, str]) -> Dict[str, str]:
        if not isinstance(labels, dict):
            raise ValueError("worker labels must be an object")
        normalized: Dict[str, str] = {}
        for key, value in labels.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError("worker label keys must not be blank")
            normalized_key = key.strip()
            if normalized_key in normalized:
                raise ValueError(f"duplicate worker label key: {normalized_key}")
            normalized[normalized_key] = "" if value is None else str(value)
        return normalized

    @staticmethod
    def _validate_backup_mode(mode: str) -> str:
        if mode not in ("hot", "cold"):
            raise ValueError("backup_mode must be exactly 'hot' or 'cold'")
        return mode

    @classmethod
    def _validate_runtime_backup_mode(cls, runtime_type: str, backup_mode: str) -> str:
        normalized_mode = cls._validate_backup_mode(backup_mode)
        if runtime_type == "native" and normalized_mode != "hot":
            raise ValueError("native filesystem targets support only hot backup mode")
        return normalized_mode

    @classmethod
    def _normalize_runtime_type(cls, value: Optional[str]) -> str:
        if value is None:
            return "docker"
        if not isinstance(value, str) or not value.strip():
            raise ValueError("runtime_type must be exactly 'docker', 'kubernetes', or 'native'")
        normalized = value.strip().lower()
        if normalized not in cls.SUPPORTED_RUNTIME_TYPES:
            raise ValueError("runtime_type must be exactly 'docker', 'kubernetes', or 'native'")
        return normalized

    @classmethod
    def _normalize_kubernetes_namespace(cls, value: Any) -> str:
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value.strip()) > 253
            or not cls.KUBERNETES_NAME_PATTERN.fullmatch(value.strip())
        ):
            raise ValueError("Kubernetes target must specify exactly one valid namespace")
        return value.strip()

    @classmethod
    def _normalize_kubernetes_pvc_names(cls, value: Any) -> List[str]:
        if not isinstance(value, list) or not value:
            raise ValueError("Kubernetes target must specify one or more explicit PVC names")
        normalized: List[str] = []
        for pvc_name in value:
            if (
                not isinstance(pvc_name, str)
                or not pvc_name.strip()
                or len(pvc_name.strip()) > 253
                or not cls.KUBERNETES_NAME_PATTERN.fullmatch(pvc_name.strip())
            ):
                raise ValueError("Kubernetes target PVC names must be valid explicit names")
            pvc_name = pvc_name.strip()
            if pvc_name in normalized:
                raise ValueError(f"duplicate Kubernetes target PVC name: {pvc_name}")
            normalized.append(pvc_name)
        return normalized

    @classmethod
    def _normalize_filesystem_paths(cls, value: Any, *, required: bool = False) -> List[str]:
        if value is None:
            value = []
        if not isinstance(value, list):
            raise ValueError("filesystem_paths must be a list of explicit path strings")
        normalized: List[str] = []
        for path in value:
            if not isinstance(path, str) or not path.strip():
                raise ValueError("filesystem_paths must contain explicit non-empty path strings")
            path = path.strip()
            if len(path) > cls.MAX_FILESYSTEM_PATH_LENGTH or "\x00" in path or any(ord(ch) < 32 for ch in path):
                raise ValueError("filesystem path is invalid")
            if path in normalized:
                raise ValueError(f"duplicate filesystem path: {path}")
            normalized.append(path)
            if len(normalized) > cls.MAX_FILESYSTEM_PATHS:
                raise ValueError("filesystem_paths exceeds the permitted entry count")
        if required and not normalized:
            raise ValueError("native filesystem targets must specify one or more explicit filesystem paths")
        return normalized

    @classmethod
    def _credential_key_is_forbidden(cls, key: Any) -> bool:
        if not isinstance(key, str):
            return False
        normalized = key.strip().lower().replace("-", "_")
        return normalized in cls.KUBERNETES_CREDENTIAL_KEY_NAMES or (
            "kube" in normalized
            and any(marker in normalized for marker in ("token", "config", "credential"))
        ) or "bearer_token" in normalized

    @classmethod
    def _reject_kubernetes_credentials(cls, value: Any) -> None:
        if isinstance(value, dict):
            for key, nested in value.items():
                if cls._credential_key_is_forbidden(key):
                    raise ValueError("Kubernetes bearer tokens and kubeconfigs must not be provided")
                cls._reject_kubernetes_credentials(nested)
        elif isinstance(value, list):
            for nested in value:
                cls._reject_kubernetes_credentials(nested)

    @staticmethod
    def _capability_values(value: Any) -> List[str]:
        def normalize(items: List[str]) -> List[str]:
            return ["kubernetes" if item == "k8s" else item for item in items]

        if isinstance(value, dict):
            return normalize([str(key).strip().lower() for key, enabled in value.items() if enabled])
        if isinstance(value, (list, tuple, set)):
            return normalize([str(item).strip().lower() for item in value])
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            try:
                decoded = json.loads(raw)
            except json.JSONDecodeError:
                decoded = None
            if decoded is not None and decoded is not value:
                return ControlPlaneService._capability_values(decoded)
            return normalize([item.strip().lower().strip("[]'\"") for item in re.split(r"[,\s]+", raw) if item.strip()])
        return []

    @classmethod
    def _worker_supports_runtime(cls, worker: WorkerRecord, runtime_type: str) -> bool:
        labels = worker.labels if isinstance(worker.labels, dict) else {}
        advertised: List[str] = []
        has_runtime_labels = False
        for key in (
            "runtime_type",
            "runtime_kind",
            "runtime",
            "capability",
            "capabilities",
            "supported_runtimes",
        ):
            if key in labels:
                has_runtime_labels = True
            advertised.extend(cls._capability_values(labels.get(key)))
        if "kubernetes" in labels:
            has_runtime_labels = True
            if str(labels.get("kubernetes", "")).strip().lower() in {"1", "true", "yes", "on"}:
                advertised.append("kubernetes")
        if not has_runtime_labels:
            return runtime_type == "docker"
        return runtime_type in advertised

    @staticmethod
    def _inventory_namespace_entries(inventory: Any) -> List[Dict[str, Any]]:
        if not isinstance(inventory, dict):
            return []
        namespaces = inventory.get("namespaces")
        if isinstance(namespaces, dict):
            return [
                dict(details or {}, name=name)
                if isinstance(details, dict)
                else {"name": name, "pvcs": details}
                for name, details in namespaces.items()
            ]
        return namespaces if isinstance(namespaces, list) else []

    @classmethod
    def _inventory_pvc_names(cls, namespace_entry: Dict[str, Any]) -> set[str]:
        raw_pvcs = (
            namespace_entry.get("pvc_names")
            or namespace_entry.get("pvcs")
            or namespace_entry.get("persistent_volume_claims")
            or []
        )
        names: set[str] = set()
        if not isinstance(raw_pvcs, list):
            return names
        for pvc in raw_pvcs:
            if isinstance(pvc, str):
                names.add(pvc)
                continue
            if not isinstance(pvc, dict):
                continue
            metadata = pvc.get("metadata") if isinstance(pvc.get("metadata"), dict) else {}
            name = pvc.get("name") or metadata.get("name")
            if isinstance(name, str) and name:
                names.add(name)
        return names

    def _validate_target_runtime(
        self,
        worker_id: str,
        runtime_type: str,
        namespace: Any,
        pvc_names: Any,
        compose_project: Optional[str],
        volume_targets: Any,
        runtime_environment: Any,
        runtime_volumes: Any,
        restore_defaults: Any = None,
        filesystem_paths: Any = None,
    ) -> tuple[Optional[str], List[str]]:
        worker = self._require_eligible_worker(worker_id)
        if not self._worker_supports_runtime(worker, runtime_type):
            runtime_label = "Kubernetes" if runtime_type == "kubernetes" else runtime_type
            raise ValueError(f"worker '{worker_id}' does not advertise {runtime_label} capability")

        if runtime_type == "docker":
            if namespace not in (None, "") or pvc_names not in (None, []):
                raise ValueError("namespace and pvc_names are only supported for Kubernetes targets")
            if filesystem_paths not in (None, []):
                raise ValueError("filesystem_paths are only supported for native targets")
            return None, []

        if runtime_type == "native":
            if namespace not in (None, "") or pvc_names not in (None, []):
                raise ValueError("namespace and pvc_names are only supported for Kubernetes targets")
            if compose_project:
                raise ValueError("native filesystem targets must not specify compose_project")
            if volume_targets:
                raise ValueError("native filesystem targets must use filesystem_paths instead of volume_targets")
            return None, []

        self._reject_kubernetes_credentials(runtime_environment)
        self._reject_kubernetes_credentials(runtime_volumes)
        self._reject_kubernetes_credentials(restore_defaults)
        normalized_namespace = self._normalize_kubernetes_namespace(namespace)
        normalized_pvc_names = self._normalize_kubernetes_pvc_names(pvc_names)
        if compose_project:
            raise ValueError("Kubernetes targets must not specify compose_project")
        if volume_targets:
            raise ValueError("Kubernetes targets must use pvc_names instead of volume_targets")

        snapshot = self.inventory_repository.get_by_worker(worker_id)
        inventory = snapshot.inventory if snapshot is not None else None
        inventory_runtime = inventory.get("runtime") if isinstance(inventory, dict) else None
        if inventory_runtime is None and isinstance(inventory, dict):
            inventory_runtime = inventory.get("runtime_type") or inventory.get("runtime_kind")
        normalized_inventory_runtime = str(inventory_runtime or "").strip().lower()
        if normalized_inventory_runtime == "k8s":
            normalized_inventory_runtime = "kubernetes"
        if normalized_inventory_runtime != "kubernetes":
            raise ValueError(f"worker '{worker_id}' has no Kubernetes inventory")
        namespace_entry = next(
            (
                entry
                for entry in self._inventory_namespace_entries(inventory)
                if isinstance(entry, dict) and entry.get("name") == normalized_namespace
            ),
            None,
        )
        if namespace_entry is None:
            raise ValueError(f"Kubernetes namespace '{normalized_namespace}' is not present in worker inventory")
        available_pvcs = self._inventory_pvc_names(namespace_entry)
        missing = [name for name in normalized_pvc_names if name not in available_pvcs]
        if missing:
            raise ValueError(
                "Kubernetes PVC(s) are not present in worker inventory: " + ", ".join(missing)
            )
        return normalized_namespace, normalized_pvc_names

    @classmethod
    def _validate_restore_timeout(cls, value: Any) -> float:
        if isinstance(value, bool):
            raise ValueError("restore timeout_seconds must be a finite positive number")
        try:
            timeout = float(value)
        except (TypeError, ValueError):
            raise ValueError("restore timeout_seconds must be a finite positive number") from None
        if not math.isfinite(timeout) or timeout <= 0 or timeout > cls.MAX_RUNTIME_TIMEOUT_SECONDS:
            raise ValueError("restore timeout_seconds is outside the permitted bounds")
        return timeout

    def revoke_worker(self, worker_id: str, version: Optional[str] = None) -> Dict[str, Any]:
        worker = self._require_worker(worker_id)
        auth = getattr(self, "worker_auth", None)
        if auth is not None:
            if version is None and callable(getattr(auth, "revoke_all", None)):
                result = auth.revoke_all(worker_id)
            else:
                result = auth.revoke(worker_id, version)
        else:
            result = {"worker_id": worker_id, "credentials_revoked": 0}
        worker.status = WorkerStatus.DISABLED
        worker.updated_at = utcnow()
        self.worker_repository.save(worker)
        self._disable_targets_for_worker(worker_id)
        result = dict(result or {})
        result.update({"worker_id": worker_id, "status": "revoked", "worker_status": WorkerStatus.DISABLED})
        return result

    def delete_worker(self, worker_id: str) -> bool:
        worker = self.worker_repository.get(worker_id)
        if worker is None:
            return False

        claims = (self.worker_schedule_claim_repository.get_by_worker(worker_id)
                  if self.worker_schedule_claim_repository is not None else None)
        if claims is not None and claims.target_ids:
            raise WorkerDeletionConflict(
                f"worker '{worker_id}' still owns schedules; disable targets and wait for schedule acknowledgement before deletion"
            )
        self._reconcile_expired_jobs()
        active_jobs = self.job_repository.active_for_worker(worker_id)
        if active_jobs:
            job_ids = ", ".join(f"{job_id} ({status})" for job_id, status in active_jobs)
            raise WorkerDeletionConflict(
                f"worker '{worker_id}' still has active or pending jobs: {job_ids}"
            )

        self._disable_targets_for_worker(worker_id)
        auth = getattr(self, "worker_auth", None)
        if auth is not None:
            revoke_all = getattr(auth, "revoke_all", None)
            if callable(revoke_all):
                revoke_all(worker_id)
            delete_auth_worker = getattr(auth, "delete_worker", None)
            if callable(delete_auth_worker):
                delete_auth_worker(worker_id)
        self.inventory_repository.delete_by_worker(worker_id)
        self.target_stats_repository.delete_by_worker(worker_id)
        deleted = self.worker_repository.delete(worker_id)
        if deleted:
            self._cleanup_orphaned_explorer_metadata()
        return deleted

    def _disable_targets_for_worker(self, worker_id: str) -> None:
        for target in self.target_repository.list():
            if target.worker_id != worker_id or not target.enabled:
                continue
            target.enabled = False
            target.updated_at = utcnow()
            self.target_repository.save(target)

        # Revocation cannot stop an offline worker that already holds a
        # schedule. Preserve ownership until a safe handover is confirmed.

    # ------------------------------------------------ worker schedule ownership

    @classmethod
    def _worker_schedule_timezone(cls) -> str:
        """Resolve the schedule timezone exactly like the SchedulerService.

        An invalid configured zone is a visible failure, never a silent
        fallback to a different city: the worker would otherwise evaluate
        crons in the wrong local time while claiming schedule ownership.
        """
        # Imported lazily: the scheduler module imports this service module.
        from src.control_plane.application.services.scheduler_service import resolve_scheduler_timezone

        name, _ = resolve_scheduler_timezone(os.environ.get(SCHEDULER_TIMEZONE_ENV))
        return name

    @staticmethod
    def _is_valid_schedule_cron(expression: Any) -> bool:
        try:
            from src.control_plane.application.services.scheduler_service import _parse_cron_expression

            _parse_cron_expression(expression)
        except (AttributeError, TypeError, ValueError, OverflowError):
            return False
        return isinstance(expression, str)

    @classmethod
    def _bounded_schedule_error(cls, message: Any) -> str:
        text = " ".join(str(message).split())
        return text[:MAX_WORKER_SCHEDULE_ERROR_TEXT] or "schedule payload build failed"

    def _build_schedule_entries(self, worker_id: str) -> Tuple[List[Dict[str, Any]], Dict[str, str], List[str]]:
        """Resolve the per-target offline schedule entries one worker owns.

        Entries follow the worker journal contract (version 1): target id,
        cron, enabled flag and the fully resolved backup payload. Targets
        whose payload cannot be resolved are left out and recorded as errors:
        CP scheduling for them is not suppressed, so the failure stays a loud
        control-plane dispatch failure instead of silent inactivity.
        """
        settings = self.get_settings()
        global_cron = getattr(settings, "global_cron_expression", None) if settings else None
        scheduled = []
        for target in self.target_repository.list():
            if target.worker_id != worker_id or not target.enabled:
                continue
            existing_owner = self._schedule_claim_owner(target)
            if existing_owner is not None and existing_owner != worker_id:
                logger.warning("Schedule target %s remains owned by worker %s pending safe handover", target.id, existing_owner)
                continue
            cron = (target.cron_expression or "").strip() or (global_cron or "").strip()
            if not cron:
                continue
            scheduled.append((target, cron))
        scheduled.sort(key=lambda item: item[0].id)

        entries: List[Dict[str, Any]] = []
        errors: Dict[str, str] = {}
        claimed: List[str] = []
        previous_claim = (self.worker_schedule_claim_repository.get_by_worker(worker_id)
                          if self.worker_schedule_claim_repository is not None else None)
        previous_ids = set(previous_claim.target_ids) if previous_claim is not None else set()
        for target, cron in scheduled:
            if target.id not in previous_ids and self.job_repository.has_blocking_backup_for_schedule_handover(target.id):
                errors[target.id] = self._bounded_schedule_error("active backup prevents schedule handover")
                continue
            if not self._is_valid_schedule_cron(cron):
                errors[target.id] = self._bounded_schedule_error(f"invalid cron expression: {cron}")
                continue
            try:
                payload = self._build_backup_payload(target)
            except Exception as exc:  # payload build depends on profiles/secrets
                errors[target.id] = self._bounded_schedule_error(f"schedule payload build failed: {exc}")
                continue
            entry = {
                "target_id": target.id,
                "cron_expression": cron,
                "enabled": True,
                "payload": payload,
            }
            try:
                encoded = json.dumps(entry, separators=(",", ":"), ensure_ascii=True, default=str)
            except (TypeError, ValueError, RecursionError):
                errors[target.id] = self._bounded_schedule_error("schedule entry is not serializable")
                continue
            if len(encoded.encode("utf-8")) > MAX_SCHEDULE_ENTRY_BYTES:
                errors[target.id] = self._bounded_schedule_error("schedule entry exceeds the permitted size")
                continue
            if len(entries) >= MAX_SCHEDULE_STATE_ENTRIES:
                errors[target.id] = self._bounded_schedule_error(
                    "schedule state entry limit reached for this worker"
                )
                # Never suppress a target the worker was not given. Preserve a
                # prior owner until safe handover is available, since that
                # worker might still be running its durable old configuration.
                if target.id in previous_ids:
                    claimed.append(target.id)
                continue
            entries.append(entry)
            claimed.append(target.id)
        return entries, errors, claimed

    def _refresh_schedule_claim(
        self, worker_id: str, revision: str, target_ids: List[str], errors: Dict[str, str]
    ) -> None:
        claim_repository = self.worker_schedule_claim_repository
        if claim_repository is None:
            return
        existing = claim_repository.get_by_worker(worker_id)
        if existing is not None:
            # An unreachable worker may still run its previously received
            # schedule. Keep those claims until a confirmed handover exists.
            target_ids = list(dict.fromkeys([*existing.target_ids, *target_ids]))
        if (
            existing is not None
            and existing.revision == revision
            and existing.target_ids == list(target_ids)
            and existing.errors == dict(errors)
        ):
            return
        now = utcnow()
        claim_repository.save(
            WorkerScheduleClaimRecord(
                worker_id=worker_id,
                revision=revision,
                target_ids=list(target_ids),
                errors=dict(errors),
                claimed_at=existing.claimed_at if existing is not None else now,
                updated_at=now,
            )
        )

    def get_worker_schedule_state(self, worker_id: str) -> Dict[str, Any]:
        with self._schedule_claim_lock:
            return self._get_worker_schedule_state(worker_id)

    def _get_worker_schedule_state(self, worker_id: str) -> Dict[str, Any]:
        """Deliver the resolved offline schedule for a worker and claim it.

        Downloading the state transfers schedule ownership for those targets:
        from now on the worker evaluates the cron offline and the control
        plane stops dispatching scheduled backups (single-writer invariant;
        permanent while the worker keeps claiming, matching the worker's
        durable last configuration).
        """
        self._require_worker(worker_id)
        if self.worker_schedule_claim_repository is None:
            raise ValueError("worker schedule ownership is unavailable")
        timezone_name = self._worker_schedule_timezone()
        entries, errors, claimed = self._build_schedule_entries(worker_id)
        revision_source = json.dumps(
            {"timezone": timezone_name, "entries": entries},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
        )
        revision = hashlib.sha256(revision_source.encode("utf-8")).hexdigest()
        self._refresh_schedule_claim(worker_id, revision, claimed, errors)
        if errors:
            logger.warning(
                "Worker schedule state for %s includes %d unresolved target(s): %s",
                worker_id,
                len(errors),
                ", ".join(sorted(errors)),
            )
        return {
            "version": WORKER_SCHEDULE_STATE_VERSION,
            "revision": revision,
            "generated_at": utcnow().isoformat(),
            "timezone": timezone_name,
            "entries": entries,
        }

    def acknowledge_worker_schedule_state(self, worker_id: str, revision: str) -> Dict[str, Any]:
        """Release obsolete claims only after the worker persisted this revision."""
        with self._schedule_claim_lock:
            state = self._get_worker_schedule_state(worker_id)
            if not isinstance(revision, str) or revision != state["revision"]:
                raise ValueError("schedule revision is stale")
            repository = self.worker_schedule_claim_repository
            claim = repository.get_by_worker(worker_id) if repository else None
            if claim is None:
                raise ValueError("schedule claim does not exist")
            claim.target_ids = [entry["target_id"] for entry in state["entries"]]
            claim.updated_at = utcnow()
            repository.save(claim)
            return {"acknowledged": True, "revision": revision}

    def release_worker_schedule_claim(self, worker_id: str, target_id: str, confirmation: str) -> Dict[str, Any]:
        """Release one claim only after an administrator confirms permanent shutdown."""
        with self._schedule_claim_lock:
            worker = self._require_worker(worker_id)
            if worker.status != WorkerStatus.DISABLED:
                raise ValueError("worker must be revoked before releasing a schedule")
            if confirmation != "WORKER_STOPPED":
                raise ValueError("confirmation must be WORKER_STOPPED")
            repository = self.worker_schedule_claim_repository
            claim = repository.get_by_worker(worker_id) if repository else None
            if claim is None or target_id not in claim.target_ids:
                raise ValueError("target is not owned by this worker")
            claim.target_ids = [item for item in claim.target_ids if item != target_id]
            claim.updated_at = utcnow()
            repository.save(claim)
            logger.warning("Administrator released schedule for target %s from revoked worker %s after confirming it stopped", target_id, worker_id)
            return {"worker_id": worker_id, "target_id": target_id, "released": True}

    def schedule_ownership_status(self, worker_id: str) -> Dict[str, Any]:
        """Failure-visible ownership state: claimed targets and build errors."""
        claim_repository = self.worker_schedule_claim_repository
        claim = claim_repository.get_by_worker(worker_id) if claim_repository is not None else None
        if claim is None:
            return {"worker_id": worker_id, "claims_schedule": False, "target_ids": [], "errors": {}}
        return {
            "worker_id": worker_id,
            "claims_schedule": bool(claim.target_ids),
            "revision": claim.revision,
            "target_ids": list(claim.target_ids),
            "errors": dict(claim.errors),
            "claimed_at": claim.claimed_at.isoformat(),
            "updated_at": claim.updated_at.isoformat(),
        }

    def _schedule_claim_owner(self, target: BackupTargetRecord) -> Optional[str]:
        claim_repository = self.worker_schedule_claim_repository
        if claim_repository is None:
            return None
        for claim in claim_repository.list():
            if target.id in (claim.target_ids or []):
                return claim.worker_id
        return None

    # ------------------------------------------------ online reconciliation

    def record_offline_result(self, worker_id: str, record: Any) -> Dict[str, Any]:
        """Idempotently store one offline scheduled result from a worker.

        Records are keyed on the stable execution identifier the worker
        minted (``offline:<target>:<slot>``) and become ordinary terminal
        ``backup.run`` jobs, so they stay visible in the job history, the
        per-day stats and the failure notifications. Re-delivery of an
        already stored id is acknowledged as a duplicate without touching
        the stored record (first write wins).
        """
        self._require_worker(worker_id)
        if not isinstance(record, dict):
            raise ValueError("offline result must be a JSON object")
        try:
            encoded = json.dumps(record, separators=(",", ":"), ensure_ascii=True, default=str)
        except (TypeError, ValueError, RecursionError, OverflowError):
            raise ValueError("offline result is not serializable") from None
        if len(encoded.encode("utf-8")) > MAX_OFFLINE_RESULT_BYTES:
            raise ValueError(f"offline result exceeds the permitted size ({MAX_OFFLINE_RESULT_BYTES} bytes)")

        record_id = record.get("id")
        if (
            not isinstance(record_id, str)
            or not OFFLINE_RESULT_ID_PATTERN.fullmatch(record_id)
        ):
            raise ValueError("offline result id is missing or invalid")
        reported_worker_id = record.get("worker_id", worker_id)
        if reported_worker_id != worker_id:
            raise ValueError("offline result worker identity does not match the authenticated worker")
        trigger = record.get("trigger") or OFFLINE_SCHEDULE_TRIGGER
        if trigger != OFFLINE_SCHEDULE_TRIGGER:
            raise ValueError(f"offline result trigger is not '{OFFLINE_SCHEDULE_TRIGGER}': {trigger}")
        target_id = record.get("target_id")
        if not isinstance(target_id, str) or not target_id.strip() or len(target_id) > 128:
            raise ValueError("offline result target id is missing or invalid")
        if not record_id.startswith(f"offline:{target_id}:") or record_id == f"offline:{target_id}:":
            raise ValueError("offline result id does not match its target")
        target = self.target_repository.get(target_id)
        if target is None or target.worker_id != worker_id:
            raise ValueError("offline result target is not assigned to the authenticated worker")
        raw_status = record.get("status")
        status = JobStatus.normalize(raw_status) if isinstance(raw_status, str) else ""
        if status not in (JobStatus.SUCCEEDED, JobStatus.FAILED):
            raise ValueError(f"offline result status is not terminal: {status or record.get('status')}")
        executed_at_raw = record.get("executed_at")
        if not isinstance(executed_at_raw, str):
            raise ValueError("offline result executed_at is missing or invalid")
        try:
            executed_at = datetime.fromisoformat(str(executed_at_raw).replace("Z", "+00:00"))
        except (TypeError, ValueError, OverflowError):
            raise ValueError("offline result executed_at is missing or invalid") from None
        if executed_at.tzinfo is not None:
            executed_at = executed_at.astimezone(timezone.utc).replace(tzinfo=None)
        result_summary = record.get("result_summary") if isinstance(record.get("result_summary"), dict) else {}
        incoming_log_lines = record.get("log_lines") if isinstance(record.get("log_lines"), list) else []

        existing = self.job_repository.get(record_id)
        if existing is not None:
            logger.info(
                "Offline result %s was already stored; acknowledged as duplicate",
                record_id,
            )
            return {"ok": True, "acknowledged": True, "duplicate": True, "job_id": existing.id}

        placeholder = JobRecord(worker_id=worker_id, command="backup.run", target_id=target_id)
        bounded_log_lines = self._bounded_job_log_entries(placeholder, incoming_log_lines)[0]
        job = JobRecord(
            worker_id=worker_id,
            command="backup.run",
            payload={"trigger": OFFLINE_SCHEDULE_TRIGGER},
            requested_by="worker",
            target_id=target_id,
            trigger=OFFLINE_SCHEDULE_TRIGGER,
            id=record_id,
            status=status,
            result_summary=result_summary,
            log_lines=bounded_log_lines,
            log_timestamps=None,
            submitted_at=executed_at,
            started_at=executed_at,
            finished_at=executed_at,
        )
        saved = self.job_repository.save(job)
        self._publish_job_event(saved)
        logger.info(
            "Offline scheduled result stored: job=%s target=%s worker=%s status=%s",
            saved.id,
            saved.target_id,
            worker_id,
            saved.status,
        )
        if saved.status == JobStatus.FAILED:
            self._schedule_failed_backup_notifications(saved)
        return {"ok": True, "acknowledged": True, "duplicate": False, "job_id": saved.id}

    def get_worker(self, worker_id: str) -> WorkerRecord:
        return self._worker_view(self._require_worker(worker_id))

    def sync_inventory(self, worker_id: str, inventory: Dict[str, Any]) -> InventorySnapshot:
        worker = self._require_worker(worker_id)
        self._reject_kubernetes_credentials(inventory)
        worker.updated_at = utcnow()
        self.worker_repository.save(worker)

        existing = self.inventory_repository.get_by_worker(worker_id)
        snapshot = existing or InventorySnapshot(worker_id=worker_id, inventory={})
        snapshot.inventory = inventory
        snapshot.updated_at = utcnow()
        return self.inventory_repository.save(snapshot)

    def register_target(
        self,
        name: str,
        worker_id: str,
        compose_project: Optional[str] = None,
        volume_targets: Optional[List[str]] = None,
        backup_mode: str = "hot",
        backup_strategy: str = "restic",
        runtime_image: Optional[str] = None,
        runtime_command: Optional[str] = None,
        runtime_environment: Optional[Dict[str, str]] = None,
        runtime_volumes: Optional[Dict[str, Dict[str, str]]] = None,
        runtime_network_mode: Optional[str] = None,
        storage_profile_id: Optional[str] = None,
        retention_policy_id: Optional[str] = None,
        restic_password_secret_id: Optional[str] = None,
        restore_defaults: Optional[Dict[str, Any]] = None,
        labels: Optional[Dict[str, str]] = None,
        cron_expression: Optional[str] = None,
        live_access_enabled: bool = False,
        path_storage: Optional[str] = None,
        volume_sources: Optional[List[str]] = None,
        runtime_type: Optional[str] = None,
        namespace: Optional[str] = None,
        pvc_names: Optional[List[str]] = None,
        filesystem_paths: Optional[List[str]] = None,
    ) -> BackupTargetRecord:
        runtime_type = self._normalize_runtime_type(runtime_type)
        normalized_filesystem_paths = self._normalize_filesystem_paths(
            filesystem_paths,
            required=runtime_type == "native",
        )
        backup_mode = self._validate_runtime_backup_mode(runtime_type, backup_mode)
        if not isinstance(live_access_enabled, bool):
            raise ValueError("live_access_enabled must be a boolean")
        backup_strategy = self._normalize_target_backup_strategy(backup_strategy, default="restic")
        normalized_path_storage = self._normalize_path_storage(path_storage)
        runtime_environment = runtime_environment or {}
        self._validate_path_storage_target_environment(
            normalized_path_storage, runtime_environment, backup_strategy
        )
        self._validate_target_backup_strategy_environment(
            self._require_storage_profile(storage_profile_id) if storage_profile_id else None,
            runtime_environment,
        )
        self._require_eligible_worker(worker_id)
        normalized_namespace, normalized_pvc_names = self._validate_target_runtime(
            worker_id=worker_id,
            runtime_type=runtime_type,
            namespace=namespace,
            pvc_names=pvc_names,
            compose_project=compose_project,
            volume_targets=volume_targets,
            runtime_environment=runtime_environment,
            runtime_volumes=runtime_volumes,
            restore_defaults=restore_defaults,
            filesystem_paths=normalized_filesystem_paths,
        )
        if storage_profile_id:
            self._require_storage_profile(storage_profile_id)
        if retention_policy_id:
            self._require_retention_policy(retention_policy_id)
        if restic_password_secret_id:
            self._require_secret(restic_password_secret_id)

        client_volume_targets: List[str] = list(volume_targets or [])
        client_runtime_volumes: Dict[str, Dict[str, str]] = dict(runtime_volumes or {})
        if runtime_type in ("kubernetes", "native"):
            client_volume_targets = []
            client_runtime_volumes = {}
        if volume_sources is not None:
            if not compose_project:
                raise ValueError("volume_sources requires compose_project")
            selected = self._resolve_volume_sources_from_worker_inventory(
                worker_id,
                compose_project,
                volume_sources,
            )
            client_volume_targets = selected["volume_targets"]
            client_runtime_volumes = selected["runtime_volumes"]
        elif compose_project:
            derived = self._derive_volumes_from_worker_inventory(worker_id, compose_project)
            if client_volume_targets:
                client_volume_set = set(client_volume_targets)
                for vol_name, vol_info in derived["runtime_volumes"].items():
                    if vol_info.get("bind") in client_volume_set:
                        client_runtime_volumes.setdefault(vol_name, vol_info)
            else:
                for bind_path in derived["volume_targets"]:
                    if bind_path not in client_volume_targets:
                        client_volume_targets.append(bind_path)
                for vol_name, vol_info in derived["runtime_volumes"].items():
                    client_runtime_volumes.setdefault(vol_name, vol_info)

        target = BackupTargetRecord(
            name=name,
            worker_id=worker_id,
            compose_project=compose_project,
            volume_targets=client_volume_targets,
            backup_mode=backup_mode,
            backup_strategy=backup_strategy,
            runtime_image=runtime_image,
            runtime_command=runtime_command,
            runtime_environment=runtime_environment,
            runtime_volumes=client_runtime_volumes,
            runtime_network_mode=runtime_network_mode,
            storage_profile_id=storage_profile_id,
            retention_policy_id=retention_policy_id,
            restic_password_secret_id=restic_password_secret_id,
            restore_defaults=restore_defaults or {},
            labels=labels or {},
            live_access_enabled=live_access_enabled,
            cron_expression=(cron_expression.strip() if cron_expression else None),
            path_storage=normalized_path_storage,
            runtime_type=runtime_type,
            namespace=normalized_namespace,
            pvc_names=normalized_pvc_names,
            filesystem_paths=normalized_filesystem_paths,
        )
        return self.target_repository.save(target)

    @classmethod
    def _safe_volume_metadata_text(cls, value: Any) -> Optional[str]:
        if not isinstance(value, str):
            return None
        normalized = value.strip()
        if (
            not normalized
            or len(normalized) > 256
            or any(ord(character) < 32 or ord(character) == 127 for character in normalized)
        ):
            return None
        return normalized

    @classmethod
    def _stable_volume_part(cls, value: Any) -> Optional[str]:
        normalized = cls._safe_volume_metadata_text(value)
        return normalized if normalized and cls.STABLE_VOLUME_PART_PATTERN.fullmatch(normalized) else None

    @classmethod
    def _stable_volume_key(cls, value: Any) -> Optional[str]:
        normalized = cls._safe_volume_metadata_text(value)
        return normalized if normalized and cls.STABLE_VOLUME_KEY_PATTERN.fullmatch(normalized) else None

    @classmethod
    def _is_truthy_inventory_flag(cls, value: Any) -> bool:
        return value is True or (
            isinstance(value, str) and value.strip().lower() in {"1", "true", "yes", "on"}
        )

    @classmethod
    def _is_generated_volume_identity(cls, value: Any) -> bool:
        normalized = cls._safe_volume_metadata_text(value)
        if not normalized:
            return False
        leaf = normalized.rstrip("/").rsplit("/", 1)[-1]
        return bool(cls.GENERATED_VOLUME_NAME_PATTERN.fullmatch(leaf))

    @classmethod
    def _stable_volume_key_from_inventory(
        cls,
        spec: Dict[str, Any],
        compose_project: Optional[str],
    ) -> Optional[str]:
        if not isinstance(spec, dict):
            return None
        if (
            cls._is_truthy_inventory_flag(spec.get("anonymous"))
            or cls._is_truthy_inventory_flag(spec.get("generated"))
            or spec.get("named") is False
        ):
            return None

        mount_type = spec.get("mount_type", spec.get("type"))
        mount_type = mount_type.strip().lower() if isinstance(mount_type, str) else None
        if mount_type == "bind":
            return None

        supplied_key = cls._stable_volume_key(spec.get("stable_key") or spec.get("volume_key"))
        if supplied_key:
            volume_part = supplied_key.rsplit(":", 1)[-1]
            return None if cls._is_generated_volume_identity(volume_part) else supplied_key

        project = cls._stable_volume_part(compose_project)
        if not project:
            return None
        compose_volume = cls._stable_volume_part(spec.get("compose_volume"))
        if compose_volume and not cls._is_generated_volume_identity(compose_volume):
            return f"compose:{project}:{compose_volume}"

        # A named Docker volume is safe only when the inventory identifies the
        # mount as a volume. Never infer an identity from a bind/backup path.
        if mount_type != "volume":
            return None
        named_volume = cls._stable_volume_part(spec.get("name") or spec.get("source"))
        if not named_volume or cls._is_generated_volume_identity(named_volume):
            return None
        return f"compose:{project}:{named_volume}"

    @staticmethod
    def _is_protected_inventory_mount(spec: Dict[str, Any]) -> bool:
        if not isinstance(spec, dict):
            return True
        mount_type = spec.get("mount_type", spec.get("type"))
        return isinstance(mount_type, str) and mount_type.strip().lower() in {"secret", "config"}

    @classmethod
    def _safe_inventory_volume_spec(
        cls,
        source: str,
        raw_spec: Dict[str, Any],
        compose_project: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        if not isinstance(raw_spec, dict):
            return None
        bind = raw_spec.get("bind")
        if not isinstance(bind, str) or not bind:
            return None
        if (
            cls._is_protected_inventory_mount(raw_spec)
            or cls._is_unsafe_inventory_mount(bind)
            or cls._is_unsafe_inventory_mount(raw_spec.get("source") or source)
        ):
            return None

        identity_spec = dict(raw_spec)
        identity_spec.setdefault("source", source)
        spec: Dict[str, Any] = {"bind": bind, "mode": raw_spec.get("mode", "ro")}
        name = cls._safe_volume_metadata_text(raw_spec.get("name"))
        compose_volume = cls._stable_volume_part(raw_spec.get("compose_volume"))
        if name:
            spec["name"] = name
        if compose_volume:
            spec["compose_volume"] = compose_volume
        stable_key = cls._stable_volume_key_from_inventory(identity_spec, compose_project)
        if stable_key:
            spec["stable_key"] = stable_key
        return spec

    def _inventory_volume_specs(
        self,
        matching: Dict[str, Any],
        compose_project: str,
    ) -> tuple[Dict[str, Dict[str, Any]], Dict[str, str]]:
        source_specs: Dict[str, Dict[str, Any]] = {}
        source_aliases: Dict[str, str] = {}

        candidates = matching.get("volume_candidates")
        if isinstance(candidates, list):
            for candidate in candidates:
                if not isinstance(candidate, dict):
                    continue
                source = candidate.get("source")
                if not isinstance(source, str) or not source:
                    continue
                spec = self._safe_inventory_volume_spec(source, candidate, compose_project)
                if spec is None:
                    continue
                existing = source_specs.get(source)
                if existing is not None and existing != spec:
                    raise ValueError(
                        f"volume source '{source}' is ambiguous in compose project '{compose_project}'"
                    )
                source_specs[source] = spec
                for alias in (spec.get("name"), spec.get("compose_volume"), spec.get("stable_key")):
                    if not isinstance(alias, str) or not alias:
                        continue
                    previous = source_aliases.get(alias)
                    if previous is not None and previous != source:
                        raise ValueError(
                            f"volume alias '{alias}' is ambiguous in compose project '{compose_project}'"
                        )
                    source_aliases[alias] = source

        if not source_specs:
            for source, raw_spec in (matching.get("runtime_volumes") or {}).items():
                if not isinstance(source, str) or not source:
                    continue
                spec = self._safe_inventory_volume_spec(source, raw_spec, compose_project)
                if spec is not None:
                    source_specs[source] = spec

        return source_specs, source_aliases

    def _derive_volumes_from_worker_inventory(self, worker_id: str, compose_project: str) -> Dict[str, Any]:
        snapshot = self.inventory_repository.get_by_worker(worker_id)
        if snapshot is None or not snapshot.inventory:
            return {"volume_targets": [], "runtime_volumes": {}}
        projects = snapshot.inventory.get("compose_project_details") or []
        matching = next((project for project in projects if project.get("name") == compose_project), None)
        if matching is None:
            return {"volume_targets": [], "runtime_volumes": {}}
        volume_targets = list(matching.get("volume_targets") or [])
        runtime_volumes, _ = self._inventory_volume_specs(matching, compose_project)
        return {"volume_targets": volume_targets, "runtime_volumes": runtime_volumes}

    def _target_runtime_volumes_for_view(self, target: BackupTargetRecord) -> Dict[str, Any]:
        """Enrich persisted target volumes for a read-only API/UI view.

        Existing targets may predate the inventory metadata fields. Resolve only
        the target's persisted volume entries and copy safe identity metadata
        from the current worker inventory; never add inventory volumes or save
        the enriched result back to the repository.
        """
        persisted = getattr(target, "runtime_volumes", {})
        if not isinstance(persisted, dict) or not persisted:
            return persisted

        worker_id = getattr(target, "worker_id", None)
        compose_project = getattr(target, "compose_project", None)
        if not isinstance(worker_id, str) or not worker_id or not isinstance(compose_project, str) or not compose_project:
            return persisted

        try:
            derived = self._derive_volumes_from_worker_inventory(worker_id, compose_project)
        except Exception:
            # Inventory is an optional read-side enhancement. Keep the legacy
            # payload when the latest snapshot cannot be read or is ambiguous.
            logger.debug("Unable to enrich target runtime volume metadata", exc_info=True)
            return persisted

        inventory_volumes = derived.get("runtime_volumes") if isinstance(derived, dict) else None
        if not isinstance(inventory_volumes, dict) or not inventory_volumes:
            return persisted

        by_bind: Dict[str, List[Dict[str, Any]]] = {}
        for spec in inventory_volumes.values():
            if not isinstance(spec, dict):
                continue
            bind = spec.get("bind")
            if isinstance(bind, str) and bind:
                by_bind.setdefault(bind, []).append(spec)

        enriched: Dict[str, Any] = {}
        for source, current in persisted.items():
            if not isinstance(current, dict):
                enriched[source] = current
                continue

            match = inventory_volumes.get(source)
            if not isinstance(match, dict):
                bind = current.get("bind")
                candidates = by_bind.get(bind, []) if isinstance(bind, str) else []
                match = candidates[0] if len(candidates) == 1 else None

            merged = dict(current)
            if isinstance(match, dict):
                metadata = {
                    "name": self._safe_volume_metadata_text(match.get("name")),
                    "compose_volume": self._stable_volume_part(match.get("compose_volume")),
                    "stable_key": self._stable_volume_key(match.get("stable_key")),
                }
                stable_key = metadata["stable_key"]
                if stable_key and self._is_generated_volume_identity(stable_key.rsplit(":", 1)[-1]):
                    metadata["stable_key"] = None
                for field, value in metadata.items():
                    if value is not None:
                        merged[field] = value
            enriched[source] = merged
        return enriched

    def _resolve_volume_sources_from_worker_inventory(
        self,
        worker_id: str,
        compose_project: str,
        volume_sources: List[str],
    ) -> Dict[str, Any]:
        if not isinstance(volume_sources, list) or any(
            not isinstance(source, str) or not source for source in volume_sources
        ):
            raise ValueError("volume_sources must be a list of non-empty strings")

        snapshot = self.inventory_repository.get_by_worker(worker_id)
        inventory = snapshot.inventory if snapshot is not None else {}
        projects = inventory.get("compose_project_details") or []
        matching = next((project for project in projects if project.get("name") == compose_project), None)
        if matching is None:
            raise ValueError(f"compose project '{compose_project}' is not present in worker inventory")

        source_specs, source_aliases = self._inventory_volume_specs(matching, compose_project)

        resolved_sources: List[str] = []
        unknown_sources: List[str] = []
        for requested_source in volume_sources:
            source = requested_source if requested_source in source_specs else source_aliases.get(requested_source)
            if source is None:
                unknown_sources.append(requested_source)
                continue
            if source not in resolved_sources:
                resolved_sources.append(source)
        if unknown_sources:
            unknown = ", ".join(unknown_sources)
            raise ValueError(
                f"unknown or stale volume source(s) for compose project '{compose_project}': {unknown}"
            )

        selected_runtime_volumes = {
            source: dict(source_specs[source])
            for source in resolved_sources
        }
        selected_volume_targets: List[str] = []
        for spec in selected_runtime_volumes.values():
            bind = spec.get("bind")
            if bind and bind not in selected_volume_targets:
                selected_volume_targets.append(bind)
        return {
            "volume_targets": selected_volume_targets,
            "runtime_volumes": selected_runtime_volumes,
        }

    @staticmethod
    def _is_unsafe_inventory_mount(value: Any) -> bool:
        if not isinstance(value, str) or not value:
            return False
        normalized = value.rstrip("/") or "/"
        return (
            normalized in {
                "/var/run/docker.sock",
                "/run/docker.sock",
                "/run/secrets",
                "/run/rclone-config",
            }
            or normalized.startswith(("/run/secrets/", "/run/rclone-config/"))
            or normalized.endswith((".sock", ".socket"))
        )

    def update_target(
        self,
        target_id: str,
        name: Optional[str] = None,
        worker_id: Optional[str] = None,
        compose_project: Optional[str] = None,
        volume_targets: Optional[List[str]] = None,
        volume_sources: Optional[List[str]] = None,
        backup_mode: Optional[str] = None,
        backup_strategy: Optional[str] = None,
        runtime_image: Optional[str] = None,
        runtime_command: Optional[str] = None,
        runtime_environment: Optional[Dict[str, str]] = None,
        storage_profile_id: Optional[str] = None,
        retention_policy_id: Optional[str] = None,
        restic_password_secret_id: Optional[str] = None,
        restore_defaults: Optional[Dict[str, Any]] = None,
        labels: Optional[Dict[str, str]] = None,
        cron_expression: Optional[str] = None,
        enabled: Optional[bool] = None,
        live_access_enabled: Optional[bool] = None,
        path_storage: Any = _TARGET_FIELD_UNSET,
        runtime_type: Optional[str] = None,
        namespace: Any = _TARGET_FIELD_UNSET,
        pvc_names: Any = _TARGET_FIELD_UNSET,
        filesystem_paths: Any = _TARGET_FIELD_UNSET,
    ) -> BackupTargetRecord:
        target = self._require_target(target_id)
        effective_runtime_type = self._normalize_runtime_type(
            runtime_type if runtime_type is not None else getattr(target, "runtime_type", None)
        )
        effective_namespace = getattr(target, "namespace", None) if namespace is _TARGET_FIELD_UNSET else namespace
        effective_pvc_names = getattr(target, "pvc_names", []) if pvc_names is _TARGET_FIELD_UNSET else pvc_names
        effective_filesystem_paths = (
            getattr(target, "filesystem_paths", [])
            if filesystem_paths is _TARGET_FIELD_UNSET
            else filesystem_paths
        )
        normalized_filesystem_paths = self._normalize_filesystem_paths(
            effective_filesystem_paths,
            required=effective_runtime_type == "native",
        )
        if (
            runtime_type is not None
            and effective_runtime_type == "docker"
            and namespace is _TARGET_FIELD_UNSET
            and pvc_names is _TARGET_FIELD_UNSET
        ):
            effective_namespace = None
            effective_pvc_names = []
        if runtime_type is not None and effective_runtime_type != "native" and filesystem_paths is _TARGET_FIELD_UNSET:
            normalized_filesystem_paths = []
        normalized_path_storage = getattr(target, "path_storage", None)
        if path_storage is not _TARGET_FIELD_UNSET:
            normalized_path_storage = self._normalize_path_storage(path_storage)
        else:
            normalized_path_storage = self._normalize_path_storage(normalized_path_storage)
        path_storage_changed = (
            path_storage is not _TARGET_FIELD_UNSET
            and getattr(target, "path_storage", None) != normalized_path_storage
        )
        effective_runtime_environment = (
            runtime_environment if runtime_environment is not None else target.runtime_environment
        )
        normalized_target_backup_strategy = self._normalize_target_backup_strategy(backup_strategy)
        if normalized_target_backup_strategy is not None:
            backup_strategy = normalized_target_backup_strategy
            effective_backup_strategy = normalized_target_backup_strategy
        else:
            if backup_strategy is not None:
                # Blank input means the field was omitted, never a stored value:
                # drop it so the Restic-only strategy is preserved unchanged.
                backup_strategy = None
            effective_backup_strategy = str(target.backup_strategy or "").strip().lower()
        self._validate_path_storage_target_environment(
            normalized_path_storage, effective_runtime_environment, effective_backup_strategy
        )
        if runtime_environment is not None or storage_profile_id is not None:
            effective_profile_id = (
                storage_profile_id if storage_profile_id is not None else target.storage_profile_id
            )
            self._validate_target_backup_strategy_environment(
                self._require_storage_profile(effective_profile_id) if effective_profile_id else None,
                runtime_environment if runtime_environment is not None else target.runtime_environment,
            )
        if backup_mode is not None:
            backup_mode = self._validate_runtime_backup_mode(effective_runtime_type, backup_mode)
        elif effective_runtime_type == "native" and target.backup_mode != "hot":
            backup_mode = "hot"
        if enabled is not None and not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        if live_access_enabled is not None and not isinstance(live_access_enabled, bool):
            raise ValueError("live_access_enabled must be a boolean")
        effective_worker_id = worker_id if worker_id is not None else target.worker_id
        if worker_id is not None:
            self._require_eligible_worker(worker_id)
        effective_compose_project = compose_project if compose_project is not None else target.compose_project
        if runtime_type is not None and effective_runtime_type == "native" and compose_project is None:
            effective_compose_project = None
        effective_volume_targets = volume_targets if volume_targets is not None else target.volume_targets
        if runtime_type is not None and effective_runtime_type == "native" and volume_targets is None:
            effective_volume_targets = []
        resolved_volume_selection = None
        if volume_sources is not None:
            if effective_runtime_type != "docker":
                raise ValueError("volume_sources are only supported for Docker targets")
            if not effective_compose_project:
                raise ValueError("volume_sources requires compose_project")
            self._require_eligible_worker(effective_worker_id)
            resolved_volume_selection = self._resolve_volume_sources_from_worker_inventory(
                effective_worker_id,
                effective_compose_project,
                volume_sources,
            )
            effective_volume_targets = resolved_volume_selection["volume_targets"]
        effective_runtime_volumes = (
            resolved_volume_selection["runtime_volumes"]
            if resolved_volume_selection is not None
            else target.runtime_volumes
        )
        if runtime_type is not None and effective_runtime_type == "native" and resolved_volume_selection is None:
            effective_runtime_volumes = {}
        self._validate_target_runtime(
            worker_id=effective_worker_id,
            runtime_type=effective_runtime_type,
            namespace=effective_namespace,
            pvc_names=effective_pvc_names,
            compose_project=effective_compose_project,
            volume_targets=effective_volume_targets,
            runtime_environment=effective_runtime_environment,
            runtime_volumes=effective_runtime_volumes,
            restore_defaults=restore_defaults if restore_defaults is not None else target.restore_defaults,
            filesystem_paths=normalized_filesystem_paths,
        )
        if enabled is True:
            self._require_eligible_worker(effective_worker_id)
        if live_access_enabled is True:
            self._require_eligible_worker(effective_worker_id)
        if worker_id is not None:
            target.worker_id = worker_id
        if name is not None:
            target.name = name
        if compose_project is not None:
            target.compose_project = compose_project
        elif runtime_type is not None and effective_runtime_type == "native":
            target.compose_project = None
        if resolved_volume_selection is not None:
            target.volume_targets = list(resolved_volume_selection["volume_targets"])
            target.runtime_volumes = copy.deepcopy(resolved_volume_selection["runtime_volumes"])
        elif volume_targets is not None:
            client_set = set(volume_targets)
            target.volume_targets = list(volume_targets)
            if target.runtime_volumes:
                target.runtime_volumes = {
                    k: v for k, v in target.runtime_volumes.items() if v.get("bind") in client_set
                }
        if backup_mode is not None:
            target.backup_mode = backup_mode
        if backup_strategy is not None:
            target.backup_strategy = backup_strategy
        if runtime_command is not None:
            target.runtime_command = runtime_command
        if runtime_image is not None:
            target.runtime_image = runtime_image or None
        if runtime_environment is not None:
            target.runtime_environment = runtime_environment
        if storage_profile_id is not None:
            if storage_profile_id:
                self._require_storage_profile(storage_profile_id)
            target.storage_profile_id = storage_profile_id or None
        if retention_policy_id is not None:
            if retention_policy_id:
                self._require_retention_policy(retention_policy_id)
            target.retention_policy_id = retention_policy_id or None
        if restic_password_secret_id is not None:
            if restic_password_secret_id:
                self._require_secret(restic_password_secret_id)
            target.restic_password_secret_id = restic_password_secret_id or None
        if restore_defaults is not None:
            target.restore_defaults = restore_defaults
        if labels is not None:
            target.labels = labels
        if cron_expression is not None:
            target.cron_expression = cron_expression.strip() or None
        if enabled is not None:
            target.enabled = bool(enabled)
        if live_access_enabled is not None:
            target.live_access_enabled = bool(live_access_enabled)
        if runtime_type is not None:
            target.runtime_type = effective_runtime_type
        if runtime_type is not None or namespace is not _TARGET_FIELD_UNSET:
            target.namespace = self._normalize_kubernetes_namespace(effective_namespace) if effective_runtime_type == "kubernetes" else None
        if runtime_type is not None or pvc_names is not _TARGET_FIELD_UNSET:
            target.pvc_names = self._normalize_kubernetes_pvc_names(effective_pvc_names) if effective_runtime_type == "kubernetes" else []
        if runtime_type is not None or filesystem_paths is not _TARGET_FIELD_UNSET:
            target.filesystem_paths = normalized_filesystem_paths if effective_runtime_type == "native" else []
        if effective_runtime_type in ("kubernetes", "native"):
            target.volume_targets = []
            target.runtime_volumes = {}
        if effective_runtime_type != "native":
            target.filesystem_paths = []
        if path_storage is not _TARGET_FIELD_UNSET:
            target.path_storage = normalized_path_storage
        target.updated_at = utcnow()
        saved_target = self.target_repository.save(target)
        if path_storage_changed and self.index_repository:
            self.index_repository.delete_for_target(target.id)
        return saved_target

    def delete_target(self, target_id: str) -> bool:
        self._require_target(target_id)
        deleted = self.target_repository.delete(target_id)
        if deleted:
            if self.index_repository:
                self.index_repository.delete_for_target(target_id)
            self._cleanup_orphaned_explorer_metadata()
        return deleted

    def get_job(self, job_id: str) -> Optional[JobRecord]:
        self._reconcile_expired_jobs()
        return self.job_repository.get(job_id)

    def dispatch_job(
        self,
        worker_id: str,
        command: str,
        payload: Optional[Dict[str, Any]] = None,
        requested_by: str = "system",
        target_id: Optional[str] = None,
        trigger: str = "manual",
    ) -> JobRecord:
        self._require_eligible_worker(worker_id)
        if target_id is not None:
            target = self._require_target(target_id)
            if target.worker_id != worker_id:
                raise ValueError(f"target '{target_id}' is assigned to worker '{target.worker_id}'")
            if (
                command == "backup.run"
                and not target.enabled
                and str(trigger or "").strip().lower() in self.SCHEDULED_BACKUP_TRIGGERS
            ):
                raise ValueError(f"target '{target_id}' is disabled and cannot be dispatched")
        job = JobRecord(
            worker_id=worker_id,
            command=command,
            payload=payload or {},
            requested_by=requested_by,
            target_id=target_id,
            trigger=trigger,
        )
        return self.job_repository.save(job)

    def dispatch_backup_for_target(
        self,
        target_id: str,
        requested_by: str = "system",
        trigger: str = "manual",
        backup_mode: Optional[str] = None,
    ) -> JobRecord:
        with self._schedule_claim_lock:
            return self._dispatch_backup_for_target_locked(target_id, requested_by, trigger, backup_mode)

    def _dispatch_backup_for_target_locked(
        self, target_id: str, requested_by: str, trigger: str, backup_mode: Optional[str]
    ) -> JobRecord:
        target = self._require_target(target_id)
        if (
            not target.enabled
            and str(trigger or "").strip().lower() in self.SCHEDULED_BACKUP_TRIGGERS
        ):
            raise ValueError(f"target '{target_id}' is disabled and cannot be dispatched")
        if str(trigger or "").strip().lower() in self.SCHEDULED_BACKUP_TRIGGERS:
            owner = self._schedule_claim_owner(target)
            if owner:
                logger.warning(
                    "Scheduled backup for target %s is owned by worker %s; control-plane dispatching is suppressed",
                    target.id,
                    owner,
                )
                raise ValueError(
                    f"scheduled backup for target '{target.id}' is suppressed: the schedule is "
                    f"owned by worker '{owner}' and executes the cron offline"
                )
        payload = self._build_backup_payload(target, backup_mode=backup_mode)
        return self.dispatch_job(
            worker_id=target.worker_id,
            command="backup.run",
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger=trigger,
        )

    def has_active_backup_for_target(self, target_id: str) -> bool:
        # Reconcile first so an awaiting-confirmation job that passed its 24h
        # unknown-outcome deadline does not block scheduled backups forever.
        self._reconcile_expired_jobs()
        return self.job_repository.has_active_backup_for_target(target_id)

    def has_active_snapshot_sync_for_target(self, target_id: str, worker_id: Optional[str] = None) -> bool:
        self._reconcile_expired_jobs()
        target = self._require_target(target_id)
        expected_worker_id = worker_id or target.worker_id
        return self.job_repository.find_active_snapshot_sync(target_id, expected_worker_id) is not None

    def dispatch_snapshot_sync_for_target(
        self,
        target_id: str,
        requested_by: str = "system",
        trigger: str = "manual",
    ) -> JobRecord:
        target = self._require_target(target_id)
        self._require_eligible_worker(target.worker_id)
        self._reconcile_expired_jobs()
        existing = self.job_repository.find_active_snapshot_sync(target.id, target.worker_id)
        if existing is not None:
            logger.info("Snapshot sync reused: target=%s worker=%s job=%s status=%s", target.id, target.worker_id, existing.id, existing.status)
            return existing
        payload = self._build_snapshot_list_payload(target)
        job = self.dispatch_job(
            worker_id=target.worker_id,
            command="snapshots.list",
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger=trigger,
        )
        logger.info("Snapshot sync dispatched: target=%s worker=%s job=%s", target.id, target.worker_id, job.id)
        return job

    def dispatch_snapshot_read(
        self,
        target_id: str,
        operation: str,
        snapshot_id: str,
        path: str = "",
        request_id: Optional[str] = None,
        max_entries: Optional[int] = None,
        query: Optional[str] = None,
        archive: bool = False,
        max_output_bytes: Optional[int] = None,
        requested_by: str = "api",
    ) -> Dict[str, Any]:
        """Queue a bounded explorer read without waiting for worker polling."""
        target = self._require_target(target_id)
        normalized_operation = operation if isinstance(operation, str) else ""
        if normalized_operation not in self.SNAPSHOT_READ_COMMANDS:
            raise ValueError("unsupported snapshot read operation")
        normalized_snapshot_id = self._validate_snapshot_id(snapshot_id)
        normalized_path = self._normalize_snapshot_path(path)
        normalized_request_id = self._normalize_request_id(request_id)
        normalized_max_entries = self._validate_max_entries(max_entries)
        normalized_query = self._validate_search_query(query)
        if normalized_query is not None and normalized_operation not in {"search", "find"}:
            raise ValueError("query is only supported for snapshot search")
        if not isinstance(archive, bool):
            raise ValueError("archive must be a boolean")
        if archive and normalized_operation != "dump":
            raise ValueError("archive is only supported for snapshot dump")
        normalized_max_output_bytes = self._validate_max_output_bytes(max_output_bytes, archive)
        self._validate_snapshot_metadata_target(target.id, normalized_snapshot_id)
        request = SnapshotReadRequest(
            snapshot_id=normalized_snapshot_id,
            path=normalized_path,
            operation=normalized_operation,
            schema_version=1,
            request_id=normalized_request_id,
            target_id=target.id,
            max_entries=normalized_max_entries,
        )

        payload = self._build_snapshot_read_payload(
            target=target,
            snapshot_id=request.snapshot_id,
            path=request.path,
            operation=request.operation,
            request_id=request.request_id,
            max_entries=request.max_entries,
            query=normalized_query,
            archive=archive,
            max_output_bytes=normalized_max_output_bytes,
        )
        job = self.dispatch_job(
            worker_id=target.worker_id,
            command=self.SNAPSHOT_READ_COMMANDS[normalized_operation],
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger="interactive",
        )
        return self._snapshot_job_contract(job)

    def snapshot_job_contract(self, job_id: str) -> Dict[str, Any]:
        """Return the v2 read contract without exposing job payloads or logs."""
        return self._snapshot_job_contract(self._require_job(job_id))

    def dispatch_snapshot_about(
        self,
        target_id: str,
        snapshot_id: str,
        request_id: Optional[str] = None,
        requested_by: str = "api",
    ) -> Dict[str, Any]:
        """Queue a bounded, snapshot-scoped logical size query."""
        target = self._require_target(target_id)
        normalized_snapshot_id = self._validate_snapshot_id(snapshot_id)
        normalized_request_id = self._normalize_request_id(request_id)
        self._validate_snapshot_metadata_target(target.id, normalized_snapshot_id)
        payload = self._build_snapshot_about_payload(
            target=target,
            snapshot_id=normalized_snapshot_id,
            request_id=normalized_request_id,
        )
        job = self.dispatch_job(
            worker_id=target.worker_id,
            command="snapshot.about",
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger="interactive",
        )
        return self._snapshot_job_contract(job)

    def snapshot_catalog(self, target_id: str) -> List[Dict[str, Any]]:
        self._require_target(target_id)
        return [
            {
                "snapshot_id": snapshot.snapshot_id,
                "created_at": snapshot.created_at,
                "hostname": snapshot.hostname,
                "paths": list(snapshot.paths or []),
                "tags": list(snapshot.tags or []),
            }
            for snapshot in self.snapshot_repository.list_by_target(target_id)
        ]

    def fetch_interactive_jobs_for_worker(self, worker_id: str) -> List[JobRecord]:
        """Claim one explorer job first while preserving durable lease semantics."""
        interactive = (
            "snapshots.list",
            "snapshot.ls",
            "snapshot.search",
            "snapshot.find",
            "snapshot.dump",
            "snapshot.about",
            "stats.get",
        )
        return self.fetch_jobs_for_worker(worker_id, priority_commands=interactive)

    def dispatch_snapshot_ls(self, target_id: str, snapshot_id: str, path: str = "", requested_by: str = "api") -> Dict[str, Any]:
        target = self._require_target(target_id)
        payload = self._build_snapshot_ls_payload(target, snapshot_id, path)
        job = self.dispatch_job(
            worker_id=target.worker_id,
            command="snapshot.ls",
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger="manual",
        )
        result = self._wait_for_job_completion(job.id, timeout_seconds=60)
        job_status = result.get("status")
        logs = result.get("logs", "") or ""
        result_summary = result.get("result_summary") or {}
        response = {
            "entries": [],
            "job_id": job.id,
            "status": JobStatus.normalize(job_status),
        }
        response.update(self._safe_snapshot_listing_diagnostics(result_summary))
        structured_error = result_summary.get("error")
        if job_status == "failed" or job_status == JobStatus.CANCELED or isinstance(structured_error, str) and structured_error.strip():
            if isinstance(structured_error, str) and structured_error.strip():
                error_msg = structured_error.strip()
            else:
                error_msg = logs.strip().splitlines()[-1] if logs.strip() else f"job {job_status}"
            response["status"] = JobStatus.CANCELED if job_status == JobStatus.CANCELED else JobStatus.FAILED
            response["error"] = f"restic ls failed: {error_msg}"
            response["listing_complete"] = False
            return response
        if job_status == "timeout":
            response.update(
                {
                    "error": "restic ls timed out (60s)",
                    "listing_mode": "direct",
                    "listing_complete": False,
                    "listing_entry_count": 0,
                    "listing_error_code": "timeout",
                }
            )
            return response
        if "entries" in result_summary:
            entries = result_summary.get("entries") or []
        else:
            entries = []
            try:
                parsed = json.loads(logs)
                entries = parsed if isinstance(parsed, list) else [parsed]
            except json.JSONDecodeError:
                for line in logs.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        response["entries"] = entries
        if (
            result_summary.get("listing_mode") in self.SNAPSHOT_LISTING_MODES
            and result_summary.get("listing_complete") is not True
        ) or (not entries and result_summary.get("listing_complete") is not True):
            response.update(
                {
                    "status": JobStatus.FAILED,
                    "error": "snapshot listing was incomplete",
                    "listing_mode": result_summary.get("listing_mode") or "direct",
                    "listing_complete": False,
                    "listing_entry_count": 0,
                    "listing_error_code": "runtime_failure",
                }
            )
        return response

    def dispatch_snapshot_dump(self, target_id: str, snapshot_id: str, path: str, requested_by: str = "api") -> Dict[str, Any]:
        target = self._require_target(target_id)
        payload = self._build_snapshot_dump_payload(target, snapshot_id, path)
        job = self.dispatch_job(
            worker_id=target.worker_id,
            command="snapshot.dump",
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger="manual",
        )
        result = self._wait_for_job_completion(job.id, timeout_seconds=120)
        result_summary = result.get("result_summary") or {}
        return {
            "b64_content": result_summary.get("b64_content", ""),
            "job_id": job.id,
            "success": result.get("status") == "succeeded",
            "error": result_summary.get("stderr", "") if result.get("status") != "succeeded" else "",
        }

    def storage_about(self, profile_id: str, requested_by: str = "api") -> Dict[str, Any]:
        """Query the selected storage profile's configured rclone remote.

        Resolves the profile-scoped rclone.conf secret, dispatches one durable
        ``storage.about`` job to the first online worker in repository order,
        waits for its completion, and returns the truthful per-card contract
        ``{profile_id, state, metrics, error, job_id}``. Secrets, the remote
        name, and the job payload are never serialized into the response.
        """
        profile = self._require_storage_profile(profile_id)
        remote = self._profile_rclone_remote(profile)
        if remote is None:
            return {
                "profile_id": profile.id,
                "state": "not-configured",
                "metrics": None,
                "error": None,
                "job_id": None,
            }
        worker = self._select_online_worker()
        if worker is None:
            return {
                "profile_id": profile.id,
                "state": "transient-failure",
                "metrics": None,
                "error": "no online worker available for storage.about",
                "job_id": None,
            }
        payload = self._build_storage_about_payload(
            profile=profile,
            remote_name=remote["remote_name"],
            rclone_content=remote["rclone_content"],
        )
        job = self.dispatch_job(
            worker_id=worker.id,
            command="storage.about",
            payload=payload,
            requested_by=requested_by,
            trigger="interactive",
        )
        result = self._wait_for_job_completion(job.id, timeout_seconds=60)
        return self._storage_about_contract(profile.id, job.id, result)

    def _global_rclone_remote(self, settings: Optional[SettingsRecord]) -> Optional[Dict[str, str]]:
        """Resolve the global Settings rclone.conf secret into remote + content."""
        if not settings or not settings.rclone_conf_secret_id:
            return None
        secret = self.secret_repository.get(settings.rclone_conf_secret_id)
        if not secret:
            return None
        rclone_content = self.secret_codec.decrypt(secret.ciphertext)
        remote_name = self._extract_rclone_remote_name(settings.rclone_conf_secret_id)
        if not remote_name:
            return None
        return {"remote_name": remote_name, "rclone_content": rclone_content}

    def _profile_rclone_remote(
        self,
        profile: StorageProfileRecord,
        resolved_files: Optional[List[Dict[str, str]]] = None,
    ) -> Optional[Dict[str, str]]:
        """Resolve a profile's rclone file secret into remote + content."""
        if (profile.backend_type or "").strip().lower() != "rclone":
            return None
        if resolved_files is None:
            resolved_files = self._resolve_file_secret_refs(profile.file_secret_refs or {})
        rclone_file = next(
            (
                file_spec
                for file_spec in resolved_files
                if "rclone" in file_spec.get("secret_name", "").lower()
                or file_spec.get("container_path", "").endswith("rclone.conf")
            ),
            None,
        )
        if not rclone_file:
            return None
        remote_name = self._extract_rclone_remote_name_from_content(rclone_file.get("content"))
        if not remote_name:
            return None
        return {"remote_name": remote_name, "rclone_content": rclone_file["content"]}

    def _storage_about_contract(self, profile_id: str, job_id: str, result: Dict[str, Any]) -> Dict[str, Any]:
        status = result.get("status")
        result_summary = result.get("result_summary") or {}
        if not isinstance(result_summary, dict):
            result_summary = {}
        state = result_summary.get("state")
        if status == "timeout":
            return {
                "profile_id": profile_id,
                "state": "transient-failure",
                "metrics": None,
                "error": "storage.about timed out (60s)",
                "job_id": job_id,
            }
        if status == JobStatus.SUCCEEDED and state == "about-unsupported":
            return {
                "profile_id": profile_id,
                "state": "about-unsupported",
                "metrics": None,
                "error": None,
                "job_id": job_id,
            }
        if status == JobStatus.SUCCEEDED and state == "available":
            raw_metrics = result_summary.get("metrics")
            metrics = None
            if isinstance(raw_metrics, dict):
                metrics = {
                    field: int(value)
                    for field, value in raw_metrics.items()
                    if field in {"total", "used", "free", "trashed"}
                    and isinstance(value, (int, float))
                    and not isinstance(value, bool)
                }
            return {
                "profile_id": profile_id,
                "state": "available",
                "metrics": metrics or None,
                "error": None,
                "job_id": job_id,
            }
        error = result_summary.get("error")
        if not isinstance(error, str) or not error:
            logs = result.get("logs") or ""
            error = logs.strip().splitlines()[-1] if logs.strip() else f"storage.about job {status}"
        return {
            "profile_id": profile_id,
            "state": "transient-failure",
            "metrics": None,
            "error": error,
            "job_id": job_id,
        }

    def _select_online_worker(self) -> Optional[WorkerRecord]:
        """Return the first online worker in repository (created-at) order."""
        for worker in self.worker_repository.list():
            if self._worker_status(worker) == WorkerStatus.ONLINE:
                return worker
        return None

    def dispatch_restore_for_target(
        self,
        target_id: str,
        requested_by: str = "system",
        restore_source: Optional[str] = None,
        restore_target_path: Optional[str] = None,
        dry_run: bool = True,
        force_overwrite: bool = False,
        stop_containers: Optional[bool] = None,
        chown: Optional[str] = None,
        layout: Optional[str] = None,
        snapshot_id: Optional[str] = None,
    ) -> JobRecord:
        target = self._require_target(target_id)
        if snapshot_id:
            restore_source = snapshot_id
        payload = self._build_restore_payload(
            target=target,
            restore_source=restore_source,
            restore_target_path=restore_target_path,
            dry_run=dry_run,
            force_overwrite=force_overwrite,
            stop_containers=stop_containers,
            chown=chown,
            layout=layout,
        )
        return self.dispatch_job(
            worker_id=target.worker_id,
            command="restore.dry_run" if dry_run else "restore.run",
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger="manual",
        )

    def dispatch_stats_for_target(self, target_id: str, requested_by: str = "system") -> JobRecord:
        target = self._require_target(target_id)
        payload = self._build_stats_payload(target)
        return self.dispatch_job(
            worker_id=target.worker_id,
            command="stats.get",
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger="manual",
        )

    def dispatch_retention_for_target(self, target_id: str, requested_by: str = "system") -> JobRecord:
        target = self._require_target(target_id)
        payload = self._build_retention_payload(target)
        return self.dispatch_job(
            worker_id=target.worker_id,
            command="retention.run",
            payload=payload,
            requested_by=requested_by,
            target_id=target.id,
            trigger="manual",
        )

    @staticmethod
    def _safe_backup_name(name: str) -> str:
        cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", (name or "").strip("/"))
        return cleaned or "root"

    @classmethod
    def _normalize_path_storage(cls, value: Any) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("path_storage must be a string or null")
        normalized = value.strip()
        if not normalized:
            raise ValueError("path_storage must be non-empty when supplied")
        if len(normalized) > cls.MAX_PATH_STORAGE_LENGTH:
            raise ValueError("path_storage exceeds the permitted length")
        if "\\" in normalized or any(ord(character) < 32 or ord(character) == 127 for character in normalized):
            raise ValueError("path_storage must use relative POSIX separators without control characters")
        if normalized.startswith("/"):
            raise ValueError("path_storage must be relative")
        if (
            re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", normalized)
            or "://" in normalized
            or "?" in normalized
            or "#" in normalized
        ):
            raise ValueError("path_storage must not be URL or scheme-like")
        parts = normalized.split("/")
        if any(part in {".", ".."} for part in parts):
            raise ValueError("path_storage traversal is not allowed")
        normalized = "/".join(part for part in parts if part)
        if not normalized:
            raise ValueError("path_storage must be non-empty when supplied")
        return normalized

    def _validate_target_backup_strategy_environment(
        self,
        storage_profile: Optional["StorageProfileRecord"],
        runtime_environment: Any,
    ) -> None:
        """T5 blocker B2: no environment source may reactivate TAR jobs.

        Both the target runtime environment and a storage profile's inherited
        environment are validated: any BACKUP_STRATEGY value other than restic
        is rejected so dispatch never emits invalid TAR jobs. Values are never
        rewritten, so pre-existing TAR targets are not silently converted.
        """
        sources = []
        if storage_profile is not None:
            sources.append(("the storage profile", (storage_profile.environment or {}).get("BACKUP_STRATEGY")))
        if isinstance(runtime_environment, dict):
            sources.append(("the target runtime environment", runtime_environment.get("BACKUP_STRATEGY")))
        for source, value in sources:
            if value is None:
                continue
            normalized = str(value).strip().lower()
            if normalized and normalized != "restic":
                raise ValueError(
                    f"BACKUP_STRATEGY '{value}' in {source} is not supported: the TAR strategy "
                    "was removed and the Control Plane is Restic-only; use BACKUP_STRATEGY=restic"
                )

    @classmethod
    def _normalize_target_backup_strategy(cls, backup_strategy: Any, default: Optional[str] = None) -> Optional[str]:
        """T5 (S1, S2, S3): the Control Plane is Restic-only.

        Returns the normalized strategy when ``restic`` is supplied (case and
        surrounding whitespace are tolerated), ``default`` when the value is
        omitted or empty, and raises for any other strategy: the TAR strategy
        was removed and must not be accepted back.
        """
        if backup_strategy is None:
            return default
        if isinstance(backup_strategy, str) and not backup_strategy.strip():
            return default
        normalized = str(backup_strategy).strip().lower()
        if normalized != "restic":
            raise ValueError(
                f"Unsupported backup strategy '{normalized}': the TAR strategy was removed and "
                "the Control Plane is Restic-only; use backup_strategy=restic"
            )
        return normalized

    @staticmethod
    def _validate_path_storage_target_environment(
        path_storage: Optional[str], runtime_environment: Any, backup_strategy: str = "restic"
    ) -> None:
        if (
            backup_strategy == "restic"
            and path_storage
            and isinstance(runtime_environment, dict)
            and "RESTIC_REPOSITORY" in runtime_environment
        ):
            raise ValueError(
                "path_storage cannot be combined with target runtime RESTIC_REPOSITORY; "
                "configure the repository root in the storage profile or Settings"
            )

    @staticmethod
    def _join_repository_path(repository_root: str, path_storage: str) -> str:
        if repository_root and not repository_root.strip("/"):
            return f"/{path_storage}"
        root = repository_root.rstrip("/")
        return f"{root}/{path_storage}" if root else path_storage

    @classmethod
    def _append_repository_path(cls, repository: Any, path_storage: str) -> str:
        """Append a target path only to an unambiguous supported repository root.

        Profile repositories are treated as roots by configuration contract. Query or
        fragment-bearing and unsupported schemes are rejected instead of being joined
        after a value whose repository boundary cannot be determined safely.
        """
        normalized_path = cls._normalize_path_storage(path_storage)
        if normalized_path is None:
            return str(repository or "")
        if not isinstance(repository, str) or not repository.strip():
            raise ValueError("path_storage requires a configured RESTIC_REPOSITORY root")
        value = repository.strip()
        if "?" in value or "#" in value:
            raise ValueError("path_storage cannot be combined with a RESTIC_REPOSITORY query or fragment")

        rclone_match = re.fullmatch(r"(?i)rclone:([A-Za-z0-9][A-Za-z0-9._-]*):(.*)", value)
        if rclone_match:
            remote, root = rclone_match.groups()
            return f"rclone:{remote}:{cls._join_repository_path(root, normalized_path)}"

        scheme_match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*:)(.*)$", value)
        if scheme_match:
            scheme, root = scheme_match.groups()
            if scheme[:-1].lower() not in {"s3", "local", "file", "rest", "http", "https"}:
                raise ValueError("path_storage cannot be combined with this RESTIC_REPOSITORY format")
            return f"{scheme}{cls._join_repository_path(root, normalized_path)}"

        return cls._join_repository_path(value, normalized_path)

    @classmethod
    def _repository_kind(cls, repository: Any) -> str:
        value = str(repository or "").strip().lower()
        if value.startswith("rclone:"):
            return "rclone"
        if value.startswith("s3:") or value.startswith("s3://"):
            return "s3"
        if (
            value.startswith("local:")
            or value.startswith("file:")
            or value.startswith("/")
            or ("/" in value and "://" not in value and not re.match(r"^[a-z][a-z0-9+.-]*:", value))
        ):
            return "local"
        return "unknown"

    @classmethod
    def _repository_display(cls, repository: Any) -> Optional[str]:
        text = " ".join(str(repository or "").split())
        if not text:
            return None
        text = text.split("?", 1)[0].split("#", 1)[0]
        text = re.sub(r"(?i)(://)[^/\s@]+@", r"\1<redacted>@", text)
        text = re.sub(r"(?i)(^|[:/])[^/\s:@]+:[^/@\s]+@", r"\1<redacted>@", text)
        text = re.sub(r"(?i)(password|passphrase|token|secret|access[_-]?key|secret[_-]?key|credential)\s*[:=]\s*[^\s,;]+", r"\1=<redacted>", text)
        if len(text) > cls.MAX_REPOSITORY_DISPLAY_LENGTH:
            return f"{text[: cls.MAX_REPOSITORY_DISPLAY_LENGTH - 3]}..."
        return text

    def _profile_has_rclone_file(
        self,
        profile: Optional[StorageProfileRecord],
        resolved_files: Optional[List[Dict[str, str]]] = None,
    ) -> bool:
        if profile is None:
            return False
        if resolved_files is not None:
            for file_spec in resolved_files:
                path = str(file_spec.get("container_path") or "").lower()
                name = str(file_spec.get("secret_name") or "").lower()
                if "rclone" in path or "rclone" in name or path.endswith(".conf"):
                    return True
        if (profile.backend_type or "").strip().lower() == "rclone" and profile.file_secret_refs:
            return True
        for path in (profile.file_secret_refs or {}):
            if "rclone" in str(path).lower() or str(path).lower().endswith(".conf"):
                return True
        return False

    def _settings_repository_for_target(
        self,
        target: BackupTargetRecord,
        settings: Optional[SettingsRecord],
        path_storage: Any = _TARGET_FIELD_UNSET,
        rclone_remote_name: Optional[str] = None,
    ) -> Optional[str]:
        if target.backup_strategy != "restic" or not settings or not settings.restic_repository_base:
            return None
        if path_storage is _TARGET_FIELD_UNSET:
            path_storage = getattr(target, "path_storage", None)
        path_storage = self._normalize_path_storage(path_storage)
        base = settings.restic_repository_base.strip("/")
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "-", target.name or target.id)
        safe_name = safe_name or "root"
        suffix = path_storage or safe_name
        rclone_base_match = re.fullmatch(
            r"(?i)rclone:[A-Za-z0-9][A-Za-z0-9._-]*:(.*)",
            base,
        )
        if rclone_remote_name and rclone_base_match:
            repository_path = self._join_repository_path(rclone_base_match.group(1), suffix)
            return f"rclone:{rclone_remote_name}:{repository_path}"
        if re.match(r"^[a-z][a-z0-9+.-]*:", base, re.IGNORECASE):
            return f"{base}/{suffix}"
        if rclone_remote_name:
            return f"rclone:{rclone_remote_name}:{base}/{suffix}"
        if settings.rclone_conf_secret_id:
            remote_name = self._extract_rclone_remote_name(settings.rclone_conf_secret_id)
            if remote_name:
                return f"rclone:{remote_name}:{base}/{suffix}"
        return f"{base}/{suffix}"

    def _resolve_effective_repository(
        self,
        target: BackupTargetRecord,
        environment: Optional[Dict[str, str]] = None,
        settings: Optional[SettingsRecord] = None,
        compose_path: bool = True,
        resolved_files: Optional[List[Dict[str, str]]] = None,
    ) -> tuple[Optional[str], str]:
        """Return the exact repository and its precedence source for one target."""
        environment = environment if isinstance(environment, dict) else {}
        settings = self.get_settings() if settings is None else settings
        target_environment = target.runtime_environment or {}
        path_storage = self._normalize_path_storage(getattr(target, "path_storage", None))
        apply_custom_path = target.backup_strategy == "restic" and path_storage is not None

        if "RESTIC_REPOSITORY" in target_environment:
            if apply_custom_path:
                self._validate_path_storage_target_environment(
                    path_storage, target_environment, target.backup_strategy
                )
            repository = target_environment.get("RESTIC_REPOSITORY")
            return repository, "target" if repository else "unconfigured"

        profile = (
            self.storage_profile_repository.get(target.storage_profile_id)
            if target.storage_profile_id
            else None
        )
        profile_environment = profile.environment if profile else {}
        profile_secret_refs = profile.secret_refs if profile else {}
        if "RESTIC_REPOSITORY" in profile_environment or "RESTIC_REPOSITORY" in profile_secret_refs:
            repository = environment.get("RESTIC_REPOSITORY")
            if repository and apply_custom_path and compose_path:
                repository = self._append_repository_path(repository, path_storage)
            return repository, "profile" if repository else "unconfigured"

        profile_rclone = self._profile_rclone_remote(profile, resolved_files) if profile else None
        profile_rclone_remote_name = profile_rclone["remote_name"] if profile_rclone else None
        repository = self._settings_repository_for_target(
            target,
            settings,
            path_storage=path_storage,
            rclone_remote_name=profile_rclone_remote_name,
        )
        repository_source = (
            "profile"
            if profile_rclone_remote_name and repository and self._repository_kind(repository) == "rclone"
            else "settings"
        )
        return repository, repository_source if repository else "unconfigured"

    def _storage_context(
        self,
        target: BackupTargetRecord,
        environment: Optional[Dict[str, str]] = None,
        resolved_files: Optional[List[Dict[str, str]]] = None,
    ) -> Dict[str, Any]:
        environment = environment if isinstance(environment, dict) else {}
        profile = self.storage_profile_repository.get(target.storage_profile_id) if target.storage_profile_id else None
        settings = self.get_settings()
        repository, repository_source = self._resolve_effective_repository(
            target,
            environment,
            settings,
            compose_path=False,
            resolved_files=resolved_files,
        )

        repository_kind = self._repository_kind(repository) if repository else "unknown"
        backend_type = None
        if profile is not None:
            backend_type = str(profile.backend_type or "").strip().lower() or None
        elif repository:
            backend_type = repository_kind
        rclone_source = "none"
        if self._profile_has_rclone_file(profile, resolved_files):
            rclone_source = "profile"
        elif settings and settings.rclone_conf_secret_id:
            rclone_source = "settings"

        return {
            "storage_profile_id": profile.id if profile else target.storage_profile_id,
            "storage_profile_name": profile.name if profile else None,
            "backend_type": backend_type,
            "repository_source": repository_source,
            "repository_kind": repository_kind,
            "repository_display": self._repository_display(repository),
            "rclone_config_source": rclone_source,
        }

    @classmethod
    def _safe_storage_context(cls, context: Any) -> Dict[str, Any]:
        if not isinstance(context, dict):
            return {}
        allowed = (
            "storage_profile_id",
            "storage_profile_name",
            "backend_type",
            "repository_source",
            "repository_kind",
            "repository_display",
            "rclone_config_source",
        )
        result = {key: context.get(key) for key in allowed}
        for key in ("storage_profile_id", "storage_profile_name", "backend_type", "repository_display"):
            value = result.get(key)
            if value is not None:
                result[key] = " ".join(str(value).split())[: cls.MAX_REPOSITORY_DISPLAY_LENGTH]
        if result.get("repository_display"):
            result["repository_display"] = cls._repository_display(result["repository_display"])
        for key in ("repository_source", "repository_kind", "rclone_config_source"):
            value = str(result.get(key) or "")
            result[key] = value if value in {"target", "profile", "settings", "unconfigured", "rclone", "s3", "local", "unknown", "none"} else "unknown"
        return result

    @classmethod
    def _validate_progress_payload(
        cls,
        sequence: Any,
        progress: Any,
        log_lines: Any,
    ) -> tuple[int, Dict[str, Any], List[str]]:
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence <= 0 or sequence > 1_000_000_000:
            raise ValueError("progress sequence is outside the permitted bounds")
        if not isinstance(progress, dict) or len(progress) > len(cls.PROGRESS_FIELDS):
            raise ValueError("progress must be a bounded object")
        normalized: Dict[str, Any] = {}
        numeric_fields = {"percent_done", "files_done", "total_files", "bytes_done", "total_bytes"}
        for key, value in progress.items():
            if key not in cls.PROGRESS_FIELDS:
                raise ValueError(f"unsupported progress field: {key}")
            if key in numeric_fields:
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                    raise ValueError(f"progress field {key} must be numeric")
                if value < 0 or value > 100_000_000_000_000:
                    raise ValueError(f"progress field {key} is outside the permitted bounds")
                if key == "percent_done" and value > 100:
                    raise ValueError("progress percent_done must be between 0 and 100")
                normalized[key] = round(float(value), 3) if isinstance(value, float) else int(value)
            else:
                if not isinstance(value, str) or len(value) > 512 or any(ord(character) < 32 for character in value):
                    raise ValueError(f"progress field {key} is invalid")
                normalized[key] = value
        if not isinstance(log_lines, list) or len(log_lines) > cls.MAX_PROGRESS_LOG_LINES:
            raise ValueError("progress log_lines are outside the permitted bounds")
        lines: List[str] = []
        total_chars = 0
        for line in log_lines:
            if not isinstance(line, str) or len(line) > 16 * 1024 or any(ord(character) < 9 for character in line):
                raise ValueError("progress log line is invalid")
            total_chars += len(line)
            if total_chars > cls.MAX_PROGRESS_LOG_CHARS:
                raise ValueError("progress log_lines exceed the permitted size")
            lines.append(line)
        return sequence, normalized, lines

    @classmethod
    def _validate_log_timestamps(
        cls,
        log_lines: Any,
        log_timestamps: Any,
    ) -> Optional[List[Optional[str]]]:
        if log_timestamps is None:
            return None
        if (
            not isinstance(log_lines, list)
            or not isinstance(log_timestamps, list)
            or len(log_timestamps) != len(log_lines)
        ):
            raise ValueError("log_timestamps must align with log_lines")
        normalized: List[Optional[str]] = []
        for timestamp in log_timestamps:
            if timestamp is None:
                normalized.append(None)
            elif (
                not isinstance(timestamp, str)
                or not timestamp
                or len(timestamp) > cls.MAX_LOG_TIMESTAMP_CHARS
                or not cls.LOG_TIMESTAMP_PATTERN.fullmatch(timestamp)
            ):
                raise ValueError("log_timestamps contain an invalid timestamp")
            else:
                normalized.append(timestamp)
        return normalized

    def _normalize_runtime_volumes(self, volumes: Dict[str, Dict[str, Any]], target: BackupTargetRecord) -> Dict[str, Dict[str, Any]]:
        normalized: Dict[str, Dict[str, Any]] = {}
        for source, spec in (volumes or {}).items():
            if not isinstance(spec, dict):
                continue
            bind = spec.get("bind")
            if not bind:
                continue
            normalized_spec = self._safe_inventory_volume_spec(
                source,
                spec,
                getattr(target, "compose_project", None),
            )
            if normalized_spec is None:
                continue
            if bind.startswith("/backup/"):
                normalized_spec["bind"] = bind
            else:
                safe = self._safe_backup_name(bind)
                normalized_spec["bind"] = f"/backup/{safe}"
            normalized[source] = normalized_spec
        return normalized

    def _normalized_backup_sources(self, volumes: Dict[str, Dict[str, str]]) -> List[str]:
        seen = set()
        sources = []
        for spec in (volumes or {}).values():
            if not isinstance(spec, dict):
                continue
            bind = spec.get("bind")
            if bind and bind not in seen:
                seen.add(bind)
                sources.append(bind)
        return sources

    @classmethod
    def _serialize_restore_read_only_paths(cls, volumes: Dict[str, Dict[str, Any]]) -> str:
        paths = []
        seen = set()
        for spec in (volumes or {}).values():
            if not isinstance(spec, dict) or spec.get("mode") != "ro":
                continue
            bind = spec.get("bind")
            if (
                not isinstance(bind, str)
                or not bind
                or "\\" in bind
                or any(ord(character) < 32 or ord(character) == 127 for character in bind)
            ):
                raise ValueError("read-only runtime volume is missing a bind path")
            normalized = posixpath.normpath(bind)
            if normalized != "/backup" and not normalized.startswith("/backup/"):
                raise ValueError("read-only runtime volume bind path is outside /backup")
            if len(normalized) > cls.MAX_RESTORE_READ_ONLY_PATH_LENGTH:
                raise ValueError("read-only runtime volume bind path exceeds the permitted length")
            if normalized not in seen:
                seen.add(normalized)
                paths.append(normalized)
                if len(paths) > cls.MAX_RESTORE_READ_ONLY_PATHS:
                    raise ValueError("RESTORE_READ_ONLY_PATHS exceeds the permitted entry count")

        encoded = json.dumps(paths, ensure_ascii=True, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > cls.MAX_RESTORE_READ_ONLY_PATHS_BYTES:
            raise ValueError("RESTORE_READ_ONLY_PATHS exceeds the permitted size")
        return encoded

    @staticmethod
    def _native_file_filter_command(command: Any, target: BackupTargetRecord, environment: Any) -> Any:
        """Prefix the filtered native payload command with the internal
        mixed-version marker (S2): the marker only applies to native targets
        whose runtime environment configures BACKUP_NATIVE_FILE_REGEX. An old
        native worker fails closed on the unknown prefix instead of silently
        backing up every file or running an unscoped forget."""
        if getattr(target, "runtime_type", None) != "native" or not isinstance(environment, Mapping):
            return command
        regex_value = environment.get(NATIVE_FILE_REGEX_ENV)
        if not isinstance(regex_value, str) or not regex_value.strip():
            return command
        if isinstance(command, list):
            return [NATIVE_FILE_FILTER_COMMAND_MARKER, *command]
        return f"{NATIVE_FILE_FILTER_COMMAND_MARKER} {command or '/root/backup.sh'}"

    def _build_backup_payload(
        self,
        target: BackupTargetRecord,
        backup_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        configured_mode = self._validate_runtime_backup_mode(target.runtime_type, target.backup_mode)
        effective_mode = configured_mode if backup_mode is None else self._validate_runtime_backup_mode(target.runtime_type, backup_mode)
        environment, volumes, resolved_files = self._resolve_runtime_dependencies(target)
        env_strategy = str(environment.get("BACKUP_STRATEGY") or "").strip().lower()
        if env_strategy and env_strategy != "restic":
            raise ValueError(
                f"BACKUP_STRATEGY '{environment['BACKUP_STRATEGY']}' in the target runtime environment is not "
                "supported: the TAR strategy was removed and the Control Plane is Restic-only; "
                "use BACKUP_STRATEGY=restic"
            )
        # S3 ("Eliminar TAR por completo"): a legacy stored non-Restic record
        # must fail before the job is emitted; the record itself is never
        # rewritten here, so the failure is loud and the data stays untouched.
        # Whitespace-only environment values mean unset, consistent with the
        # blank-means-unset semantics of the target create/update API, so the
        # normalized record strategy wins over stray environment values.
        target_strategy = self._normalize_target_backup_strategy(target.backup_strategy)
        if target_strategy is not None:
            environment["BACKUP_STRATEGY"] = target_strategy
        else:
            environment.setdefault("BACKUP_STRATEGY", target.backup_strategy)
        if target.retention_policy_id and str(target.backup_strategy).strip().lower() == "restic":
            policy = self._require_retention_policy(target.retention_policy_id)
            environment = apply_target_retention_policy(environment, policy)
        volumes = self._normalize_runtime_volumes(volumes, target)
        if target.runtime_type == "native":
            environment.pop("BACKUP_SOURCES", None)
        elif target.volume_targets and "BACKUP_SOURCES" not in environment:
            environment["BACKUP_SOURCES"] = " ".join(self._normalized_backup_sources(volumes))
        environment["BACKUP_STOP_CONTAINERS"] = "true" if effective_mode == "cold" else "false"
        if effective_mode == "cold":
            environment.setdefault("BACKUP_CUSTOM_LABEL", f"control-plane.target={target.id}")
        storage_context = self._storage_context(target, environment, resolved_files)

        payload = {
            "target_id": target.id,
            "runtime_type": target.runtime_type,
            "namespace": target.namespace,
            "pvc_names": list(target.pvc_names or []),
            "compose_project": target.compose_project,
            "volume_targets": target.volume_targets,
            "filesystem_paths": list(getattr(target, "filesystem_paths", []) or []),
            "backup_mode": effective_mode,
            "backup_strategy": target.backup_strategy,
            "image": target.runtime_image,
            "command": target.runtime_command,
            "environment": environment,
            "volumes": volumes,
            "network_mode": target.runtime_network_mode,
            "resolved_files": resolved_files,
            "labels": target.labels,
            "storage_context": storage_context,
        }
        payload["command"] = self._native_file_filter_command(payload["command"], target, environment)
        return payload

    def _build_snapshot_list_payload(self, target: BackupTargetRecord) -> Dict[str, Any]:
        environment, volumes, resolved_files = self._resolve_runtime_dependencies(target)
        volumes = self._normalize_runtime_volumes(volumes, target)
        storage_context = self._storage_context(target, environment, resolved_files)
        return {
            "target_id": target.id,
            "runtime_type": target.runtime_type,
            "namespace": target.namespace,
            "pvc_names": list(target.pvc_names or []),
            "compose_project": target.compose_project,
            "filesystem_paths": list(getattr(target, "filesystem_paths", []) or []),
            "image": target.runtime_image,
            "command": "restic snapshots --json",
            "max_log_bytes": self._effective_snapshot_explorer_listing_max_output_bytes(self.get_settings()),
            "cache_generation": self._snapshot_cache_generation(target),
            "environment": environment,
            "volumes": volumes,
            "network_mode": "bridge",
            "resolved_files": resolved_files,
            "labels": target.labels,
            "storage_context": storage_context,
        }

    def _build_snapshot_ls_payload(self, target: BackupTargetRecord, snapshot_id: str, path: str = "") -> Dict[str, Any]:
        return self._build_snapshot_read_payload(
            target=target,
            snapshot_id=self._validate_snapshot_id(snapshot_id),
            path=self._normalize_snapshot_path(path),
            operation="browse",
        )

    def _build_snapshot_dump_payload(self, target: BackupTargetRecord, snapshot_id: str, path: str) -> Dict[str, Any]:
        return self._build_snapshot_read_payload(
            target=target,
            snapshot_id=self._validate_snapshot_id(snapshot_id),
            path=self._normalize_snapshot_path(path),
            operation="dump",
        )

    def _build_snapshot_about_payload(
        self,
        target: BackupTargetRecord,
        snapshot_id: str,
        request_id: str,
    ) -> Dict[str, Any]:
        environment, volumes, resolved_files = self._resolve_runtime_dependencies(target)
        volumes = self._normalize_runtime_volumes(volumes, target)
        storage_context = self._storage_context(target, environment, resolved_files)
        return {
            "target_id": target.id,
            "runtime_type": target.runtime_type,
            "namespace": target.namespace,
            "pvc_names": list(target.pvc_names or []),
            "compose_project": target.compose_project,
            "filesystem_paths": list(getattr(target, "filesystem_paths", []) or []),
            "image": target.runtime_image,
            "command": ["restic", "stats", "--mode", "restore-size", "--json", snapshot_id],
            "environment": environment,
            "volumes": volumes,
            "network_mode": "bridge",
            "resolved_files": resolved_files,
            "labels": target.labels,
            "cache_generation": self._snapshot_cache_generation(target),
            "snapshot_id": snapshot_id,
            "request_id": request_id,
            "schema_version": 1,
            "operation": "about",
            "path": "/",
            "storage_context": storage_context,
        }

    def _build_storage_about_payload(
        self,
        profile: StorageProfileRecord,
        remote_name: str,
        rclone_content: str,
    ) -> Dict[str, Any]:
        """Build the durable ``storage.about`` payload for a profile's remote.

        The payload carries only the validated remote name, the rclone.conf
        secret content needed by the worker runtime, and the runtime image.
        ``resolved_files`` mirrors the ``RCLONE_CONF_CONTENT`` convention so
        the runtime writes and mounts the config as a file; secrets are
        redacted by the worker before any result/log crosses the boundary.
        """
        return {
            "profile_id": profile.id,
            "remote": f"{remote_name}:",
            "environment": {
                "RCLONE_CONF_CONTENT": rclone_content,
                "RCLONE_CONFIG": "/run/secrets/rclone.conf",
            },
            "resolved_files": [
                {
                    "container_path": "/run/secrets/rclone.conf",
                    "content": rclone_content,
                    "secret_id": "",
                    "secret_name": "rclone.conf",
                }
            ],
            "image": None,
            "network_mode": "bridge",
            "labels": profile.labels,
        }

    def _build_snapshot_read_payload(
        self,
        target: BackupTargetRecord,
        snapshot_id: str,
        path: str,
        operation: str,
        request_id: Optional[str] = None,
        max_entries: Optional[int] = None,
        query: Optional[str] = None,
        archive: bool = False,
        max_output_bytes: Optional[int] = None,
    ) -> Dict[str, Any]:
        environment, volumes, resolved_files = self._resolve_runtime_dependencies(target)
        volumes = self._normalize_runtime_volumes(volumes, target)
        storage_context = self._storage_context(target, environment, resolved_files)
        if operation == "browse":
            command = ["restic", "ls", "--json", snapshot_id, path]
        elif operation in {"search", "find"}:
            command = ["restic", "ls", "--json", snapshot_id, path]
        elif operation == "dump" and archive:
            command = ["restic", "dump", "-a", "zip", snapshot_id, path]
        elif operation == "dump":
            command = ["restic", "dump", snapshot_id, path]
        else:
            raise ValueError("unsupported snapshot read operation")
        payload = {
            "target_id": target.id,
            "runtime_type": target.runtime_type,
            "namespace": target.namespace,
            "pvc_names": list(target.pvc_names or []),
            "compose_project": target.compose_project,
            "filesystem_paths": list(getattr(target, "filesystem_paths", []) or []),
            "image": target.runtime_image,
            "command": command,
            "environment": environment,
            "volumes": volumes,
            "network_mode": "bridge",
            "resolved_files": resolved_files,
            "labels": target.labels,
            "cache_generation": self._snapshot_cache_generation(target),
            "storage_context": storage_context,
        }
        if operation in {"browse", "search", "find"}:
            payload["max_log_bytes"] = self._effective_snapshot_explorer_listing_max_output_bytes(
                self.get_settings()
            )
        if request_id is not None:
            payload.update(
                {
                    "request_id": request_id,
                    "schema_version": 1,
                    "operation": operation,
                    "path": path,
                    "snapshot_id": snapshot_id,
                }
            )
        if max_entries is not None:
            payload["max_entries"] = max_entries
        if query is not None:
            payload["query"] = query
        if max_output_bytes is not None:
            payload["max_output_bytes"] = max_output_bytes
        if archive:
            payload["archive"] = True
        return payload

    def _snapshot_cache_generation(self, target: BackupTargetRecord) -> int:
        if self.cache_repository is None:
            return 0
        record = self.cache_repository.get_generation(target.id, self._repository_fingerprint(target))
        try:
            generation = (
                record.get("generation", 0)
                if isinstance(record, dict)
                else getattr(record, "generation", 0)
            )
            return max(0, int(generation)) if record is not None else 0
        except (TypeError, ValueError):
            return 0

    def _build_stats_payload(self, target: BackupTargetRecord) -> Dict[str, Any]:
        environment, volumes, resolved_files = self._resolve_runtime_dependencies(target)
        volumes = self._normalize_runtime_volumes(volumes, target)
        storage_context = self._storage_context(target, environment, resolved_files)
        return {
            "target_id": target.id,
            "runtime_type": target.runtime_type,
            "namespace": target.namespace,
            "pvc_names": list(target.pvc_names or []),
            "compose_project": target.compose_project,
            "filesystem_paths": list(getattr(target, "filesystem_paths", []) or []),
            "image": target.runtime_image,
            "command": "restic stats --mode raw-data --json",
            "stats_modes": list(self.TARGET_STATS_MODES),
            "environment": environment,
            "volumes": volumes,
            "network_mode": target.runtime_network_mode,
            "resolved_files": resolved_files,
            "labels": target.labels,
            "storage_context": storage_context,
        }

    def _build_retention_payload(self, target: BackupTargetRecord) -> Dict[str, Any]:
        environment, volumes, resolved_files = self._resolve_runtime_dependencies(target)
        volumes = self._normalize_runtime_volumes(volumes, target)
        storage_context = self._storage_context(target, environment, resolved_files)
        policy = self._require_retention_policy(target.retention_policy_id) if target.retention_policy_id else None
        if policy is None:
            raise ValueError(f"target {target.id} has no retention policy configured")

        command_parts = build_restic_forget_command(
            keep_last=policy.keep_last,
            keep_hourly=policy.keep_hourly,
            keep_daily=policy.keep_daily,
            keep_weekly=policy.keep_weekly,
            keep_monthly=policy.keep_monthly,
            keep_yearly=policy.keep_yearly,
            prune=policy.prune,
        )

        command = " ".join(command_parts)
        return {
            "target_id": target.id,
            "runtime_type": target.runtime_type,
            "namespace": target.namespace,
            "pvc_names": list(target.pvc_names or []),
            "compose_project": target.compose_project,
            "filesystem_paths": list(getattr(target, "filesystem_paths", []) or []),
            "image": target.runtime_image,
            "command": self._native_file_filter_command(command, target, environment),
            "environment": environment,
            "volumes": volumes,
            "network_mode": target.runtime_network_mode,
            "resolved_files": resolved_files,
            "labels": target.labels,
            "storage_context": storage_context,
        }

    @staticmethod
    def _native_path_parts(value: str) -> list[str]:
        return [part for part in re.split(r"[\\/]+", value) if part]

    @classmethod
    def _is_absolute_native_path(cls, value: str) -> bool:
        if value.startswith("/") and not value.startswith("//"):
            return True
        if re.match(r"^[A-Za-z]:[\\/]", value):
            return True
        if value.startswith("\\\\"):
            parts = cls._native_path_parts(value)
            return len(parts) >= 3 and all(part not in {".", ".."} for part in parts[:2])
        return False

    @classmethod
    def _canonical_native_path(cls, value: str) -> tuple[str, str]:
        text = value.strip()
        if re.match(r"^[A-Za-z]:[\\/]", text):
            comparable = text.replace("\\", "/").rstrip("/") or text
            return "windows", comparable.casefold()
        if text.startswith(("\\\\", "//")):
            comparable = text.replace("\\", "/").rstrip("/") or text
            return "windows", comparable.casefold()
        comparable = text.replace("\\", "/")
        while "//" in comparable and not comparable.startswith("//"):
            comparable = comparable.replace("//", "/")
        return "linux", comparable.rstrip("/") or comparable

    @classmethod
    def _native_path_is_within(cls, child: str, parent: str) -> bool:
        child_flavor, child_norm = cls._canonical_native_path(child)
        parent_flavor, parent_norm = cls._canonical_native_path(parent)
        if child_flavor != parent_flavor:
            return False
        return child_norm == parent_norm or child_norm.startswith(parent_norm.rstrip("/") + "/")

    @classmethod
    def _validate_native_restore_destination(cls, destination: Any, source_paths: List[str]) -> str:
        if not isinstance(destination, str) or not destination.strip():
            raise ValueError("native restore requires an explicit host restore destination")
        value = destination.strip()
        if len(value) > cls.MAX_FILESYSTEM_PATH_LENGTH or "\x00" in value or any(ord(ch) < 32 for ch in value):
            raise ValueError("native restore destination path is invalid")
        if not cls._is_absolute_native_path(value):
            raise ValueError("native restore destination must be an absolute Linux, Windows drive, or UNC path")
        if any(part in {".", ".."} for part in cls._native_path_parts(value)):
            raise ValueError("native restore destination traversal is not allowed")
        for source in source_paths or []:
            if isinstance(source, str) and cls._native_path_is_within(value, source):
                _, target_norm = cls._canonical_native_path(value)
                _, source_norm = cls._canonical_native_path(source)
                if target_norm != source_norm:
                    raise ValueError("native restore destination must not overwrite a configured source path")
        return value

    def _build_restore_payload(
        self,
        target: BackupTargetRecord,
        restore_source: Optional[str],
        restore_target_path: Optional[str],
        dry_run: bool,
        force_overwrite: bool,
        stop_containers: Optional[bool],
        chown: Optional[str],
        layout: Optional[str],
    ) -> Dict[str, Any]:
        environment, volumes, resolved_files = self._resolve_runtime_dependencies(target)
        # S3 ("Eliminar TAR por completo"): a legacy stored non-Restic record
        # must fail before the restore job is emitted; the record itself is
        # never rewritten here, so the failure is loud and the data stays
        # untouched. Environment-sourced RESTORE_BACKUP_STRATEGY values are
        # already overridden below by the record strategy.
        target_strategy = self._normalize_target_backup_strategy(target.backup_strategy)
        defaults = dict(target.restore_defaults)
        if target.runtime_type == "native":
            volumes = {}
            environment.pop("BACKUP_SOURCES", None)
            environment["RESTORE_READ_ONLY_PATHS"] = "[]"
            effective_stop_containers = stop_containers if stop_containers is not None else defaults.get("stop_containers", False)
            if effective_stop_containers:
                raise ValueError("native restore must not stop containers")
            target_path = self._validate_native_restore_destination(
                restore_target_path or defaults.get("target_path") or defaults.get("RESTORE_TARGET_PATH"),
                list(getattr(target, "filesystem_paths", []) or []),
            )
        else:
            volumes = self._normalize_runtime_volumes(volumes, target)
            environment["RESTORE_READ_ONLY_PATHS"] = self._serialize_restore_read_only_paths(volumes)
            effective_stop_containers = stop_containers if stop_containers is not None else defaults.get("stop_containers", False)
            target_path = restore_target_path or defaults.get("target_path") or defaults.get("RESTORE_TARGET_PATH") or "/backup"
        storage_context = self._storage_context(target, environment, resolved_files)
        environment.update({
            "RESTORE_MODE": "true",
            "RESTORE_BACKUP_STRATEGY": target_strategy if target_strategy is not None else target.backup_strategy,
            "RESTORE_DRY_RUN": "true" if dry_run else "false",
            "RESTORE_FORCE_OVERWRITE": "true" if force_overwrite else "false",
            "RESTORE_TARGET_PATH": target_path,
            "RESTORE_LAYOUT": layout or defaults.get("layout") or defaults.get("RESTORE_LAYOUT") or "auto",
            "RESTORE_STOP_CONTAINERS": "true" if effective_stop_containers else "false",
            "RESTORE_STOP_LABEL": "docker-volume-backup.stop-during-backup=true",
        })
        if target.labels.get("BACKUP_CUSTOM_LABEL"):
            environment["RESTORE_CUSTOM_LABEL"] = target.labels["BACKUP_CUSTOM_LABEL"]
        final_source = restore_source or defaults.get("source") or defaults.get("RESTORE_SOURCE")
        if final_source:
            environment["RESTORE_SOURCE"] = final_source
        final_chown = chown or defaults.get("chown") or defaults.get("RESTORE_CHOWN")
        if final_chown:
            environment["RESTORE_CHOWN"] = final_chown
        configured_timeout = defaults.get("timeout_seconds")
        timeout_seconds = (
            self.DEFAULT_RESTORE_RUNTIME_TIMEOUT_SECONDS
            if configured_timeout is None
            else self._validate_restore_timeout(configured_timeout)
        )

        return {
            "target_id": target.id,
            "runtime_type": target.runtime_type,
            "namespace": target.namespace,
            "pvc_names": list(target.pvc_names or []),
            "compose_project": target.compose_project,
            "filesystem_paths": list(getattr(target, "filesystem_paths", []) or []),
            "image": target.runtime_image,
            "command": target.runtime_command,
            "environment": environment,
            "volumes": volumes,
            "network_mode": target.runtime_network_mode,
            "resolved_files": resolved_files,
            "labels": target.labels,
            "storage_context": storage_context,
            "timeout_seconds": timeout_seconds,
        }

    def _resolve_runtime_dependencies(self, target: BackupTargetRecord):
        environment = {}
        volumes = {}
        resolved_files = []
        profile = None
        profile_has_rclone_file = False

        if target.storage_profile_id:
            profile = self._require_storage_profile(target.storage_profile_id)
            environment.update(profile.environment)
            environment.update(self._resolve_secret_refs(profile.secret_refs))
            volumes.update(profile.runtime_volumes)
            resolved_files.extend(self._resolve_file_secret_refs(profile.file_secret_refs))
            profile_has_rclone_file = self._profile_has_rclone_file(profile, resolved_files)
            for file_spec in resolved_files:
                if "rclone" in file_spec.get("secret_name", "").lower() or file_spec.get("container_path", "").endswith("rclone.conf"):
                    environment["RCLONE_CONF_CONTENT"] = file_spec["content"]
                    if "RCLONE_CONFIG" not in environment:
                        environment["RCLONE_CONFIG"] = "/run/secrets/rclone.conf"
                    break

        environment.update(target.runtime_environment)
        volumes.update(target.runtime_volumes)

        if target.backup_strategy == "restic":
            settings = self.get_settings()
            repository, _ = self._resolve_effective_repository(
                target,
                environment,
                settings,
                resolved_files=resolved_files,
            )
            if repository:
                environment["RESTIC_REPOSITORY"] = repository
            if "RESTIC_PASSWORD" not in environment:
                password_secret_id = target.restic_password_secret_id
                if not password_secret_id and settings:
                    password_secret_id = settings.restic_password_secret_id
                if password_secret_id:
                    secret = self.secret_repository.get(password_secret_id)
                    if secret:
                        environment["RESTIC_PASSWORD"] = self.secret_codec.decrypt(secret.ciphertext)
            if settings and settings.rclone_conf_secret_id and not profile_has_rclone_file:
                existing_paths = {f["container_path"] for f in resolved_files}
                rclone_path = "/run/secrets/rclone.conf"
                if rclone_path not in existing_paths:
                    secret = self.secret_repository.get(settings.rclone_conf_secret_id)
                    if secret:
                        rclone_content = self.secret_codec.decrypt(secret.ciphertext)
                        resolved_files.append({
                            "container_path": rclone_path,
                            "content": rclone_content,
                            "secret_id": secret.id,
                            "secret_name": secret.name,
                        })
                        environment["RCLONE_CONFIG"] = rclone_path
                        environment["RCLONE_CONF_CONTENT"] = rclone_content

        return environment, volumes, resolved_files

    def get_settings(self) -> Optional[SettingsRecord]:
        if not self.settings_repository:
            return None
        return self.settings_repository.get()

    def update_settings(
        self,
        restic_repository_base: Optional[str] = None,
        restic_password_secret_id: Optional[str] = None,
        rclone_conf_secret_id: Optional[str] = None,
        global_cron_expression: Optional[str] = None,
        control_plane_public_url: Optional[str] = None,
        snapshot_explorer_listing_max_output_bytes: Optional[int] = None,
        job_log_maintenance_enabled: Optional[bool] = None,
        job_log_archive_after_days: Any = None,
        job_log_retention_days: Any = None,
        job_log_quota_gib: Any = SETTINGS_UNSET,
        job_log_quota_enabled: Optional[bool] = None,
    ) -> SettingsRecord:
        if not self.settings_repository:
            raise ValueError("settings repository not configured")
        normalized_listing_limit = self._validate_snapshot_explorer_listing_max_output_bytes(
            snapshot_explorer_listing_max_output_bytes,
        )
        normalized_maintenance_enabled = self._validate_job_log_maintenance_enabled(job_log_maintenance_enabled)
        normalized_archive_days = self._validate_job_log_maintenance_days(
            job_log_archive_after_days, "job_log_archive_after_days"
        )
        normalized_retention_days = self._validate_job_log_maintenance_days(
            job_log_retention_days, "job_log_retention_days"
        )
        normalized_quota_gib = self._validate_job_log_quota_gib(job_log_quota_gib)
        normalized_quota_enabled = self._validate_job_log_quota_enabled(job_log_quota_enabled)
        existing = self.settings_repository.get() or SettingsRecord()
        if restic_repository_base is not None:
            existing.restic_repository_base = restic_repository_base
        if restic_password_secret_id is not None:
            if restic_password_secret_id:
                self._require_secret(restic_password_secret_id)
            existing.restic_password_secret_id = restic_password_secret_id or None
        if rclone_conf_secret_id is not None:
            if rclone_conf_secret_id:
                secret = self._require_secret(rclone_conf_secret_id)
                if secret.secret_type != "file":
                    raise ValueError("rclone conf secret must be of type 'file'")
                existing.rclone_conf_secret_id = rclone_conf_secret_id or None
        if global_cron_expression is not None:
            existing.global_cron_expression = global_cron_expression.strip() or None
        if control_plane_public_url is not None:
            existing.control_plane_public_url = control_plane_public_url.strip()
        if normalized_listing_limit is not None:
            existing.snapshot_explorer_listing_max_output_bytes = normalized_listing_limit
        if normalized_maintenance_enabled is not None:
            existing.job_log_maintenance_enabled = normalized_maintenance_enabled
        if normalized_archive_days is not None:
            existing.job_log_archive_after_days = normalized_archive_days
        if normalized_retention_days is not None:
            existing.job_log_retention_days = normalized_retention_days
        if normalized_quota_gib is not SETTINGS_UNSET:
            # An omitted PATCH keeps the stored quota; an explicit null value
            # disables quota enforcement.
            existing.job_log_quota_gib = normalized_quota_gib
        if normalized_quota_enabled is not None:
            # T3 S5: an omitted PATCH key never unsets the explicit quota flag,
            # so a later retention toggle preserves the prior quota state.
            existing.job_log_quota_enabled = normalized_quota_enabled
        if (
            existing.job_log_maintenance_enabled
            and existing.job_log_archive_after_days >= existing.job_log_retention_days
        ):
            raise ValueError(
                "job_log_archive_after_days must be less than job_log_retention_days "
                f"({existing.job_log_archive_after_days} >= {existing.job_log_retention_days})"
            )
        existing.updated_at = utcnow()
        return self.settings_repository.save(existing)

    def create_storage_profile(
        self,
        name: str,
        backend_type: str,
        environment: Optional[Dict[str, str]] = None,
        secret_refs: Optional[Dict[str, str]] = None,
        file_secret_refs: Optional[Dict[str, str]] = None,
        runtime_volumes: Optional[Dict[str, Dict[str, str]]] = None,
        labels: Optional[Dict[str, str]] = None,
    ) -> StorageProfileRecord:
        normalized_file_secret_refs = file_secret_refs or {}
        self._validate_storage_profile_file_secret_refs(
            backend_type=backend_type,
            file_secret_refs=normalized_file_secret_refs,
        )
        profile = StorageProfileRecord(
            name=name,
            backend_type=backend_type,
            environment=environment or {},
            secret_refs=secret_refs or {},
            file_secret_refs=normalized_file_secret_refs,
            runtime_volumes=runtime_volumes or {},
            labels=labels or {},
        )
        return self.storage_profile_repository.save(profile)

    def update_storage_profile(
        self,
        profile_id: str,
        name: Optional[str] = None,
        backend_type: Optional[str] = None,
        environment: Optional[Dict[str, str]] = None,
        secret_refs: Optional[Dict[str, str]] = None,
        file_secret_refs: Optional[Dict[str, str]] = None,
        runtime_volumes: Optional[Dict[str, Dict[str, str]]] = None,
        labels: Optional[Dict[str, str]] = None,
    ) -> StorageProfileRecord:
        existing = self.storage_profile_repository.get(profile_id)
        if not existing:
            raise ValueError("storage profile not found")
        if name is not None:
            existing.name = name
        if backend_type is not None:
            existing.backend_type = backend_type
        if environment is not None:
            existing.environment = environment
        if secret_refs is not None:
            existing.secret_refs = secret_refs
        if file_secret_refs is not None:
            self._validate_storage_profile_file_secret_refs(
                backend_type=existing.backend_type,
                file_secret_refs=file_secret_refs,
            )
            existing.file_secret_refs = file_secret_refs
        if runtime_volumes is not None:
            existing.runtime_volumes = runtime_volumes
        if labels is not None:
            existing.labels = labels
        existing.updated_at = utcnow()
        return self.storage_profile_repository.save(existing)

    def delete_storage_profile(self, profile_id: str) -> bool:
        return self.storage_profile_repository.delete(profile_id)

    def create_retention_policy(
        self,
        name: str,
        keep_last: Optional[int] = None,
        keep_hourly: Optional[int] = None,
        keep_daily: Optional[int] = None,
        keep_weekly: Optional[int] = None,
        keep_monthly: Optional[int] = None,
        keep_yearly: Optional[int] = None,
        prune: bool = True,
        labels: Optional[Dict[str, str]] = None,
    ) -> RetentionPolicyRecord:
        policy = RetentionPolicyRecord(
            name=name,
            keep_last=keep_last,
            keep_hourly=keep_hourly,
            keep_daily=keep_daily,
            keep_weekly=keep_weekly,
            keep_monthly=keep_monthly,
            keep_yearly=keep_yearly,
            prune=prune,
            labels=labels or {},
        )
        return self.retention_policy_repository.save(policy)

    def create_secret(
        self,
        name: str,
        scope: str,
        secret_type: str,
        plaintext: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SecretRecord:
        normalized_secret_type = (secret_type or "generic").strip().lower()
        if normalized_secret_type not in self.SUPPORTED_SECRET_TYPES:
            raise ValueError(
                f"unsupported secret_type: {normalized_secret_type}. supported values: "
                + ", ".join(sorted(self.SUPPORTED_SECRET_TYPES))
            )
        secret = SecretRecord(
            name=name,
            scope=scope,
            secret_type=normalized_secret_type,
            ciphertext=self.secret_codec.encrypt(plaintext),
            key_version=getattr(self.secret_codec, "key_version", "v1"),
            metadata=metadata or {},
        )
        return self.secret_repository.save(secret)

    def list_storage_profiles(self) -> List[StorageProfileRecord]:
        return self.storage_profile_repository.list()

    def list_retention_policies(self) -> List[RetentionPolicyRecord]:
        return self.retention_policy_repository.list()

    def list_secrets(self) -> List[SecretRecord]:
        return self.secret_repository.list()

    def get_secret(self, secret_id: str) -> SecretRecord:
        return self._require_secret(secret_id)

    def update_secret(self, secret_id: str, plaintext: Optional[str] = None, name: Optional[str] = None) -> SecretRecord:
        secret = self._require_secret(secret_id)
        if name is not None:
            secret.name = name.strip() or secret.name
        if plaintext is not None and plaintext != "":
            secret.ciphertext = self.secret_codec.encrypt(plaintext)
            secret.key_version = getattr(self.secret_codec, "key_version", "v1")
        secret.updated_at = utcnow()
        return self.secret_repository.save(secret)

    SUPPORTED_NOTIFICATION_CHANNEL_TYPES = frozenset({"webhook", "smtp"})
    NOTIFICATION_CHANNEL_NAME_MAX_LENGTH = 100
    MAX_NOTIFICATION_PAYLOAD_BYTES = 8192
    NOTIFICATION_DELIVERY_TIMEOUT_SECONDS = 5
    SMTP_LOG_PREVIEW_MAX_LINES = 50
    SMTP_LOG_PREVIEW_MAX_BYTES = 4096
    SMTP_LOG_PREVIEW_SIDE_LINES = 24
    SMTP_LOG_PREVIEW_ERROR_RESERVE_BYTES = 2048
    SMTP_LOG_PREVIEW_OMISSION_MARKER = "Contenido omitido"
    SMTP_SECURITY_MODES = frozenset({"starttls", "ssl", "none"})
    # Synthetic constants for the SMTP test email: it renders the real report
    # template with clearly fictitious TESTING data so administrators can
    # preview the layout without running a backup or reading real logs.
    SMTP_TEST_REPORT_TESTING_TITLE = "PRUEBA / TESTING"
    SMTP_TEST_REPORT_SUBJECT = "PRUEBA / TESTING: reporte de backup fallido (datos ficticios)"
    SMTP_TEST_SAMPLE_LOG_NOTICE = "=== PRUEBA / TESTING - Datos ficticios; no se ha ejecutado un backup real ==="
    SMTP_TEST_SAMPLE_JOB_ID = "TESTING-preview-job-0001"
    SMTP_TEST_SAMPLE_TARGET_ID = "TESTING-target-ejemplo"
    SMTP_TEST_SAMPLE_STARTED_AT = "2025-01-15T08:14:14+00:00"
    SMTP_TEST_SAMPLE_FINISHED_AT = "2025-01-15T08:39:39+00:00"
    SMTP_EMAIL_PATTERN = re.compile(
        r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@"
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
    )

    @staticmethod
    def _require_notification_channel_repository(repository):
        if repository is None:
            raise ValueError("notification channel repository not configured")
        return repository

    @classmethod
    def _validate_notification_channel_config(cls, channel_type: str, config: Any) -> Dict[str, Any]:
        if not isinstance(config, dict):
            raise ValueError("notification channel config must be an object")

        if channel_type == "webhook":
            unknown = set(config) - {"url"}
            if unknown:
                raise ValueError(f"unsupported webhook config field: {sorted(unknown)[0]}")
            url = config.get("url")
            if not isinstance(url, str) or not url.strip() or len(url) > 2048:
                raise ValueError("webhook URL is required and must be at most 2048 characters")
            try:
                parsed = urlsplit(url.strip())
                hostname = parsed.hostname
                _ = parsed.port
            except ValueError as exc:
                raise ValueError("webhook URL is invalid") from exc
            if parsed.scheme not in {"http", "https"} or not hostname:
                raise ValueError("webhook URL must be an absolute HTTP or HTTPS URL")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("webhook URL must not contain user information")
            if parsed.fragment:
                raise ValueError("webhook URL must not contain a fragment")
            return {"url": url.strip()}

        allowed = {"host", "port", "from", "to", "security", "username", "password"}
        unknown = set(config) - allowed
        if unknown:
            raise ValueError(f"unsupported SMTP config field: {sorted(unknown)[0]}")
        host = config.get("host")
        if not isinstance(host, str) or not host.strip() or any(char.isspace() for char in host):
            raise ValueError("SMTP host is required")
        port = config.get("port", 587)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("SMTP port must be an integer between 1 and 65535")
        sender = config.get("from")
        if not cls._is_notification_email(sender):
            raise ValueError("SMTP sender must be a valid email address")
        recipients = config.get("to")
        if not isinstance(recipients, list) or not recipients or any(
            not cls._is_notification_email(recipient) for recipient in recipients
        ):
            raise ValueError("SMTP recipients must be a non-empty list of valid email addresses")
        security = config.get("security", "starttls")
        if not isinstance(security, str) or security not in cls.SMTP_SECURITY_MODES:
            raise ValueError("SMTP security must be starttls, ssl, or none")
        username = config.get("username")
        password = config.get("password")
        if username is not None and (not isinstance(username, str) or "\r" in username or "\n" in username):
            raise ValueError("SMTP username is invalid")
        if password is not None and not isinstance(password, str):
            raise ValueError("SMTP password is invalid")
        if bool(username) != bool(password):
            raise ValueError("SMTP username and password must be configured together")
        normalized = {
            "host": host.strip(),
            "port": port,
            "from": sender.strip(),
            "to": [recipient.strip() for recipient in recipients],
            "security": security,
        }
        if username:
            normalized["username"] = username
            normalized["password"] = password
        return normalized

    @classmethod
    def _is_notification_email(cls, value: Any) -> bool:
        if not isinstance(value, str) or len(value) > 254 or "\r" in value or "\n" in value:
            return False
        return bool(cls.SMTP_EMAIL_PATTERN.fullmatch(value.strip()))

    def _notification_channel_config(self, channel: NotificationChannelRecord) -> Dict[str, Any]:
        try:
            decoded = json.loads(self.secret_codec.decrypt(channel.config_ciphertext))
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("notification channel configuration could not be decrypted") from exc
        return self._validate_notification_channel_config(channel.channel_type, decoded)

    def create_notification_channel(
        self,
        name: str,
        channel_type: str,
        config: Dict[str, Any],
        enabled: bool = True,
    ) -> NotificationChannelRecord:
        repository = self._require_notification_channel_repository(self.notification_channel_repository)
        normalized_name = name.strip() if isinstance(name, str) else ""
        if not normalized_name or len(normalized_name) > self.NOTIFICATION_CHANNEL_NAME_MAX_LENGTH:
            raise ValueError("notification channel name is required and must be at most 100 characters")
        normalized_type = channel_type.strip().lower() if isinstance(channel_type, str) else ""
        if normalized_type not in self.SUPPORTED_NOTIFICATION_CHANNEL_TYPES:
            raise ValueError("unsupported notification channel type")
        if not isinstance(enabled, bool):
            raise ValueError("notification channel enabled must be a boolean")
        normalized_config = self._validate_notification_channel_config(normalized_type, config)
        encrypted_config = self.secret_codec.encrypt(
            json.dumps(normalized_config, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        )
        record = NotificationChannelRecord(
            name=normalized_name,
            channel_type=normalized_type,
            config_ciphertext=encrypted_config,
            key_version=getattr(self.secret_codec, "key_version", "v1"),
            enabled=enabled,
        )
        return repository.save(record)

    def list_notification_channels(self) -> List[NotificationChannelRecord]:
        repository = self._require_notification_channel_repository(self.notification_channel_repository)
        return repository.list()

    def get_notification_channel(self, channel_id: str) -> Optional[NotificationChannelRecord]:
        repository = self._require_notification_channel_repository(self.notification_channel_repository)
        return repository.get(channel_id)

    def notification_channel_public_view(self, channel: NotificationChannelRecord) -> Dict[str, Any]:
        config = self._notification_channel_config(channel)
        if channel.channel_type == "webhook":
            parsed = urlsplit(config["url"])
            host = parsed.hostname or ""
            if parsed.port:
                host = f"{host}:{parsed.port}"
            config_summary = {"destination": f"{parsed.scheme}://{host}", "url_configured": True}
        else:
            config_summary = {
                "host": config["host"],
                "port": config["port"],
                "from": config["from"],
                "to": list(config["to"]),
                "security": config["security"],
                "authentication_configured": bool(config.get("username") and config.get("password")),
            }
        return {
            "id": channel.id,
            "name": channel.name,
            "channel_type": channel.channel_type,
            "enabled": channel.enabled,
            "config_summary": config_summary,
            "created_at": channel.created_at,
            "updated_at": channel.updated_at,
        }

    def send_test_notification_email(
        self,
        channel_id: str,
        recipients: Any = SMTP_TEST_RECIPIENTS_OMITTED,
    ) -> Dict[str, Any]:
        channel = self.get_notification_channel(channel_id)
        if channel is None:
            raise ValueError("notification channel not found")
        if channel.channel_type != "smtp":
            raise ValueError("test email is only supported for SMTP channels")

        config = self._notification_channel_config(channel)
        recipient_override = (
            None if recipients is SMTP_TEST_RECIPIENTS_OMITTED else self._normalize_test_recipients(recipients)
        )
        actual_recipients = list(config["to"]) if recipient_override is None else list(recipient_override)
        # Preview of the real backup-failure report template with clearly
        # fictitious TESTING data; the event stays notification.test.
        self._send_notification_channel(
            channel,
            self._smtp_test_report_payload(channel.name),
            subject=self.SMTP_TEST_REPORT_SUBJECT,
            email_log_lines=self._smtp_test_sample_log_lines(),
            recipient_override=recipient_override,
            report_template_testing=True,
        )
        return {"recipients": actual_recipients}

    def _normalize_test_recipients(self, recipients: Any) -> List[str]:
        if not isinstance(recipients, list):
            raise ValueError("test recipients must be a non-empty list of valid email addresses")
        normalized: List[str] = []
        for value in recipients:
            if not self._is_notification_email(value):
                raise ValueError("test recipients must be a non-empty list of valid email addresses")
            address = str(value).strip()
            if address not in normalized:
                normalized.append(address)
        if not normalized:
            raise ValueError("test recipients must be a non-empty list of valid email addresses")
        return normalized

    def _smtp_test_report_payload(self, channel_name: str) -> Dict[str, Any]:
        """Synthetic fictitious payload that keeps the notification.test event but
        drives the shared backup-failure HTML/plain template so administrators
        preview the real report layout without running a backup."""
        return {
            "event": "notification.test",
            "channel_name": channel_name,
            "message": "Correo de prueba con datos ficticios: no se ha ejecutado un backup real.",
            "job_id": self.SMTP_TEST_SAMPLE_JOB_ID,
            "target_id": self.SMTP_TEST_SAMPLE_TARGET_ID,
            "target_name": "target de ejemplo",
            "worker_name": "worker de ejemplo",
            "host_name": "servidor-demo.example.test",
            "command": "backup.run",
            "status": "failed",
            "started_at": self.SMTP_TEST_SAMPLE_STARTED_AT,
            "finished_at": self.SMTP_TEST_SAMPLE_FINISHED_AT,
            "summary": {
                "error": "PRUEBA / TESTING - Error ficticio de ejemplo (datos de ejemplo)",
                "status_code": 1,
                "state": "fallido (ejemplo)",
                "source": "ejemplo",
                "recovery": "Ejemplo ficticio: revisa la configuración del target y vuelve a ejecutar el backup.",
                "diagnostic_code": "TESTING-000",
                "diagnostic_category": "prueba",
                "diagnostic_message": "Mensaje de diagnóstico ficticio con datos de ejemplo para la vista previa.",
            },
        }

    def _smtp_test_sample_log_lines(self) -> List[str]:
        """Synthetic benign log demonstrating the retained-log preview with an
        omitted middle, so the sample attachment never contains real output."""
        lines = [self.SMTP_TEST_SAMPLE_LOG_NOTICE]
        lines.extend(f"INFO: paso {index}: operación ficticia de ejemplo completada" for index in range(1, 51))
        lines.append("ERROR: error ficticio de ejemplo para la vista previa de la plantilla")
        lines.extend(f"INFO: cierre {index}: operación ficticia de ejemplo completada" for index in range(51, 71))
        return lines

    def update_notification_channel(
        self,
        channel_id: str,
        name: Optional[str] = None,
        channel_type: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
        enabled: Optional[bool] = None,
    ) -> NotificationChannelRecord:
        repository = self._require_notification_channel_repository(self.notification_channel_repository)
        existing = repository.get(channel_id)
        if existing is None:
            raise ValueError("notification channel not found")
        new_type = (channel_type.strip().lower() if isinstance(channel_type, str) else channel_type) or existing.channel_type
        if new_type not in self.SUPPORTED_NOTIFICATION_CHANNEL_TYPES:
            raise ValueError("unsupported notification channel type")
        if enabled is not None and not isinstance(enabled, bool):
            raise ValueError("notification channel enabled must be a boolean")
        current_config = self._notification_channel_config(existing)
        if config is not None:
            if not isinstance(config, dict):
                raise ValueError("notification channel config must be an object")
            current_config = current_config if new_type != existing.channel_type else {**current_config, **config}
            if new_type != existing.channel_type:
                current_config = config
        normalized_config = self._validate_notification_channel_config(new_type, current_config)
        if name is not None:
            normalized_name = name.strip() if isinstance(name, str) else ""
            if not normalized_name or len(normalized_name) > self.NOTIFICATION_CHANNEL_NAME_MAX_LENGTH:
                raise ValueError("notification channel name is required and must be at most 100 characters")
            existing.name = normalized_name
        existing.channel_type = new_type
        existing.config_ciphertext = self.secret_codec.encrypt(
            json.dumps(normalized_config, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        )
        existing.key_version = getattr(self.secret_codec, "key_version", "v1")
        if enabled is not None:
            existing.enabled = enabled
        existing.updated_at = utcnow()
        return repository.save(existing)

    def delete_notification_channel(self, channel_id: str) -> bool:
        repository = self._require_notification_channel_repository(self.notification_channel_repository)
        if repository.get(channel_id) is None:
            return False
        return repository.delete(channel_id)

    def _schedule_failed_backup_notifications(self, job: JobRecord) -> None:
        if job.command != "backup.run" or JobStatus.normalize(job.status) != JobStatus.FAILED:
            return
        if self.notification_channel_repository is None:
            return
        try:
            notification_job = copy.deepcopy(job)
            thread = threading.Thread(
                target=self._deliver_failed_backup_notifications,
                args=(notification_job,),
                daemon=True,
                name=f"backup-notification-{str(job.id)[:32]}",
            )
            thread.start()
        except Exception as exc:
            logger.warning("Failed backup notification dispatch failed (%s)", type(exc).__name__)

    def _build_failure_notification_payload(self, job: JobRecord) -> Dict[str, Any]:
        safe_summary = self._safe_result_summary(job)
        summary: Dict[str, Any] = {}
        for key in (
            "error",
            "status_code",
            "state",
            "source",
            "recovery",
            "diagnostic_code",
            "diagnostic_category",
            "diagnostic_message",
        ):
            value = safe_summary.get(key)
            if isinstance(value, str):
                max_length = 2048 if key == "error" else 512
                summary[key] = self._redact_job_text(value, self._job_sensitive_values(job))[:max_length]
            elif isinstance(value, (int, float, bool)) or value is None:
                if value is not None:
                    summary[key] = value

        # The shared payload stays a bounded safe summary without log lines; the
        # already-redacted retained job log only travels to SMTP channels as an
        # email preview and TXT attachment.
        payload = {
            "event": "backup.failed",
            "job_id": str(job.id)[:128],
            "target_id": str(job.target_id)[:128] if job.target_id else None,
            "command": "backup.run",
            "status": JobStatus.FAILED,
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "summary": summary,
        }
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(serialized) > self.MAX_NOTIFICATION_PAYLOAD_BYTES:
            error = summary.get("error")
            payload["summary"] = {"error": error[:512]} if isinstance(error, str) else {}
            serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(serialized) > self.MAX_NOTIFICATION_PAYLOAD_BYTES:
            payload["summary"] = {}
        return payload

    def _build_failure_email_context(self, job: JobRecord) -> Dict[str, str]:
        """Resolve display names for SMTP without expanding the webhook payload."""
        context: Dict[str, str] = {}
        secrets = self._job_sensitive_values(job)
        worker_repository = self.worker_repository
        target_repository = self.target_repository
        try:
            worker = worker_repository.get(job.worker_id) if worker_repository else None
        except Exception:
            worker = None
        try:
            target = target_repository.get(job.target_id) if target_repository and job.target_id else None
        except Exception:
            target = None

        for key, value in (
            ("worker_name", getattr(worker, "name", None)),
            ("host_name", getattr(worker, "host_name", None)),
            ("target_name", getattr(target, "name", None)),
        ):
            if isinstance(value, str) and value.strip():
                normalized = re.sub(r"[\x00-\x1f\x7f]+", " ", value).strip()
                context[key] = self._redact_job_text(normalized, secrets)[:256]
        return context

    def _deliver_failed_backup_notifications(self, job: JobRecord) -> None:
        repository = self.notification_channel_repository
        if repository is None or job.command != "backup.run" or JobStatus.normalize(job.status) != JobStatus.FAILED:
            return
        try:
            channels = repository.list()
            payload = self._build_failure_notification_payload(job)
            email_context = self._build_failure_email_context(job)
            # Already-redacted retained log for the email preview and TXT attachment.
            email_log_lines = self._bounded_job_log_lines(job)
        except Exception as exc:
            logger.warning("Failed backup notification preparation failed (%s)", type(exc).__name__)
            return

        for channel in channels:
            if not channel.enabled:
                continue
            try:
                if not repository.claim_delivery_attempt(job.id, channel.id):
                    continue
                if channel.channel_type == "smtp":
                    self._send_notification_channel(
                        channel,
                        payload,
                        email_log_lines=email_log_lines or None,
                        email_context=email_context,
                    )
                else:
                    self._send_notification_channel(channel, payload)
            except Exception as exc:
                logger.warning(
                    "Notification delivery failed for channel %s (%s)",
                    channel.id,
                    type(exc).__name__,
                )

    @staticmethod
    def _utf8_slice(text: str, max_bytes: int) -> str:
        """Truncate text to at most max_bytes of UTF-8, never mid-character."""
        if max_bytes <= 0:
            return ""
        encoded = text.encode("utf-8")
        if len(encoded) <= max_bytes:
            return text
        return encoded[:max_bytes].decode("utf-8", errors="ignore")

    def _smtp_log_attachment_name(self, job_id: Any) -> str:
        safe_job_id = re.sub(r"[^A-Za-z0-9._-]+", "-", str(job_id or "job"))[:64].strip("-.") or "job"
        return f"backup-{safe_job_id}.log.txt"

    def _smtp_log_preview_lines(self, email_log_lines: Any) -> List[str]:
        """Bounded first/last preview of an already-redacted job log for email bodies.

        Keeps at most SMTP_LOG_PREVIEW_SIDE_LINES lines on each side within the byte
        budget, always preserving the last ERROR line even with huge Unicode lines.
        """
        raw_lines = email_log_lines if isinstance(email_log_lines, list) else []
        lines = [line for line in raw_lines if isinstance(line, str)]
        if not lines:
            return []
        marker = self.SMTP_LOG_PREVIEW_OMISSION_MARKER
        error_index = max(
            (index for index, line in enumerate(lines) if "ERROR" in line.upper()), default=-1
        )
        error_line = ""
        if error_index >= 0:
            error_line = self._utf8_slice(lines[error_index], self.SMTP_LOG_PREVIEW_ERROR_RESERVE_BYTES)
        marker_cost = len(marker.encode("utf-8")) + 1
        reserved_cost = (len(error_line.encode("utf-8")) + 1) if error_index >= 0 else 0
        side_budget = max(0, (self.SMTP_LOG_PREVIEW_MAX_BYTES - marker_cost - reserved_cost - 2) // 2)
        side_max = self.SMTP_LOG_PREVIEW_SIDE_LINES

        head: List[str] = []
        head_bytes = 0
        head_end = -1
        head_partial = False
        for index in range(min(side_max, len(lines))):
            remaining = side_budget - head_bytes
            piece = self._utf8_slice(lines[index], remaining - 1)
            if not piece:
                break
            head.append(piece)
            head_bytes += len(piece.encode("utf-8"))
            head_end = index
            if piece != lines[index]:
                head_partial = True
                break

        tail: List[str] = []
        tail_bytes = 0
        tail_start = len(lines)
        tail_partial = False
        cursor = len(lines) - 1
        # The newest line is always represented, truncated only when huge.
        if cursor > head_end:
            piece = self._utf8_slice(lines[cursor], side_budget)
            if piece:
                tail.append(piece)
                tail_partial = piece != lines[cursor]
                tail_bytes += len(piece.encode("utf-8")) + 1
                tail_start = cursor
                cursor -= 1
        while cursor > head_end and len(tail) < side_max and not tail_partial:
            cost = len(lines[cursor].encode("utf-8")) + 1
            if tail_bytes + cost > side_budget:
                break
            tail.append(lines[cursor])
            tail_bytes += cost
            tail_start = cursor
            cursor -= 1

        tail.reverse()
        preview: List[str] = []
        preview.extend(head)
        if head_end + 1 < tail_start or head_partial or tail_partial:
            preview.append(marker)
        preview.extend(tail)
        if error_index >= 0 and head_end < error_index < tail_start:
            preview.append(error_line)
        return preview

    @staticmethod
    def _failure_email_reason(summary: Any, preview_lines: List[str]) -> str:
        summary = summary if isinstance(summary, dict) else {}
        for key in ("error", "diagnostic_message"):
            value = summary.get(key)
            if isinstance(value, str) and value.strip():
                value = value.strip()
                return value[:512] + ("..." if len(value) > 512 else "")

        for line in reversed(preview_lines):
            if not isinstance(line, str) or line == ControlPlaneService.SMTP_LOG_PREVIEW_OMISSION_MARKER:
                continue
            try:
                parsed = json.loads(line)
            except (TypeError, ValueError):
                parsed = None
            if isinstance(parsed, dict) and parsed.get("message_type") == "exit_error":
                message = parsed.get("message")
                if isinstance(message, str) and message.strip():
                    message = message.strip()
                    return message[:512] + ("..." if len(message) > 512 else "")
            if re.search(r"\b(?:fatal|error|failed|failure)\b|\b[A-Za-z_]\w*(?:Error|Exception):", line, re.IGNORECASE):
                line = line.strip()
                return line[:512] + ("..." if len(line) > 512 else "")
        if preview_lines:
            return "No se recibió un detalle del error; revisa el registro adjunto."
        return "No se recibió un detalle del error."

    def _smtp_plain_email_text(
        self,
        payload: Dict[str, Any],
        control_plane_url: str,
        preview: List[str],
        attachment_name: str,
        testing: bool = False,
    ) -> str:
        """Readable plain-text alternative shared by real failures and the SMTP test preview."""
        job_id = payload.get("job_id", "unknown")
        target_id = payload.get("target_id", "")
        target_name = payload.get("target_name", "")
        host_name = payload.get("host_name", "")
        worker_name = payload.get("worker_name", "")
        target_display = target_name or target_id
        target_display = f" ({target_display})" if target_display and target_display != "None" else ""
        summary = payload.get("summary") or {}
        failure_reason = self._failure_email_reason(summary, preview)
        if testing:
            plain_text = (
                "PRUEBA / TESTING - Datos ficticios: no se ha ejecutado un backup real.\n"
                "Las fechas y los datos solo son de ejemplo para previsualizar la plantilla.\n\n"
                f"Backup fallido (simulado): {job_id}{target_display}\n"
            )
        else:
            plain_text = f"Backup fallido: {job_id}{target_display}\n"
        plain_text += f"\nQué falló: {failure_reason}\n"
        if host_name:
            plain_text += f"Servidor / host: {host_name}\n"
        if worker_name:
            plain_text += f"Agente: {worker_name}\n"
        if target_display:
            plain_text += f"Target: {target_name or target_id}\n"
            if target_name and target_id and str(target_name) != str(target_id):
                plain_text += f"ID del target: {target_id}\n"
        if control_plane_url:
            plain_text += f"Ver detalles: {control_plane_url}/#/jobs\n"
        diag_msg = summary.get("diagnostic_message", "")
        if diag_msg and diag_msg != failure_reason:
            plain_text += f"Diagnóstico: {diag_msg}\n"
        recovery = summary.get("recovery", "")
        if recovery:
            plain_text += f"Recuperación: {recovery}\n"
        # Bounded first/last preview; the full retained log goes as attachment.
        if preview:
            plain_text += "\nRegistro de error:\n"
            for line in preview:
                plain_text += f"{line}\n"
            if attachment_name:
                plain_text += f"El registro completo va en el archivo adjunto {attachment_name}\n"
        return plain_text

    @staticmethod
    def _escape_html(text: str) -> str:
        """Minimal HTML escaping."""
        return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;"))

    def _build_html_email_body(
        self,
        payload: Dict[str, Any],
        control_plane_url: str,
        log_preview: Optional[List[str]] = None,
        attachment_name: Optional[str] = None,
        testing: bool = False,
    ) -> str:
        """Build a professional HTML email body for backup failure notifications.

        With `testing=True` (only the SMTP test path), the same layout, link and
        log styling is rendered but the header, caption and a banner clearly
        label the email as PRUEBA / TESTING with fictitious data.
        """
        job_id = payload.get("job_id", "unknown")
        target_id = payload.get("target_id", "unknown")
        started_at = payload.get("started_at", "")
        finished_at = payload.get("finished_at", "")
        summary = payload.get("summary") or {}
        status_code = summary.get("status_code")
        state = summary.get("state", "")
        source = summary.get("source", "")
        recovery = summary.get("recovery", "")
        diag_code = summary.get("diagnostic_code", "")
        diag_category = summary.get("diagnostic_category", "")
        diag_message = summary.get("diagnostic_message", "")
        target_name = payload.get("target_name", "")
        host_name = payload.get("host_name", "")
        worker_name = payload.get("worker_name", "")

        # Bounded first/last preview of the already-redacted job log. The shared
        # payload never carries log_lines, so the preview arrives separately.
        preview_lines = [str(line) for line in (log_preview or []) if isinstance(line, str)]
        failure_reason = self._failure_email_reason(summary, preview_lines)

        # Build log section
        log_html = ""
        if preview_lines:
            log_rows = ""
            for line in preview_lines:
                row_color = "#adb5bd" if line == self.SMTP_LOG_PREVIEW_OMISSION_MARKER else "#495057"
                safe_line = self._escape_html(str(line))
                log_rows += f'<div style="padding:2px 0;font-family:monospace;font-size:12px;line-height:1.5;color:{row_color};white-space:pre-wrap;word-break:break-all;">{safe_line}</div>'
            attachment_note = ""
            if attachment_name:
                note_text = f"El registro completo va en el archivo adjunto {attachment_name}"
                attachment_note = f'<div style="padding:10px 12px;border-top:1px solid #dee2e6;background:#f8f9fa;font-size:12px;color:#495057;">{self._escape_html(note_text)}</div>'
            log_html = f'''<div style="margin-top:16px;border:1px solid #dee2e6;border-radius:4px;overflow:hidden;">
              <div style="background:#f8f9fa;padding:8px 12px;font-size:12px;font-weight:600;color:#495057;border-bottom:1px solid #dee2e6;">Registro de error</div>
              <div style="padding:12px;max-height:320px;overflow-y:auto;background:#fff;font-family:monospace;font-size:12px;line-height:1.5;">{log_rows}</div>
              {attachment_note}
            </div>'''

        # Build job detail link; only absolute http(s) URLs are trusted here
        detail_url = ""
        if control_plane_url:
            base = (control_plane_url or "").strip().rstrip("/")
            if urlsplit(base).scheme.lower() in ("http", "https"):
                detail_url = f"{self._escape_html(base)}/#/jobs"
        else:
            detail_url = ""

        # Build diagnostic badge if present
        diag_badge = ""
        if diag_category or diag_code:
            badge_text = f"{diag_code}" if diag_code else diag_category
            diag_badge = f'<span style="display:inline-block;padding:2px 10px;border-radius:12px;font-size:12px;font-weight:600;color:#fff;background:#dc3545;vertical-align:middle;margin-left:8px;">{self._escape_html(badge_text)}</span>'

        failure_html = f'<div style="margin:0 0 18px;padding:14px 16px;background:#f8d7da;border-left:4px solid #dc3545;border-radius:4px;color:#721c24;line-height:1.5;"><strong>Qué falló:</strong> {self._escape_html(failure_reason)}{diag_badge}</div>'

        # Build recovery info
        recovery_html = ""
        if recovery:
            recovery_html = f'<div style="margin-top:16px;padding:12px 16px;background:#f8f9fa;border-left:4px solid #17a2b8;border-radius:4px;"><strong>Recuperación sugerida:</strong> {self._escape_html(str(recovery))}</div>'

        # Build diagnostic info
        diag_html = ""
        if diag_message:
            diag_html = f'<div style="margin-top:8px;padding:12px 16px;background:#fff3cd;border-left:4px solid #ffc107;border-radius:4px;"><strong>Diagnóstico:</strong> {self._escape_html(str(diag_message))}</div>'

        # Build target and host details with human-readable names before opaque IDs.
        target_label = target_name or target_id
        target_display = self._escape_html(str(target_label)) if target_label and str(target_label) != "None" else "\u2014"
        if target_name and target_id and str(target_id) != "None" and str(target_name) != str(target_id):
            target_display += f'<div style="margin-top:3px;font-size:12px;color:#6c757d;">ID: {self._escape_html(str(target_id))}</div>'
        host_row = ""
        if host_name:
            host_value = self._escape_html(str(host_name))
            if worker_name:
                host_value += f'<div style="margin-top:3px;font-size:12px;color:#6c757d;">Agente: {self._escape_html(str(worker_name))}</div>'
            host_row = f'<tr><td style="padding:8px 0;border-bottom:1px solid #eee;color:#6c757d;">Servidor / host</td><td style="padding:8px 0;border-bottom:1px solid #eee;font-weight:600;">{host_value}</td></tr>'
        elif worker_name:
            host_row = f'<tr><td style="padding:8px 0;border-bottom:1px solid #eee;color:#6c757d;">Agente</td><td style="padding:8px 0;border-bottom:1px solid #eee;font-weight:600;">{self._escape_html(str(worker_name))}</td></tr>'

        # Build state/status row
        state_row = ""
        if state:
            state_row = f'<tr><td style="padding:8px 0;border-bottom:1px solid #eee;color:#6c757d;">Estado</td><td style="padding:8px 0;border-bottom:1px solid #eee;font-weight:600;">{self._escape_html(str(state))}</td></tr>'

        # Build source row
        source_row = ""
        if source:
            source_row = f'<tr><td style="padding:8px 0;border-bottom:1px solid #eee;color:#6c757d;">Origen</td><td style="padding:8px 0;border-bottom:1px solid #eee;">{self._escape_html(str(source))}</td></tr>'

        # Build status code row
        code_row = ""
        if status_code is not None:
            code_row = f'<tr><td style="padding:8px 0;color:#6c757d;">Código</td><td style="padding:8px 0;font-weight:600;">{status_code}</td></tr>'

        # Missing timestamps render a literal UTF-8 em dash. The dash is
        # computed outside the f-string below: on CPython 3.11 no expression
        # inside an f-string may contain a backslash (SyntaxError).
        missing_date = "\u2014"

        # Only the test-specific caption/banner/text varies; the whole layout,
        # link and log styling stays shared with real failure alerts.
        header_title = "PRUEBA / TESTING" if testing else "Backup fallido"
        intro_html = (
            '<div style="margin:0 0 20px;padding:12px 16px;background:#fff3cd;border:1px solid #ffc;border-left:4px solid #ffc107;border-radius:4px;font-size:13px;color:#856404;line-height:1.5;"><strong>PRUEBA / TESTING</strong> - Datos ficticios (fechas de ejemplo). No se ha ejecutado un backup real.</div>'
            '<p style="margin:0 0 20px;color:#495057;font-size:15px;line-height:1.5;">Correo de prueba con datos ficticios (fechas de ejemplo): no se ha ejecutado un backup real. A continuación se muestra cómo se ve la plantilla del reporte:</p>'
            if testing
            else '<p style="margin:0 0 20px;color:#495057;font-size:15px;line-height:1.5;">Se ha detectado un fallo en un trabajo de backup. A continuación se muestra el resumen:</p>'
        )

        html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
</head>
<body style="margin:0;padding:0;background:#f4f6f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Oxygen,Ubuntu,sans-serif;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f6f9;padding:24px 0;">
    <tr>
      <td align="center">
        <table role="presentation" width="600" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,.08);max-width:600px;width:100%;">
          <tr>
            <td style="background:#dc3545;padding:20px 24px;color:#fff;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0">
                <tr>
                  <td style="font-size:18px;font-weight:700;">{header_title}</td>
                  <td align="right" style="font-size:13px;opacity:.9;">{self._escape_html(finished_at) if finished_at else ""}</td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:24px;">
              {intro_html}
              {failure_html}
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
                {host_row}
                <tr><td style="padding:8px 0;border-bottom:1px solid #eee;color:#6c757d;">Target</td><td style="padding:8px 0;border-bottom:1px solid #eee;font-weight:600;">{target_display}</td></tr>
                <tr><td style="padding:8px 0;border-bottom:1px solid #eee;color:#6c757d;">Identificador del trabajo</td><td style="padding:8px 0;border-bottom:1px solid #eee;"><code style="background:#f1f3f5;padding:3px 8px;border-radius:4px;font-size:13px;">{self._escape_html(job_id)}</code></td></tr>
                {state_row}
                {code_row}
                {source_row}
                <tr><td style="padding:8px 0;color:#6c757d;">Inicio</td><td style="padding:8px 0;">{self._escape_html(started_at) if started_at else missing_date}</td></tr>
                <tr><td style="padding:8px 0;color:#6c757d;">Finalización</td><td style="padding:8px 0;">{self._escape_html(finished_at) if finished_at else missing_date}</td></tr>
              </table>
              {recovery_html}
              {diag_html}
              {f'<div style="margin-top:24px;text-align:center;"><a href="{detail_url}" style="display:inline-block;padding:10px 24px;background:#007bff;color:#fff;text-decoration:none;border-radius:6px;font-weight:600;font-size:14px;">Ver trabajos en el sistema de backups</a></div>' if detail_url else ''}
              {log_html}
            </td>
          </tr>
          <tr>
            <td style="padding:16px 24px;background:#f8f9fa;border-top:1px solid #e9ecef;text-align:center;font-size:12px;color:#868e96;">Notificación automática del sistema Vaultline \u00b7 No responda a este correo</td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""
        return html

    def _send_notification_channel(
        self,
        channel: NotificationChannelRecord,
        payload: Dict[str, Any],
        subject: Optional[str] = None,
        email_log_lines: Optional[List[str]] = None,
        recipient_override: Optional[List[str]] = None,
        report_template_testing: bool = False,
        email_context: Optional[Dict[str, str]] = None,
    ) -> None:
        # `recipient_override` is accepted only from the SMTP test path
        # (`notification.test`); scheduled backup/webhook deliveries always pass
        # none and keep using the stored channel recipients. The same applies to
        # `report_template_testing`: only the SMTP test path marks the report as
        # PRUEBA / TESTING, and webhook deliveries ignore it.
        config = self._notification_channel_config(channel)
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(serialized) > self.MAX_NOTIFICATION_PAYLOAD_BYTES:
            raise ValueError("notification payload exceeds the permitted size")

        if channel.channel_type == "webhook":
            request = urllib.request.Request(
                config["url"],
                data=serialized,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                method="POST",
            )
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(request, timeout=self.NOTIFICATION_DELIVERY_TIMEOUT_SECONDS) as response:
                status = getattr(response, "status", 200)
            if status < 200 or status >= 300:
                raise ValueError("notification webhook returned a non-success response")
            return

        # SMTP-only display context is added after the bounded shared-payload check.
        email_payload = {**payload, **(email_context or {})}

        # --- SMTP: build a professional multipart/alternative email ---
        message = EmailMessage()
        if subject is not None:
            message["Subject"] = subject
        elif email_payload.get("event") == "backup.failed":
            job_id = email_payload.get("job_id", "unknown")
            target_name = email_payload.get("target_name", "")
            if not target_name and email_payload.get("target_id"):
                target_name = str(email_payload["target_id"])
            host_name = email_payload.get("host_name", "")
            location_parts = [str(value).strip() for value in (target_name, host_name) if isinstance(value, str) and value.strip()]
            if location_parts:
                location = " en ".join(location_parts)
                location = re.sub(r"[\r\n\t]+", " ", location)[:180]
                message["Subject"] = f"Backup fallido - {location}"
            else:
                target = email_payload.get("target_id", "")
                target_display = f" ({target})" if target and target != "None" else ""
                message["Subject"] = f"Backup fallido: {job_id}{target_display}"
        else:
            message["Subject"] = f"Backup failed: {payload.get('job_id', 'unknown')}"

        message["From"] = config["from"]
        smtp_recipients = list(config["to"]) if recipient_override is None else list(recipient_override)
        message["To"] = ", ".join(smtp_recipients)

        # Get the control plane public URL for the deep link
        control_plane_url = ""
        try:
            settings = self.get_settings()
            if settings:
                control_plane_url = settings.control_plane_public_url
        except Exception:
            pass

        # Build HTML body for backup failures (and the SMTP test preview, which
        # renders the same report template marked as PRUEBA / TESTING).
        if payload.get("event") == "backup.failed" or report_template_testing:
            # The already-sanitized job log only travels to SMTP channels.
            preview = self._smtp_log_preview_lines(email_log_lines) if email_log_lines else []
            attachment_name = self._smtp_log_attachment_name(payload.get("job_id")) if preview else ""
            html_body = self._build_html_email_body(
                email_payload, control_plane_url, log_preview=preview, attachment_name=attachment_name,
                testing=report_template_testing,
            )
            plain_text = self._smtp_plain_email_text(
                email_payload, control_plane_url, preview, attachment_name or "", testing=report_template_testing
            )

            message.set_content(plain_text)
            message.add_alternative(html_body, subtype="html")
            if attachment_name and email_log_lines:
                message.add_attachment(
                    "\n".join(line for line in email_log_lines if isinstance(line, str)) + "\n",
                    subtype="plain",
                    charset="utf-8",
                    filename=attachment_name,
                )
        else:
            # For other events (test, etc.), keep JSON as plain text
            message.set_content(serialized.decode("utf-8"))
        security = config["security"]
        context = ssl.create_default_context()
        if security == "ssl":
            with smtplib.SMTP_SSL(
                config["host"], config["port"], timeout=self.NOTIFICATION_DELIVERY_TIMEOUT_SECONDS, context=context
            ) as client:
                if config.get("username"):
                    client.login(config["username"], config["password"])
                client.send_message(message, to_addrs=smtp_recipients)
            return

        with smtplib.SMTP(
            config["host"], config["port"], timeout=self.NOTIFICATION_DELIVERY_TIMEOUT_SECONDS
        ) as client:
            if security == "starttls":
                client.ehlo()
                client.starttls(context=context)
                client.ehlo()
            if config.get("username"):
                client.login(config["username"], config["password"])
            client.send_message(message, to_addrs=smtp_recipients)

    def find_secret_usages(self, secret_id: str) -> List[Dict[str, Any]]:
        usages: List[Dict[str, Any]] = []
        for target in self.target_repository.list():
            if target.restic_password_secret_id == secret_id:
                usages.append({"type": "target", "id": target.id, "name": target.name, "field": "restic_password"})
        for profile in self.storage_profile_repository.list():
            for env_name, ref_id in (profile.secret_refs or {}).items():
                if ref_id == secret_id:
                    usages.append({"type": "storage_profile", "id": profile.id, "name": profile.name, "field": f"env:{env_name}"})
            for container_path, ref_id in (profile.file_secret_refs or {}).items():
                if ref_id == secret_id:
                    usages.append({"type": "storage_profile", "id": profile.id, "name": profile.name, "field": f"file:{container_path}"})
        settings = self.get_settings()
        if settings:
            if settings.restic_password_secret_id == secret_id:
                usages.append({"type": "settings", "id": "global", "name": "Settings", "field": "restic_password"})
            if settings.rclone_conf_secret_id == secret_id:
                usages.append({"type": "settings", "id": "global", "name": "Settings", "field": "rclone_conf"})
        return usages

    def delete_secret(self, secret_id: str) -> None:
        self._require_secret(secret_id)
        usages = self.find_secret_usages(secret_id)
        if usages:
            refs = ", ".join(f"{u['type']}:{u['name']}({u['field']})" for u in usages)
            raise ValueError(f"secret is in use by: {refs}")
        self.secret_repository.delete(secret_id)

    def fetch_jobs_for_worker(
        self,
        worker_id: str,
        priority_commands: Optional[Tuple[str, ...]] = None,
    ) -> List[JobRecord]:
        self._require_eligible_worker(worker_id)
        self._reconcile_expired_jobs()
        if priority_commands:
            jobs = self.job_repository.claim_pending_for_worker(worker_id, priority_commands=priority_commands)
        else:
            jobs = self.job_repository.claim_pending_for_worker(worker_id)
        for job in jobs:
            self._publish_job_event(job)
        return jobs

    def is_job_cancelled(self, worker_id: str, job_id: str) -> bool:
        """Return only cancellation state for an authenticated owning worker."""
        self._require_worker(worker_id)
        job = self._require_job(job_id)
        if job.worker_id != worker_id or (
            job.owner_worker_id is not None and job.owner_worker_id != worker_id
        ):
            raise ValueError(f"worker '{worker_id}' does not own job '{job_id}'")
        return JobStatus.normalize(job.status) == JobStatus.CANCELED

    def renew_job_lease(self, worker_id: str, job_id: str, lease_token: str) -> JobRecord:
        worker = self._require_worker(worker_id)
        if worker.status == WorkerStatus.DISABLED:
            raise ValueError(f"worker '{worker_id}' is disabled")
        job = self._require_job(job_id, reconcile=False)
        if job.owner_worker_id != worker_id:
            raise ValueError(f"worker '{worker_id}' does not own job '{job_id}'")
        if not isinstance(lease_token, str) or not hmac.compare_digest(job.lease_token or "", lease_token):
            raise ValueError(f"job '{job_id}' lease token is invalid or stale")
        now = utcnow()
        if job.status != JobStatus.IN_PROGRESS:
            raise ValueError(f"job '{job_id}' is not in progress (current status: {job.status})")
        # Expiry measures connectivity, not ownership. The authenticated owner
        # may resume the same execution; cancellation still fences it out.
        renewed = self.job_repository.renew_lease(
            job_id=job_id,
            worker_id=worker_id,
            lease_token=lease_token,
            lease_duration_seconds=self.JOB_LEASE_DURATION_SECONDS,
        )
        if renewed is None:
            self._reconcile_expired_jobs()
            raise ValueError(f"job '{job_id}' lease is invalid or stale")
        worker.last_seen_at = now
        worker.updated_at = now
        if worker.status != WorkerStatus.DISABLED:
            worker.status = WorkerStatus.ONLINE
        self.worker_repository.save(worker)
        return renewed

    def record_job_lease_diagnostic(
        self,
        worker_id: str,
        job_id: str,
        lease_token: str,
        lease_context: Optional[Dict[str, Any]] = None,
    ) -> JobRecord:
        """Persist bounded worker lease evidence without changing job ownership or status."""
        self._require_worker(worker_id)
        job = self._require_job(job_id, reconcile=False)
        if job.owner_worker_id != worker_id:
            raise ValueError(f"worker '{worker_id}' does not own job '{job_id}'")
        if not isinstance(lease_token, str) or not hmac.compare_digest(job.lease_token or "", lease_token):
            raise ValueError(f"job '{job_id}' lease token is invalid or stale")
        if JobStatus.normalize(job.status) != JobStatus.IN_PROGRESS:
            raise ValueError(f"job '{job_id}' is not in progress (current status: {job.status})")
        now = utcnow()
        if not job.lease_expires_at or job.lease_expires_at <= now:
            self._reconcile_expired_jobs()
            raise ValueError(f"job '{job_id}' lease has expired")
        context = self._lease_context_for_job(job, lease_context, now=now)
        summary = dict(job.result_summary) if isinstance(job.result_summary, dict) else {}
        summary["lease_context"] = context
        job.result_summary = summary
        job.updated_at = now
        saved_job = self.job_repository.save(job)
        self._publish_job_event(saved_job)
        return saved_job

    def _job_storage_context(self, job: JobRecord) -> Dict[str, Any]:
        summary = job.result_summary if isinstance(job.result_summary, dict) else {}
        context = summary.get("storage_context")
        if not isinstance(context, dict):
            payload = job.payload if isinstance(job.payload, dict) else {}
            context = payload.get("storage_context")
        if not isinstance(context, dict) and job.target_id:
            target = self.target_repository.get(job.target_id)
            if target is not None:
                try:
                    environment, _, resolved_files = self._resolve_runtime_dependencies(target)
                    context = self._storage_context(target, environment, resolved_files)
                except Exception:
                    context = {}
        return self._safe_storage_context(context)

    @classmethod
    def _safe_lease_context(cls, value: Any) -> Dict[str, Any]:
        if not isinstance(value, dict):
            return {}

        safe: Dict[str, Any] = {}
        identifier_fields = {"job_id", "target_id", "worker_id", "command"}
        timestamp_fields = {
            "observed_at",
            "lease_issued_at",
            "lease_expires_at",
            "last_repository_update_at",
            "last_progress_at",
            "worker_last_seen_at",
        }
        for key in identifier_fields | timestamp_fields:
            raw = value.get(key)
            if not isinstance(raw, str) or not raw or len(raw) > cls.MAX_LEASE_CONTEXT_TEXT:
                continue
            if any(ord(character) < 32 for character in raw):
                continue
            if key in identifier_fields:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", raw):
                    continue
            else:
                try:
                    datetime.fromisoformat(raw.replace("Z", "+00:00"))
                except (TypeError, ValueError, OverflowError):
                    continue
            safe[key] = raw

        sequence = value.get("last_progress_sequence")
        if isinstance(sequence, int) and not isinstance(sequence, bool) and 0 <= sequence <= 1_000_000_000:
            safe["last_progress_sequence"] = sequence

        worker_status = value.get("worker_status")
        if worker_status in cls.LEASE_CONTEXT_WORKER_STATUSES:
            safe["worker_status"] = worker_status

        renewal = value.get("last_renewal")
        if isinstance(renewal, dict):
            safe_renewal: Dict[str, Any] = {}
            outcome = renewal.get("outcome")
            if outcome in cls.LEASE_CONTEXT_OUTCOMES:
                safe_renewal["outcome"] = outcome
            renewal_at = renewal.get("at")
            if isinstance(renewal_at, str) and 0 < len(renewal_at) <= cls.MAX_LEASE_CONTEXT_TEXT:
                try:
                    datetime.fromisoformat(renewal_at.replace("Z", "+00:00"))
                except (TypeError, ValueError, OverflowError):
                    renewal_at = None
                if renewal_at and not any(ord(character) < 32 for character in renewal_at):
                    safe_renewal["at"] = renewal_at
            error_type = renewal.get("error_type")
            if isinstance(error_type, str) and 0 < len(error_type) <= cls.MAX_LEASE_CONTEXT_TYPE:
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:-]*", error_type):
                    safe_renewal["error_type"] = error_type
            error_category = renewal.get("error_category")
            if error_category in cls.LEASE_CONTEXT_ERROR_CATEGORIES:
                safe_renewal["error_category"] = error_category
            status_category = renewal.get("status_category")
            if status_category in cls.LEASE_CONTEXT_STATUS_CATEGORIES:
                safe_renewal["status_category"] = status_category
            if safe_renewal:
                safe["last_renewal"] = safe_renewal
        return safe

    def _lease_context_for_job(self, job: JobRecord, incoming: Any = None, now: Optional[datetime] = None) -> Dict[str, Any]:
        summary = job.result_summary if isinstance(job.result_summary, dict) else {}
        context = self._safe_lease_context(summary.get("lease_context"))
        supplied = self._safe_lease_context(incoming)
        for key, value in supplied.items():
            if key == "last_renewal" and isinstance(value, dict):
                previous = context.get("last_renewal") if isinstance(context.get("last_renewal"), dict) else {}
                context[key] = {**previous, **value}
            else:
                context[key] = value
        context.setdefault("job_id", job.id)
        context.setdefault("target_id", job.target_id)
        context.setdefault("worker_id", job.owner_worker_id or job.worker_id)
        context.setdefault("command", job.command)
        if job.lease_issued_at is not None:
            context.setdefault("lease_issued_at", job.lease_issued_at.isoformat())
        if job.lease_expires_at is not None:
            context.setdefault("lease_expires_at", job.lease_expires_at.isoformat())
        context.setdefault("last_repository_update_at", job.updated_at.isoformat())
        if now is not None:
            context["observed_at"] = now.isoformat()
        try:
            sequence = int(context.get("last_progress_sequence", summary.get("progress_sequence", 0)) or 0)
        except (TypeError, ValueError):
            sequence = 0
        if 0 <= sequence <= 1_000_000_000:
            context["last_progress_sequence"] = sequence
        return context

    @staticmethod
    def _job_lease_expired(job: JobRecord, now: datetime) -> bool:
        expires_at = job.lease_expires_at
        if expires_at and expires_at.tzinfo and now.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=None)
        try:
            return (
                JobStatus.normalize(job.status) == JobStatus.IN_PROGRESS
                and expires_at is not None
                and expires_at <= now
            )
        except TypeError:
            return False

    def _capture_expired_lease_context(self, now: datetime) -> List[str]:
        expired_ids: List[str] = []
        list_for_context = getattr(self.job_repository, "list_for_lease_context", None)
        try:
            jobs = list_for_context() if callable(list_for_context) else self.job_repository.list()
        except (TypeError, ValueError, json.JSONDecodeError):
            # Reconciliation itself remains repository-atomic; a malformed legacy
            # summary must not make lightweight job listings fail closed.
            return expired_ids
        for job in jobs:
            if not self._job_lease_expired(job, now):
                continue
            worker_id = job.owner_worker_id or job.worker_id
            worker = self.worker_repository.get(worker_id) if worker_id else None
            context = self._lease_context_for_job(job, now=now)
            context["worker_id"] = worker_id
            context["worker_status"] = self._worker_status(worker, now) if worker is not None else "missing"
            context["worker_last_seen_at"] = worker.last_seen_at.isoformat() if worker and worker.last_seen_at else None
            context["last_repository_update_at"] = job.updated_at.isoformat()
            update_context = getattr(self.job_repository, "update_lease_context", None)
            if callable(update_context):
                if not update_context(job.id, context):
                    continue
            else:
                summary = dict(job.result_summary) if isinstance(job.result_summary, dict) else {}
                summary["lease_context"] = context
                job.result_summary = summary
                self.job_repository.save(job)
            expired_ids.append(job.id)
        return expired_ids

    @staticmethod
    def _job_sensitive_values(job: JobRecord) -> set[str]:
        values: set[str] = set()
        payload = job.payload if isinstance(job.payload, dict) else {}
        markers = ("PASSWORD", "SECRET", "TOKEN", "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL", "PLAINTEXT")

        def collect(value: Any, key: str = "") -> None:
            if isinstance(value, dict):
                for nested_key, nested_value in value.items():
                    collect(nested_value, str(nested_key))
            elif isinstance(value, (list, tuple)):
                for nested_value in value:
                    collect(nested_value, key)
            elif isinstance(value, str) and value and (
                any(marker in key.upper() for marker in markers)
                or "RCLONE" in key.upper()
                or key in {"RESTIC_REPOSITORY", "content"}
            ):
                values.add(value)

        collect(payload)
        if job.lease_token:
            values.add(job.lease_token)
        return values

    @classmethod
    def _redact_job_text(cls, value: Any, secrets: set[str]) -> str:
        text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value or "")
        for secret in sorted((item for item in secrets if item), key=len, reverse=True):
            text = text.replace(secret, "<redacted>")
        text = re.sub(r"(?i)(https?://)[^/\s@]+@", r"\1<redacted>@", text)
        text = re.sub(r"(?i)\brclone:[^\s\"'<>]+", "<redacted-repository>", text)
        text = re.sub(r"(?i)\b(?:s3|local|file):[^\s\"'<>]+", "<redacted-repository>", text)
        text = re.sub(
            r"(?i)(password|passphrase|token|secret|access[_-]?key|secret[_-]?key|credential)\s*[:=]\s*[^\s,;]+",
            r"\1=<redacted>",
            text,
        )
        return text

    def _bounded_job_log_entries(
        self,
        job: JobRecord,
        log_lines: Any = None,
        log_timestamps: Any = None,
    ) -> tuple[List[str], List[Optional[str]]]:
        source = job.log_lines if log_lines is None else log_lines
        if not isinstance(source, list):
            return [], []
        timestamp_source = job.log_timestamps if log_timestamps is None and log_lines is None else log_timestamps
        if not isinstance(timestamp_source, list) or len(timestamp_source) != len(source):
            timestamp_source = [None] * len(source)
        secrets = self._job_sensitive_values(job)
        context = self._job_storage_context(job)
        context_line = None
        if context.get("repository_display"):
            profile = context.get("storage_profile_name") or context.get("storage_profile_id") or "sin perfil"
            backend = context.get("backend_type") or context.get("repository_kind") or "unknown"
            context_line = f"Storage profile: {profile}; backend: {backend}; repository: {context['repository_display']}"
        lines: List[str] = []
        timestamps: List[Optional[str]] = []
        for line, timestamp in zip(source, timestamp_source):
            if not isinstance(line, str):
                continue
            if context_line and line.startswith("Storage profile:"):
                lines.append(context_line)
            else:
                lines.append(self._redact_job_text(line, secrets)[:16 * 1024])
            timestamps.append(
                timestamp
                if isinstance(timestamp, str)
                and len(timestamp) <= self.MAX_LOG_TIMESTAMP_CHARS
                and self.LOG_TIMESTAMP_PATTERN.fullmatch(timestamp)
                else None
            )
        lines = lines[-self.MAX_JOB_LOG_LINES :]
        timestamps = timestamps[-self.MAX_JOB_LOG_LINES :]
        while lines and sum(len(line) for line in lines) > self.MAX_JOB_LOG_CHARS:
            lines.pop(0)
            timestamps.pop(0)
        return lines, timestamps

    def _bounded_job_log_lines(self, job: JobRecord, log_lines: Any = None) -> List[str]:
        return self._bounded_job_log_entries(job, log_lines)[0]

    def _safe_public_value(self, value: Any, job: JobRecord, depth: int = 0) -> Any:
        if depth > 4:
            return None
        sensitive_names = {"payload", "lease_token", "ciphertext", "b64_content", "content"}
        markers = ("PASSWORD", "SECRET", "TOKEN", "CREDENTIAL", "PRIVATE_KEY", "ACCESS_KEY")
        if isinstance(value, dict):
            safe: Dict[str, Any] = {}
            for key, item in list(value.items())[: self.MAX_PUBLIC_SUMMARY_ITEMS]:
                name = str(key)
                if name.lower() in sensitive_names or "RCLONE" in name.upper() or any(marker in name.upper() for marker in markers):
                    continue
                safe[name[:128]] = self._safe_public_value(item, job, depth + 1)
            return safe
        if isinstance(value, list):
            return [self._safe_public_value(item, job, depth + 1) for item in value[: self.MAX_PUBLIC_SUMMARY_ITEMS]]
        if isinstance(value, str):
            return self._redact_job_text(value, self._job_sensitive_values(job))[:16 * 1024]
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        return None

    def _safe_result_summary(self, job: JobRecord) -> Dict[str, Any]:
        raw = job.result_summary if isinstance(job.result_summary, dict) else {}
        safe: Dict[str, Any] = {}
        allowed_scalar = {
            "status_code",
            "target_id",
            "compose_project",
            "state",
            "source",
            "cache_hit",
            "snapshot_id",
            "recovery",
            "confirmation_deadline_at",
            "error",
            "retention_command",
        }
        for key in allowed_scalar:
            if key not in raw:
                continue
            value = raw[key]
            if key == "status_code":
                if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 999:
                    continue
            if key == "error":
                safe[key] = self._redact_job_text(value, self._job_sensitive_values(job))[:2048]
            else:
                safe[key] = self._safe_public_value(value, job)
        diagnostics = self._safe_lease_diagnostics(raw.get("lease_diagnostics"), job)
        if diagnostics:
            safe["lease_diagnostics"] = diagnostics
            safe["diagnostic_code"] = diagnostics["code"]
            safe["diagnostic_category"] = diagnostics["category"]
            safe["diagnostic_message"] = diagnostics["message"]
        ownership = self._safe_restore_ownership(raw.get("restore_ownership"), job)
        if ownership:
            safe["restore_ownership"] = ownership
        safe.update(self._safe_snapshot_listing_diagnostics(raw))
        context = self._safe_storage_context(raw.get("storage_context"))
        if context:
            safe["storage_context"] = context
        progress = raw.get("progress")
        if isinstance(progress, dict):
            try:
                _, normalized, _ = self._validate_progress_payload(
                    max(1, int(raw.get("progress_sequence", 1) or 1)), progress, []
                )
                safe["progress"] = normalized
            except (TypeError, ValueError):
                pass
        for key in ("entries", "snapshots"):
            value = raw.get(key)
            if not isinstance(value, list):
                continue
            safe[key] = [self._safe_public_value(item, job) for item in value[: self.MAX_PUBLIC_SUMMARY_ITEMS] if isinstance(item, dict)]
        for key in ("metrics", "stats", "stats_by_mode"):
            value = raw.get(key)
            if isinstance(value, dict):
                if key == "stats" and job.command == "snapshot.about":
                    projected = self._safe_snapshot_about_stats(value)
                elif job.command == "stats.get":
                    projected = (
                        self._safe_target_stats(value)
                        if key == "stats"
                        else self._safe_target_stats_by_mode(value)
                    )
                else:
                    projected = self._safe_public_value(value, job)
                if projected:
                    safe[key] = projected
        return safe

    def _safe_restore_ownership(self, value: Any, job: JobRecord) -> Dict[str, Any]:
        if not isinstance(value, dict) or value.get("schema_version") != 1 or value.get("status") not in {"succeeded", "failed", "blocked"} or ("partial" in value and not isinstance(value["partial"], bool)) or ("destructive_state" in value and value["destructive_state"] not in {"none", "partial", "complete", "unknown"}):
            return {}
        safe: Dict[str, Any] = {key: value[key] for key in ("schema_version", "status", "partial", "destructive_state") if key in value}
        for key in ("category", "error", "detail"):
            if isinstance(value.get(key), str):
                safe[key] = self._redact_job_text(value[key], self._job_sensitive_values(job))[:2048]
        sections = {
            "policy": ("mode", "mappings", "confirmation", "source", "default_mapping"),
            "metadata": ("state", "strategy", "snapshot", "creator", "creator_label", "classification", "restored_metadata_proven", "owners", "volumes", "samples"),
            "capability": ("state", "category", "mount_mode", "writable", "write_probe", "chown_probe", "rootless", "userns_mode", "detail"),
            "normalization": ("state", "category", "changed", "changed_count", "unsupported_metadata", "failed_path", "detail"),
            "restart": ("requested", "state", "detail"),
        }
        for section, fields in sections.items():
            raw_section = value.get(section)
            if not isinstance(raw_section, dict):
                continue
            projected = self._safe_public_value({key: raw_section[key] for key in fields if key in raw_section}, job)
            for key in ("detail", "failed_path"):
                if isinstance(projected.get(key), str): projected[key] = projected[key][:512]
            if projected:
                safe[section] = projected
        return safe

    def _safe_lease_diagnostics(self, value: Any, job: JobRecord) -> Dict[str, Any]:
        if not isinstance(value, dict):
            return {}
        if value.get("code") != self.LEASE_DIAGNOSTIC_CODE or value.get("category") != self.LEASE_DIAGNOSTIC_CATEGORY:
            return {}
        raw_observed = value.get("observed")
        if not isinstance(raw_observed, dict):
            return {}
        normalized_observed = self._safe_lease_context(raw_observed)
        observed: Dict[str, Any] = {}
        for key in (
            "job_id",
            "target_id",
            "worker_id",
            "command",
            "lease_issued_at",
            "lease_expires_at",
            "last_repository_update_at",
            "last_progress_at",
            "worker_last_seen_at",
        ):
            raw = normalized_observed.get(key)
            if raw is None:
                continue
            if not isinstance(raw, str) or not raw or len(raw) > self.MAX_LEASE_CONTEXT_TEXT:
                continue
            if any(ord(character) < 32 for character in raw):
                continue
            observed[key] = self._redact_job_text(raw, self._job_sensitive_values(job))[: self.MAX_LEASE_CONTEXT_TEXT]
        sequence = normalized_observed.get("last_progress_sequence")
        if isinstance(sequence, int) and not isinstance(sequence, bool) and 0 <= sequence <= 1_000_000_000:
            observed["last_progress_sequence"] = sequence
        worker_status = normalized_observed.get("worker_status")
        if worker_status in self.LEASE_CONTEXT_WORKER_STATUSES:
            observed["worker_status"] = worker_status
        renewal = normalized_observed.get("last_renewal")
        if isinstance(renewal, dict):
            normalized = self._safe_lease_context({"last_renewal": renewal}).get("last_renewal")
            if normalized:
                observed["last_renewal"] = normalized
        unknown = value.get("unknown")
        unknown_items = [item for item in unknown if isinstance(item, str) and item in {"terminal_result", "root_cause"}] if isinstance(unknown, list) else []
        if not unknown_items:
            unknown_items = ["terminal_result", "root_cause"]
        return {
            "code": self.LEASE_DIAGNOSTIC_CODE,
            "category": self.LEASE_DIAGNOSTIC_CATEGORY,
            "message": self.LEASE_DIAGNOSTIC_MESSAGE,
            "observed": observed,
            "unknown": unknown_items,
        }

    @classmethod
    def _safe_snapshot_about_stats(cls, value: Any) -> Dict[str, int]:
        if not isinstance(value, dict) or not cls.SNAPSHOT_ABOUT_STAT_FIELDS.issubset(value):
            return {}
        projected: Dict[str, int] = {}
        for field in cls.SNAPSHOT_ABOUT_STAT_FIELDS:
            raw = value.get(field)
            if (
                isinstance(raw, bool)
                or not isinstance(raw, int)
                or raw < 0
                or raw > cls.MAX_SNAPSHOT_ABOUT_STAT
            ):
                return {}
            projected[field] = raw
        return projected

    @classmethod
    def _safe_target_stats(cls, value: Any) -> Dict[str, int | float]:
        if not isinstance(value, dict) or not value or len(value) > cls.MAX_TARGET_STATS_FIELDS:
            return {}
        projected: Dict[str, int | float] = {}
        for field, raw in value.items():
            if field == "modes":
                continue
            if (
                not isinstance(field, str)
                or not cls.TARGET_STATS_FIELD_PATTERN.fullmatch(field)
                or isinstance(raw, bool)
                or not isinstance(raw, (int, float))
                or not math.isfinite(float(raw))
                or raw < 0
                or raw > cls.MAX_TARGET_STATS_VALUE
            ):
                return {}
            projected[field] = raw
        return projected

    @classmethod
    def _safe_target_stats_by_mode(cls, value: Any) -> Dict[str, Dict[str, int | float]]:
        if not isinstance(value, dict) or len(value) > len(cls.TARGET_STATS_MODES):
            return {}
        projected: Dict[str, Dict[str, int | float]] = {}
        for mode, stats in value.items():
            if mode not in cls.TARGET_STATS_MODES:
                return {}
            safe_stats = cls._safe_target_stats(stats)
            if not safe_stats:
                return {}
            projected[mode] = safe_stats
        return projected

    @classmethod
    def _safe_snapshot_listing_diagnostics(cls, summary: Any) -> Dict[str, Any]:
        if not isinstance(summary, dict):
            return {}
        safe: Dict[str, Any] = {}
        status_code = summary.get("status_code")
        if isinstance(status_code, int) and not isinstance(status_code, bool) and 0 <= status_code <= 999:
            safe["status_code"] = status_code
        mode = summary.get("listing_mode")
        if mode in cls.SNAPSHOT_LISTING_MODES:
            safe["listing_mode"] = mode
        complete = summary.get("listing_complete")
        if isinstance(complete, bool):
            safe["listing_complete"] = complete
        entry_count = summary.get("listing_entry_count")
        if (
            isinstance(entry_count, int)
            and not isinstance(entry_count, bool)
            and 0 <= entry_count <= cls.MAX_SNAPSHOT_LISTING_DIAGNOSTIC_COUNT
        ):
            safe["listing_entry_count"] = entry_count
        output_limit = summary.get("listing_output_limit_bytes")
        if (
            isinstance(output_limit, int)
            and not isinstance(output_limit, bool)
            and 0 < output_limit <= cls.MAX_SNAPSHOT_LISTING_OUTPUT_BYTES
        ):
            safe["listing_output_limit_bytes"] = output_limit
        error_code = summary.get("listing_error_code")
        if error_code in cls.SNAPSHOT_LISTING_ERROR_CODES:
            safe["listing_error_code"] = error_code
        return safe

    def _job_public_view(self, job: JobRecord) -> Dict[str, Any]:
        summary = self._safe_result_summary(job)
        context = summary.get("storage_context") or self._job_storage_context(job)
        progress = summary.get("progress")
        diagnostics = summary.get("lease_diagnostics")
        log_lines, log_timestamps = self._bounded_job_log_entries(job)
        view = {
            "id": job.id,
            "worker_id": job.worker_id,
            "command": job.command,
            "requested_by": job.requested_by,
            "target_id": job.target_id,
            "trigger": job.trigger,
            "status": JobStatus.normalize(job.status),
            "attempt_count": job.attempt_count,
            "result_summary": summary,
            "diagnostics": diagnostics if isinstance(diagnostics, dict) else None,
            "storage_context": context,
            "progress": progress if isinstance(progress, dict) else None,
            "log_lines": log_lines,
            "submitted_at": job.submitted_at,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
            "updated_at": job.updated_at,
        }
        if any(log_timestamps):
            view["log_timestamps"] = log_timestamps
        # T2 S2: a policy-removed log is distinguishable from a job that never
        # had logs; no fake log lines are injected either way.
        if not log_lines and getattr(job, "job_log_removed", False):
            view["log_removed_by_policy"] = True
        return view

    def _publish_job_event(self, job: JobRecord) -> None:
        try:
            self.job_event_broker.publish(job.id, self._job_public_view(job))
        except Exception as exc:
            logger.warning("Job event publication failed for %s (%s)", job.id, type(exc).__name__)

    def get_job_view(self, job_id: str) -> Optional[Dict[str, Any]]:
        job = self.get_job(job_id)
        return self._job_public_view(job) if job is not None else None

    def public_job_view(self, job: JobRecord) -> Dict[str, Any]:
        return self._job_public_view(job)

    @staticmethod
    def _job_listing_view(job: JobRecord) -> Dict[str, Any]:
        return {
            "id": job.id,
            "worker_id": job.worker_id,
            "command": job.command,
            "requested_by": job.requested_by,
            "target_id": job.target_id,
            "trigger": job.trigger,
            "status": JobStatus.normalize(job.status),
            "attempt_count": job.attempt_count,
            "result_summary": {},
            "diagnostics": None,
            "storage_context": {},
            "progress": None,
            "log_lines": [],
            "submitted_at": job.submitted_at,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
            "updated_at": job.updated_at,
        }

    def list_job_views(
        self,
        limit: Optional[int] = None,
        offset: int = 0,
        filters: Optional[Dict[str, Any]] = None,
        sort: str = "submitted_at",
        order: str = "desc",
    ) -> tuple:
        self._reconcile_expired_jobs()
        targets = {target.id: target.name for target in self.target_repository.list()}
        workers = {worker.id: worker.name for worker in self.worker_repository.list()}
        listing_filters = dict(filters or {})
        if listing_filters.get("identity_search"):
            needle = str(listing_filters["identity_search"]).casefold()
            listing_filters["identity_target_ids"] = [key for key, name in targets.items() if needle in (name or "").casefold()]
            listing_filters["identity_worker_ids"] = [key for key, name in workers.items() if needle in (name or "").casefold()]
        jobs, total = self.job_repository.list_for_listing(
            limit=limit, offset=offset, filters=listing_filters, sort=sort, order=order,
        )
        views = []
        for job in jobs:
            view = self._job_listing_view(job)
            view["target_name"] = targets.get(job.target_id) or job.target_id or ""
            view["worker_name"] = workers.get(job.worker_id) or job.worker_id or ""
            views.append(view)
        return views, total

    def backup_audit_report(self, start_date: str, end_date: str, timezone_name: str) -> Dict[str, Any]:
        period = parse_audit_period(start_date, end_date, timezone_name)
        jobs = self.job_repository.list_started_between("backup.run", period.start_utc, period.end_utc)
        settings = self.get_settings()
        return build_backup_audit_report(
            period=period,
            targets=self.target_repository.list(),
            workers=self.list_workers(),
            retention_policies=self.retention_policy_repository.list(),
            jobs=jobs,
            storage_profiles=self.storage_profile_repository.list(),
            global_cron_expression=getattr(settings, "global_cron_expression", None),
        )

    def job_stats(self, tz_offset_minutes: int = 0) -> Dict[str, Any]:
        self._reconcile_expired_jobs()
        return self.job_repository.job_stats(tz_offset_minutes=tz_offset_minutes)

    def update_job_progress(
        self,
        worker_id: str,
        job_id: str,
        sequence: Any,
        progress: Any,
        log_lines: Any = None,
        lease_token: Optional[str] = None,
        lease_context: Optional[Dict[str, Any]] = None,
        log_timestamps: Any = None,
    ) -> JobRecord:
        self._require_worker(worker_id)
        job = self._require_job(job_id, reconcile=False)
        if job.owner_worker_id != worker_id:
            raise ValueError(f"worker '{worker_id}' does not own job '{job_id}'")
        if not isinstance(lease_token, str) or not hmac.compare_digest(job.lease_token or "", lease_token):
            raise ValueError(f"job '{job_id}' lease token is invalid or stale")
        normalized_sequence, normalized_progress, normalized_lines = self._validate_progress_payload(
            sequence, progress, [] if log_lines is None else log_lines
        )
        normalized_timestamps = self._validate_log_timestamps(normalized_lines, log_timestamps)
        if isinstance(normalized_progress.get("percent_done"), (int, float)) and normalized_progress["percent_done"] >= 100:
            normalized_progress["percent_done"] = 99.9
        if JobStatus.normalize(job.status) != JobStatus.IN_PROGRESS:
            return job

        current_summary = job.result_summary if isinstance(job.result_summary, dict) else {}
        normalized_lease_context = self._lease_context_for_job(job, lease_context, now=utcnow())
        summary_context = self._safe_storage_context(current_summary.get("storage_context"))
        if not summary_context:
            summary_context = self._safe_storage_context(
                (job.payload or {}).get("storage_context") if isinstance(job.payload, dict) else None
            )
        result_summary: Optional[Dict[str, Any]] = {"storage_context": summary_context} if summary_context else {}
        if lease_context is not None:
            result_summary["lease_context"] = normalized_lease_context
            current_summary = dict(current_summary)
            current_summary["lease_context"] = normalized_lease_context
            job.result_summary = current_summary
            job.updated_at = utcnow()
            self.job_repository.save(job)
        updater = getattr(self.job_repository, "update_progress", None)
        if callable(updater):
            updated = updater(
                job_id=job_id,
                worker_id=worker_id,
                lease_token=lease_token,
                sequence=normalized_sequence,
                progress=normalized_progress,
                log_lines=normalized_lines,
                result_summary=result_summary or None,
                log_timestamps=normalized_timestamps,
            )
            if updated is None:
                raise ValueError(f"job '{job_id}' progress lease is invalid or stale")
            self._publish_job_event(updated)
            return updated

        try:
            current_sequence = int(current_summary.get("progress_sequence", 0) or 0)
        except (TypeError, ValueError):
            current_sequence = 0
        if normalized_sequence <= current_sequence:
            return job
        merged_summary = dict(current_summary)
        if result_summary:
            merged_summary.update(result_summary)
        merged_summary["progress"] = normalized_progress
        merged_summary["progress_sequence"] = normalized_sequence
        job.result_summary = merged_summary
        current_lines = list(job.log_lines or [])
        current_timestamps = (
            list(job.log_timestamps)
            if isinstance(job.log_timestamps, list) and len(job.log_timestamps) == len(current_lines)
            else [None] * len(current_lines)
        )
        incoming_timestamps = normalized_timestamps or [None] * len(normalized_lines)
        bounded_lines, bounded_timestamps = self._bounded_job_log_entries(
            job,
            current_lines + normalized_lines,
            current_timestamps + incoming_timestamps,
        )
        job.log_lines = bounded_lines
        job.log_timestamps = bounded_timestamps if any(bounded_timestamps) else None
        job.updated_at = utcnow()
        saved_job = self.job_repository.save(job)
        self._publish_job_event(saved_job)
        return saved_job

    def update_job_status(
        self,
        worker_id: str,
        job_id: str,
        status: str,
        result_summary: Optional[Dict[str, Any]] = None,
        log_lines: Optional[List[str]] = None,
        lease_token: Optional[str] = None,
        lease_context: Optional[Dict[str, Any]] = None,
        log_timestamps: Any = None,
    ) -> JobRecord:
        self._require_worker(worker_id)
        job = self._require_job(job_id, reconcile=False)
        if job.owner_worker_id != worker_id:
            raise ValueError(f"worker '{worker_id}' does not own job '{job_id}'")
        job.status = JobStatus.normalize(job.status)
        if job.status == JobStatus.CANCELED:
            raise ValueError(f"job '{job_id}' is canceled")
        # The lease is a liveness timer for the Control Plane, not a reason to
        # discard the owner's real result: a worker that kept running while the
        # Control Plane was unreachable may report after expiry already flipped
        # the job to the synthetic worker_lease_expired failure.
        current_summary = job.result_summary if isinstance(job.result_summary, dict) else {}
        late_after_lease_expiry = (
            job.status in (JobStatus.FAILED, JobStatus.IN_PROGRESS, JobStatus.UNCONFIRMED)
            and current_summary.get("diagnostic_code") == self.LEASE_DIAGNOSTIC_CODE
        )
        if not isinstance(lease_token, str) or not hmac.compare_digest(job.lease_token or "", lease_token):
            raise ValueError(f"job '{job_id}' lease token is invalid or stale")
        incoming_log_lines = list(log_lines or []) if isinstance(log_lines, (list, tuple)) else []
        normalized_timestamps = self._validate_log_timestamps(incoming_log_lines, log_timestamps)
        incoming_timestamps = normalized_timestamps or [None] * len(incoming_log_lines)
        digest_values = [JobStatus.normalize(status), result_summary, log_lines]
        if normalized_timestamps and any(normalized_timestamps):
            digest_values.append(normalized_timestamps)
        report_digest = hashlib.sha256(json.dumps(
            digest_values,
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode()).hexdigest()
        if job.status != JobStatus.IN_PROGRESS and not late_after_lease_expiry:
            if current_summary.get("_terminal_report_digest") == report_digest:
                return job  # The result was saved, but its network ACK was lost.
            raise ValueError(f"job '{job_id}' is not in progress (current status: {job.status})")
        status = JobStatus.normalize(status)
        if status not in (JobStatus.SUCCEEDED, JobStatus.FAILED):
            raise ValueError(f"job '{job_id}' cannot be completed with status: {status}")
        if late_after_lease_expiry:
            logger.info(
                "Late terminal report accepted after lease expiry for job %s from worker %s (status=%s)",
                job_id,
                worker_id,
                status,
            )
            incoming_log_lines.append(
                "Late terminal report accepted after lease expiry; the worker_lease_expired diagnostic was superseded."
            )
            incoming_timestamps.append(None)
        job.status = status
        job.updated_at = utcnow()
        incoming_lease_context = lease_context
        if incoming_lease_context is None and isinstance(result_summary, dict):
            incoming_lease_context = result_summary.get("lease_context")
        normalized_lease_context = (
            self._lease_context_for_job(job, incoming_lease_context, now=job.updated_at)
            if incoming_lease_context is not None
            else None
        )
        if result_summary is not None or late_after_lease_expiry:
            completed_summary = dict(result_summary) if isinstance(result_summary, dict) else {}
            if normalized_lease_context is not None:
                completed_summary["lease_context"] = normalized_lease_context
            if "storage_context" not in completed_summary:
                context = self._job_storage_context(job)
                if context:
                    completed_summary["storage_context"] = context
            job.result_summary = completed_summary
        elif normalized_lease_context is not None:
            current_summary = dict(job.result_summary) if isinstance(job.result_summary, dict) else {}
            current_summary["lease_context"] = normalized_lease_context
            job.result_summary = current_summary
        completed = dict(job.result_summary) if isinstance(job.result_summary, dict) else {}
        completed["_terminal_report_digest"] = report_digest
        job.result_summary = completed
        current_lines = list(job.log_lines or [])
        current_timestamps = (
            list(job.log_timestamps)
            if isinstance(job.log_timestamps, list) and len(job.log_timestamps) == len(current_lines)
            else [None] * len(current_lines)
        )
        bounded_lines, bounded_timestamps = self._bounded_job_log_entries(
            job,
            current_lines + incoming_log_lines,
            current_timestamps + incoming_timestamps,
        )
        job.log_lines = bounded_lines
        job.log_timestamps = bounded_timestamps if any(bounded_timestamps) else None
        if status in (JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELED):
            job.finished_at = utcnow()
            completed_summary = result_summary or job.result_summary or {}
            if status == JobStatus.SUCCEEDED and job.command == "snapshots.list" and job.target_id:
                if late_after_lease_expiry:
                    logger.info("Late snapshot sync result recorded without updating catalog: target=%s job=%s", job.target_id, job.id)
                else:
                    self._sync_snapshots_from_result(job.target_id, worker_id, completed_summary)
            if status == JobStatus.SUCCEEDED and job.command == "stats.get" and job.target_id:
                self._sync_stats_from_result(job.target_id, worker_id, completed_summary)
            if status == JobStatus.SUCCEEDED:
                self._invalidate_explorer_metadata_after_success(job)
        saved_job = self.job_repository.save(job)
        self._publish_job_event(saved_job)
        if saved_job.command in ("snapshots.list", "snapshot.about", "snapshot.ls", "snapshot.dump"):
            logger.info("Snapshot job completed: target=%s worker=%s job=%s operation=%s status=%s", saved_job.target_id, worker_id, saved_job.id, saved_job.command, status)
        if status == JobStatus.FAILED:
            self._schedule_failed_backup_notifications(saved_job)
        if status == JobStatus.SUCCEEDED:
            try:
                self._schedule_snapshot_sync_after_mutation(saved_job)
            except Exception as exc:
                logger.warning(
                    "Snapshot catalog sync scheduling failed after job %s for target %s (%s)",
                    saved_job.id,
                    saved_job.target_id,
                    type(exc).__name__,
                )
        return saved_job

    def list_workers(self) -> List[WorkerRecord]:
        return [self._worker_view(worker) for worker in self.worker_repository.list()]

    def cancel_job(self, job_id: str) -> JobRecord:
        job = self._require_job(job_id)
        job.status = JobStatus.normalize(job.status)
        if job.status not in (JobStatus.PENDING, JobStatus.IN_PROGRESS, JobStatus.UNCONFIRMED):
            raise ValueError(f"job '{job_id}' cannot be cancelled (current status: {job.status})")
        job.status = JobStatus.CANCELED
        job.updated_at = utcnow()
        if not job.finished_at:
            job.finished_at = utcnow()
        summary = dict(job.result_summary) if isinstance(job.result_summary, dict) else {}
        summary.setdefault("recovery", "operator_canceled")
        summary.setdefault("error", "job canceled")
        summary.setdefault("message", "Job canceled by operator before terminal worker completion.")
        job.result_summary = summary
        if not job.log_lines:
            job.log_lines = ["Job canceled by operator before terminal worker completion."]
        saved_job = self.job_repository.save(job)
        self._publish_job_event(saved_job)
        return job

    def list_targets(self) -> List[BackupTargetRecord]:
        return self.target_repository.list()

    def list_snapshots(self, target_id: str) -> List[SnapshotRecord]:
        self._require_target(target_id)
        return self.snapshot_repository.list_by_target(target_id)

    def get_target_stats(self, target_id: str) -> Optional[TargetStatsRecord]:
        self._require_target(target_id)
        return self.target_stats_repository.get_by_target(target_id)

    def validate_target(self, target_id: str) -> Dict[str, Any]:
        target = self._require_target(target_id)
        issues: List[str] = []
        warnings: List[str] = []

        runtime_type = self._normalize_runtime_type(getattr(target, "runtime_type", None))
        if runtime_type in {"docker", "kubernetes", "native"}:
            try:
                self._validate_target_runtime(
                    worker_id=target.worker_id,
                    runtime_type=runtime_type,
                    namespace=getattr(target, "namespace", None),
                    pvc_names=getattr(target, "pvc_names", []),
                    compose_project=target.compose_project,
                    volume_targets=target.volume_targets,
                    runtime_environment=target.runtime_environment,
                    runtime_volumes=target.runtime_volumes,
                    restore_defaults=target.restore_defaults,
                    filesystem_paths=getattr(target, "filesystem_paths", []),
                )
            except ValueError as exc:
                issues.append(str(exc))

        if runtime_type != "native" and not target.runtime_image:
            issues.append("runtime_image is required")
        if runtime_type == "native":
            if not getattr(target, "filesystem_paths", []):
                warnings.append("No filesystem_paths configured")
        elif not target.volume_targets and "BACKUP_SOURCES" not in target.runtime_environment:
            warnings.append("No volume_targets or BACKUP_SOURCES configured")
        if target.backup_strategy == "restic":
            has_secret_password = False
            if target.storage_profile_id:
                profile = self._require_storage_profile(target.storage_profile_id)
                has_secret_password = "RESTIC_PASSWORD" in profile.secret_refs or "RESTIC_PASSWORD" in profile.environment
            repository_resolution_error = None
            try:
                resolved_environment, _, _ = self._resolve_runtime_dependencies(target)
                has_repository = bool(resolved_environment.get("RESTIC_REPOSITORY"))
            except ValueError as exc:
                repository_resolution_error = str(exc)
                has_repository = False
            if repository_resolution_error:
                issues.append(repository_resolution_error)
            elif not has_repository:
                issues.append("RESTIC_REPOSITORY is not configured in target or storage profile")
            if "RESTIC_PASSWORD" not in target.runtime_environment and not has_secret_password:
                issues.append("RESTIC_PASSWORD is not configured in target or storage profile")
        if target.retention_policy_id:
            self._require_retention_policy(target.retention_policy_id)
        if target.restore_defaults:
            restore_target_path = target.restore_defaults.get("target_path") or target.restore_defaults.get("RESTORE_TARGET_PATH")
            if restore_target_path and not any(spec.get("bind") == restore_target_path for spec in target.runtime_volumes.values()):
                warnings.append(f"restore target path {restore_target_path} is not currently mounted in runtime_volumes")

        return {
            "target_id": target.id,
            "valid": not issues,
            "issues": issues,
            "warnings": warnings,
        }

    def get_inventory(self, worker_id: str) -> Optional[InventorySnapshot]:
        self._require_worker(worker_id)
        return self.inventory_repository.get_by_worker(worker_id)

    @classmethod
    def _validate_snapshot_id(cls, value: Any) -> str:
        if not isinstance(value, str) or not cls.SNAPSHOT_ID_PATTERN.fullmatch(value):
            raise ValueError("invalid snapshot ID")
        return value

    @classmethod
    def _normalize_snapshot_path(cls, value: Any) -> str:
        if value is None:
            value = ""
        if not isinstance(value, str):
            raise ValueError("snapshot path must be a POSIX string")
        if value == "":
            return "/"
        if len(value) > 4096 or "\x00" in value:
            raise ValueError("snapshot path is invalid")
        if "\\" in value or any(ord(character) < 32 for character in value):
            raise ValueError("snapshot path must use POSIX separators")
        if value.startswith("//") or re.match(r"^[A-Za-z]:", value):
            raise ValueError("host absolute paths are not allowed")
        if ".." in value.split("/"):
            raise ValueError("snapshot path traversal is not allowed")
        forbidden = frozenset({";", "|", "&", "`", "$", ">", "<", '"', "'", "\n", "\r", "(", ")", "{", "}", "[", "]", "*", "?", "!"})
        if any(character in forbidden for character in value):
            raise ValueError("snapshot path contains unsupported characters")
        candidate = value if value.startswith("/") else f"/{value}"
        normalized = posixpath.normpath(candidate)
        return normalized if normalized.startswith("/") else "/"

    @classmethod
    def _normalize_request_id(cls, value: Optional[str]) -> str:
        if value is None:
            return str(uuid4())
        if (
            not isinstance(value, str)
            or not value
            or len(value) > cls.MAX_REQUEST_ID_LENGTH
            or not cls.REQUEST_ID_PATTERN.fullmatch(value)
        ):
            raise ValueError("malformed request ID")
        return value

    @classmethod
    def _validate_max_entries(cls, value: Optional[int]) -> Optional[int]:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0 or value > cls.MAX_SNAPSHOT_ENTRIES:
            raise ValueError(f"max_entries must be between 1 and {cls.MAX_SNAPSHOT_ENTRIES}")
        return value

    @classmethod
    def _validate_search_query(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str) or len(value) > cls.MAX_SEARCH_QUERY_LENGTH:
            raise ValueError("search query is invalid")
        if value == "":
            return None
        if "\x00" in value or any(ord(character) < 32 for character in value):
            raise ValueError("search query is invalid")
        return value

    @staticmethod
    def _validate_max_output_bytes(value: Optional[int], archive: bool) -> Optional[int]:
        if value is None:
            return None
        maximum = 64 * 1024 * 1024 if archive else 16 * 1024 * 1024
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0 or value > maximum:
            raise ValueError(f"max_output_bytes must be between 1 and {maximum}")
        return value

    @staticmethod
    def _validate_snapshot_explorer_listing_max_output_bytes(value: Optional[int]) -> Optional[int]:
        if value is None:
            return None
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < SettingsRecord.MIN_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES
            or value > SettingsRecord.MAX_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES
        ):
            raise ValueError(
                "snapshot_explorer_listing_max_output_bytes must be an integer between "
                f"{SettingsRecord.MIN_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES} and "
                f"{SettingsRecord.MAX_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES}"
            )
        return value

    @staticmethod
    def _effective_snapshot_explorer_listing_max_output_bytes(settings: Optional[SettingsRecord]) -> int:
        value = (
            getattr(
                settings,
                "snapshot_explorer_listing_max_output_bytes",
                SettingsRecord.DEFAULT_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES,
            )
            if settings is not None
            else SettingsRecord.DEFAULT_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES
        )
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < SettingsRecord.MIN_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES
            or value > SettingsRecord.MAX_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES
        ):
            return SettingsRecord.DEFAULT_SNAPSHOT_EXPLORER_LISTING_MAX_OUTPUT_BYTES
        return value

    @staticmethod
    def _validate_job_log_maintenance_enabled(value: Optional[bool]) -> Optional[bool]:
        if value is None:
            return None
        if not isinstance(value, bool):
            raise ValueError("job_log_maintenance_enabled must be a boolean")
        return value

    @staticmethod
    def _validate_job_log_maintenance_days(value: Any, field_name: str) -> Optional[int]:
        if value is None:
            return None
        minimum = SettingsRecord.MIN_JOB_LOG_MAINTENANCE_DAYS
        maximum = SettingsRecord.MAX_JOB_LOG_MAINTENANCE_DAYS
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < minimum
            or value > maximum
        ):
            raise ValueError(
                f"{field_name} must be a positive integer between {minimum} and {maximum} days"
            )
        return value

    @classmethod
    def _validate_job_log_quota_enabled(cls, value: Any):
        if value is None:
            return None
        if value is SETTINGS_UNSET or isinstance(value, bool) is False:
            raise ValueError("job_log_quota_enabled must be a boolean")
        return bool(value)

    @classmethod
    def _validate_job_log_quota_gib(cls, value: Any):
        if value is SETTINGS_UNSET:
            return SETTINGS_UNSET
        if value is None:
            return None
        minimum = SettingsRecord.MIN_JOB_LOG_QUOTA_GIB
        maximum = SettingsRecord.MAX_JOB_LOG_QUOTA_GIB
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < minimum
            or value > maximum
        ):
            raise ValueError(
                f"job_log_quota_gib must be an integer between {minimum} and {maximum} GiB"
            )
        return value

    # -- T3 S4: confirmed admin cutoff prune (ADMIN only, destructive) ------

    def _job_log_prune_supported(self) -> bool:
        return all(
            hasattr(self.job_repository, name)
            for name in (
                "request_job_log_prune",
                "run_job_log_prune_batch",
                "job_log_prune_state",
            )
        )

    def request_job_log_prune(
        self,
        cutoff_date: Any,
        acknowledge: bool = False,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Accept an admin-confirmed cutoff prune as persisted resumable state.

        Validates a strict YYYY-MM-DD calendar date that is not in the future,
        requires the explicit acknowledgment, and answers idempotently for the
        same pending cutoff while a conflicting pending prune raises
        JobLogPruneConflict. Nothing is scanned or deleted synchronously.
        """
        if not self._job_log_prune_supported():
            raise ValueError(
                "Cutoff pruning of job logs is unsupported for the in-memory job "
                "repository: it is nonpersistent, so there is nothing to prune."
            )
        if acknowledge is not True:
            raise ValueError(
                "Pruning stored job logs is irreversible: the request must "
                "be acknowledged"
            )
        if isinstance(cutoff_date, bool) or not isinstance(cutoff_date, str):
            raise ValueError("cutoff_date must be a YYYY-MM-DD calendar date string")
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", cutoff_date):
            raise ValueError("cutoff_date must be a YYYY-MM-DD calendar date string")
        try:
            selected = datetime.fromisoformat(f"{cutoff_date}T00:00:00")
        except ValueError:
            raise ValueError(f"cutoff_date is not a real calendar date: {cutoff_date}")
        if selected.date() > utcnow().date():
            raise ValueError("cutoff_date must not be a date in the future")
        result = self.job_repository.request_job_log_prune(cutoff_date, now=now)
        return {
            **result,
            "semantics": JOB_LOG_PRUNE_SEMANTICS,
        }

    def job_log_prune_state(self) -> Optional[Dict[str, Any]]:
        if not self._job_log_prune_supported():
            return None
        return self.job_repository.job_log_prune_state()

    def job_log_maintenance_status(self, maintenance=None) -> Dict[str, Any]:
        """Measured usage and recent quota breach/eviction for Global Settings.

        Used by the GET /api/v1/settings route. No secrets and no log text:
        only byte totals, row counts, day/quota configuration, bounded policy
        event records and lane metrics. The in-memory (nonpersistent) backend
        reports maintenance as unsupported while the configuration still
        round-trips.
        """
        settings = self.get_settings()
        repo = self.job_repository
        supported = all(
            hasattr(repo, name)
            for name in (
                "job_log_usage",
                "expire_job_logs",
                "evict_job_logs_for_quota",
                "record_job_log_policy_events",
            )
        )
        payload: Dict[str, Any] = {
            "supported": supported,
            "backend": "sqlite" if supported else "memory",
            "enabled": bool(settings.job_log_maintenance_enabled) if settings is not None else False,
            "archive_after_days": getattr(settings, "job_log_archive_after_days", None) if settings is not None else None,
            "retention_days": getattr(settings, "job_log_retention_days", None) if settings is not None else None,
            "quota_gib": getattr(settings, "job_log_quota_gib", None) if settings is not None else None,
            "quota_enabled": getattr(settings, "job_log_quota_enabled", None) if settings is not None else None,
            "quota_active": effective_job_log_quota_enabled(settings),
            "usage": None,
            "quota_breached": False,
            "events": [],
            "prune_state": None,
        }
        if not supported:
            payload["message"] = (
                "Mantenimiento de logs no disponible para el backend en memoria: "
                "los datos no son persistentes. La configuracion se guarda pero no se aplica."
            )
            return payload
        payload["usage"] = repo.job_log_usage()
        payload["events"] = repo.job_log_policy_events()
        if hasattr(repo, "job_log_prune_state"):
            payload["prune_state"] = repo.job_log_prune_state()
        # Compact indexing progress (B1): never a jobs-table scan; the UI uses
        # it to explain a pending prune while the bounded backfill runs.
        payload["indexing"] = {
            "complete": bool(payload["usage"].get("complete") or False),
            "accounted_rows": int(payload["usage"].get("accounted_rows") or 0),
        }
        if maintenance is not None:
            payload.update(maintenance.status())
            payload["supported"] = supported
        else:
            quota_gib = payload["quota_gib"]
            usage = payload["usage"]
            # Strict breach (B2): exactly-at-quota is not an excess.
            if quota_gib is not None and usage["measured_bytes"] > quota_gib * 1024 ** 3:
                payload["quota_breached"] = True
        return payload

    def _validate_snapshot_metadata_target(self, target_id: str, snapshot_id: str) -> None:
        for snapshot in self.snapshot_repository.list_by_target(target_id):
            if snapshot.snapshot_id != snapshot_id:
                continue
            metadata_target_id = getattr(snapshot, "target_id", target_id)
            if metadata_target_id == target_id:
                return
            raise ValueError("snapshot metadata belongs to another target")

        for candidate_target in self.target_repository.list():
            if candidate_target.id == target_id:
                continue
            for snapshot in self.snapshot_repository.list_by_target(candidate_target.id):
                if snapshot.snapshot_id != snapshot_id:
                    continue
                raise ValueError("snapshot metadata belongs to another target")

    @staticmethod
    def _safe_snapshot_about_text(value: Any, limit: int = 256) -> Optional[str]:
        if not isinstance(value, str) or not value or len(value) > limit:
            return None
        if "\x00" in value or any(ord(character) < 32 for character in value):
            return None
        if re.search(r"(?i)(?:password|secret|token|credential|repository|rclone|https?://|(?:s3|gs|azure|local|file):)", value):
            return None
        return value

    @classmethod
    def _safe_snapshot_about_values(cls, values: Any) -> List[str]:
        if not isinstance(values, list):
            return []
        safe = []
        for value in values[:64]:
            normalized = cls._safe_snapshot_about_text(value)
            if normalized is not None:
                safe.append(normalized)
        return safe

    def _snapshot_about_metadata(self, target_id: Optional[str], snapshot_id: str) -> Dict[str, Any]:
        metadata: Dict[str, Any] = {
            "snapshot_id": snapshot_id,
            "created_at": None,
            "hostname": None,
            "paths": [],
            "tags": [],
        }
        if not isinstance(target_id, str):
            return metadata
        for snapshot in self.snapshot_repository.list_by_target(target_id):
            if snapshot.snapshot_id != snapshot_id or getattr(snapshot, "target_id", target_id) != target_id:
                continue
            created_at = getattr(snapshot, "created_at", None)
            if hasattr(created_at, "isoformat"):
                created_at = created_at.isoformat()
            metadata["created_at"] = self._safe_snapshot_about_text(created_at, 128)
            metadata["hostname"] = self._safe_snapshot_about_text(getattr(snapshot, "hostname", None))
            metadata["paths"] = self._safe_snapshot_about_values(getattr(snapshot, "paths", []))
            metadata["tags"] = self._safe_snapshot_about_values(getattr(snapshot, "tags", []))
            break
        return metadata

    def _snapshot_job_contract(self, job: JobRecord) -> Dict[str, Any]:
        status = JobStatus.normalize(job.status)
        payload = job.payload if isinstance(job.payload, dict) else {}
        summary = job.result_summary if isinstance(job.result_summary, dict) else {}
        entries = summary.get("entries") if isinstance(summary.get("entries"), list) else []
        entries = [entry for entry in entries if isinstance(entry, dict)]
        b64_content = summary.get("b64_content") if isinstance(summary.get("b64_content"), str) else ""
        error = summary.get("error") if isinstance(summary.get("error"), str) else None
        if not error and status == JobStatus.CANCELED:
            error = "job canceled"
        if not error and status == JobStatus.FAILED:
            error = "snapshot read failed"
        if status == JobStatus.SUCCEEDED and error:
            status = JobStatus.FAILED
        if (
            job.command == "snapshot.ls"
            and status == JobStatus.SUCCEEDED
            and summary.get("listing_complete") is not True
        ):
            status = JobStatus.FAILED
            error = error or "snapshot listing was incomplete"
        if error:
            error = self._redact_job_text(error, self._job_sensitive_values(job))[:2048]
        source = summary.get("source")
        if not isinstance(source, str) or not source:
            source = "durable" if status != JobStatus.SUCCEEDED else "restic"
        contract = {
            "schema_version": 1,
            "request_id": payload.get("request_id"),
            "job_id": job.id,
            "status": status,
            "source": source,
            "cache_hit": bool(summary.get("cache_hit", False)),
            "entries": entries,
            "b64_content": b64_content,
            "error": error,
        }
        contract.update(self._safe_snapshot_listing_diagnostics(summary))
        if job.command == "snapshot.about":
            snapshot_id = payload.get("snapshot_id")
            if isinstance(snapshot_id, str) and self.SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id):
                contract.update(self._snapshot_about_metadata(job.target_id, snapshot_id))
            contract["stats"] = self._safe_snapshot_about_stats(summary.get("stats"))
        return contract

    def _repository_fingerprint(self, target: BackupTargetRecord) -> str:
        environment, _, resolved_files = self._resolve_runtime_dependencies(target)
        repository = environment.get("RESTIC_REPOSITORY")
        if not repository:
            repository, _ = self._resolve_effective_repository(
                target,
                environment,
                compose_path=False,
                resolved_files=resolved_files,
            )
        if not repository and target.backup_strategy == "restic":
            path_storage = self._normalize_path_storage(getattr(target, "path_storage", None))
            if path_storage:
                repository = f"target:{target.id}:path_storage:{path_storage}"
        if not repository and target.backup_strategy != "restic":
            settings = self.get_settings()
            if settings and settings.restic_repository_base:
                base = settings.restic_repository_base.strip("/")
                safe_name = re.sub(r"[^a-zA-Z0-9._-]", "-", target.name or target.id)
                repository = f"{base}/{safe_name}"
        repository = repository or f"target:{target.id}"
        return hashlib.sha256(str(repository).encode("utf-8")).hexdigest()

    def get_live_target_revision(self, target_id: str) -> str:
        return self._live_target_revision(self._require_target(target_id))

    def get_live_target_context(self, target_id: str) -> Dict[str, Any]:
        target = self._require_target(target_id)
        worker = self.worker_repository.get(target.worker_id)
        profile = (
            self.storage_profile_repository.get(target.storage_profile_id)
            if target.storage_profile_id
            else None
        )
        eligible, reason = self._live_target_eligibility(target, worker, profile)
        return {
            "target_id": target.id,
            "worker_id": target.worker_id,
            "config_revision": self._live_target_revision(target, worker, profile),
            "eligible": eligible,
            "reason": reason,
        }

    def is_live_target_eligible(self, target_id: str) -> bool:
        return bool(self.get_live_target_context(target_id)["eligible"])

    def _live_target_revision(
        self,
        target: BackupTargetRecord,
        worker: Optional[WorkerRecord] = None,
        profile=None,
    ) -> str:
        worker = worker if worker is not None else self.worker_repository.get(target.worker_id)
        if target.storage_profile_id and profile is None:
            profile = self.storage_profile_repository.get(target.storage_profile_id)

        revision_inputs = {
            "schema_version": self.LIVE_REVISION_SCHEMA_VERSION,
            "target": {
                "id": target.id,
                "worker_id": target.worker_id,
                "enabled": bool(target.enabled),
                "live_access_enabled": bool(target.live_access_enabled),
                "compose_project": target.compose_project,
                "volume_targets": list(target.volume_targets or []),
                "runtime_volumes": dict(target.runtime_volumes or {}),
                "runtime_type": target.runtime_type,
                "filesystem_paths": list(target.filesystem_paths or []),
                "runtime_image": target.runtime_image,
                "runtime_network_mode": target.runtime_network_mode,
                "updated_at": target.updated_at.isoformat() if target.updated_at else None,
            },
            "worker": (
                {
                    "id": worker.id,
                    "name": worker.name,
                    "host_name": worker.host_name,
                    "version": worker.version,
                    "labels": dict(worker.labels or {}),
                    "status": worker.status,
                }
                if worker is not None
                else {"id": target.worker_id, "missing": True}
            ),
            "storage_profile": (
                {
                    "id": profile.id,
                    "updated_at": profile.updated_at.isoformat() if profile.updated_at else None,
                }
                if profile is not None
                else (
                    {"id": target.storage_profile_id, "missing": True}
                    if target.storage_profile_id
                    else None
                )
            ),
        }
        try:
            canonical = json.dumps(
                revision_inputs,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("live target configuration cannot be canonicalized") from exc
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _live_target_eligibility(self, target, worker, profile):
        if not target.live_access_enabled:
            return False, "live_access_disabled"
        if not target.enabled:
            return False, "target_disabled"
        if worker is None:
            return False, "worker_missing"
        worker_status = self._worker_status(worker)
        if worker_status != WorkerStatus.ONLINE:
            return False, f"worker_{worker_status}"
        if target.storage_profile_id and profile is None:
            return False, "storage_profile_missing"
        return True, None

    def _invalidate_explorer_metadata_after_success(self, job: JobRecord) -> None:
        if not job.target_id:
            return
        command = job.command
        runtime_command = str((job.payload or {}).get("command", ""))
        if command not in self.CACHE_INVALIDATING_COMMANDS and not re.search(r"\b(forget|prune)\b", runtime_command):
            return
        target = self.target_repository.get(job.target_id)
        if target is None:
            return
        if self.cache_repository:
            self.cache_repository.bump_generation(target.id, self._repository_fingerprint(target))
        if self.index_repository:
            self.index_repository.delete_for_target(target.id)

    def _schedule_snapshot_sync_after_mutation(self, job: JobRecord) -> Optional[JobRecord]:
        if JobStatus.normalize(job.status) != JobStatus.SUCCEEDED or not job.target_id:
            return None
        command = str(job.command or "")
        runtime_command = str((job.payload or {}).get("command", ""))
        if command not in self.CATALOG_MUTATING_COMMANDS and not re.search(r"\b(forget|prune)\b", runtime_command):
            return None
        target = self._require_target(job.target_id)
        if target.worker_id != job.worker_id or self.has_active_snapshot_sync_for_target(target.id, target.worker_id):
            return None
        return self.dispatch_snapshot_sync_for_target(
            target.id,
            requested_by="system",
            trigger="automatic",
        )

    def _cleanup_orphaned_explorer_metadata(self) -> None:
        targets = self.target_repository.list()
        if self.index_repository:
            self.index_repository.cleanup_orphaned([target.id for target in targets])
        if self.cache_repository:
            self.cache_repository.cleanup_orphaned(
                [(target.id, self._repository_fingerprint(target)) for target in targets]
            )

    def _require_worker(self, worker_id: str) -> WorkerRecord:
        worker = self.worker_repository.get(worker_id)
        if worker is None:
            raise ValueError(f"worker not found: {worker_id}")
        return worker

    @classmethod
    def _worker_offline_after_seconds(cls) -> float:
        raw = os.environ.get("WORKER_OFFLINE_AFTER_SECONDS", str(cls.DEFAULT_WORKER_OFFLINE_AFTER_SECONDS))
        try:
            value = float(raw)
        except (TypeError, ValueError):
            return cls.DEFAULT_WORKER_OFFLINE_AFTER_SECONDS
        if not math.isfinite(value) or not cls.MIN_WORKER_OFFLINE_AFTER_SECONDS <= value <= cls.MAX_WORKER_OFFLINE_AFTER_SECONDS:
            return cls.DEFAULT_WORKER_OFFLINE_AFTER_SECONDS
        return value

    @classmethod
    def _worker_status(cls, worker: WorkerRecord, now: Optional[datetime] = None) -> str:
        if worker.status == WorkerStatus.DISABLED:
            return WorkerStatus.DISABLED
        if worker.status != WorkerStatus.ONLINE or worker.last_seen_at is None:
            return WorkerStatus.OFFLINE
        now = now or utcnow()
        last_seen_at = worker.last_seen_at
        if last_seen_at.tzinfo is not None and now.tzinfo is None:
            last_seen_at = last_seen_at.replace(tzinfo=None)
        try:
            age_seconds = (now - last_seen_at).total_seconds()
        except TypeError:
            return WorkerStatus.OFFLINE
        return WorkerStatus.ONLINE if age_seconds <= cls._worker_offline_after_seconds() else WorkerStatus.OFFLINE

    @classmethod
    def _worker_view(cls, worker: WorkerRecord) -> WorkerRecord:
        view = copy.copy(worker)
        view.status = cls._worker_status(worker)
        return view

    def is_worker_eligible(self, worker_id: str) -> bool:
        worker = self._require_worker(worker_id)
        return self._worker_status(worker) == WorkerStatus.ONLINE

    def _require_eligible_worker(self, worker_id: str) -> WorkerRecord:
        worker = self._require_worker(worker_id)
        status = self._worker_status(worker)
        if status != WorkerStatus.ONLINE:
            raise ValueError(
                f"worker '{worker_id}' is not eligible (status: {status}; a recent heartbeat is required)"
            )
        return worker

    def _reconcile_expired_jobs(self) -> int:
        reconcile = getattr(self.job_repository, "reconcile_expired_leases", None)
        if not callable(reconcile):
            return 0
        now = utcnow()
        expired_ids = self._capture_expired_lease_context(now)
        deadline_ids = self._capture_unknown_outcome_candidates(now)
        reconciled = reconcile()
        if reconciled:
            for job_id in expired_ids:
                job = self.job_repository.get(job_id)
                if job is not None:
                    self._publish_job_event(job)
                    # No terminal result was received: do not send a failure alert.
            for job_id in deadline_ids:
                job = self.job_repository.get(job_id)
                if job is None:
                    continue
                if JobStatus.normalize(job.status) != JobStatus.UNCONFIRMED:
                    continue
                logger.info(
                    "Job %s reached the 24-hour confirmation deadline; outcome recorded as "
                    "unknown (not failed or succeeded) and new tasks are unblocked.",
                    job_id,
                )
                if UNCONFIRMED_OUTCOME_LOG not in (job.log_lines or []):
                    job.log_lines = list(job.log_lines or []) + [UNCONFIRMED_OUTCOME_LOG]
                    self.job_repository.save(job)
                self._publish_job_event(job)
                # Missing communication never becomes a failure alert.
        return reconciled

    def _capture_unknown_outcome_candidates(self, now: datetime) -> List[str]:
        """Awaiting-confirmation jobs whose 24-hour deadline already passed.

        Uses the bounded repository candidate query when available so a
        large jobs table is never deserialized on every reconciliation.
        """
        candidates: List[str] = []
        select_candidates = getattr(self.job_repository, "list_for_unconfirmed_outcomes", None)
        try:
            jobs = select_candidates() if callable(select_candidates) else self.job_repository.list()
        except (TypeError, ValueError, json.JSONDecodeError):
            return candidates
        for job in jobs:
            if JobStatus.normalize(job.status) != JobStatus.IN_PROGRESS:
                continue
            summary = job.result_summary if isinstance(job.result_summary, dict) else {}
            if summary.get("diagnostic_code") != self.LEASE_DIAGNOSTIC_CODE:
                continue
            deadline = self._confirmation_deadline(summary, job.updated_at)
            if deadline is not None and deadline <= now:
                candidates.append(job.id)
        return candidates

    @classmethod
    def _confirmation_deadline(cls, summary: Dict[str, Any], updated_at: Optional[datetime]) -> Optional[datetime]:
        raw = summary.get(cls.CONFIRMATION_DEADLINE_KEY)
        if isinstance(raw, str) and raw:
            try:
                deadline = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if deadline.tzinfo:
                    deadline = deadline.astimezone(timezone.utc).replace(tzinfo=None)
                return deadline
            except (TypeError, ValueError, OverflowError):
                pass
        if updated_at is None:
            return None
        if updated_at.tzinfo:
            updated_at = updated_at.astimezone(timezone.utc).replace(tzinfo=None)
        return updated_at + timedelta(seconds=cls.JOB_UNCONFIRMED_AFTER_SECONDS)

    def _require_target(self, target_id: str) -> BackupTargetRecord:
        target = self.target_repository.get(target_id)
        if target is None:
            raise ValueError(f"target not found: {target_id}")
        return target

    def _wait_for_job_completion(self, job_id: str, timeout_seconds: int = 60) -> Dict[str, Any]:
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            job = self.job_repository.get(job_id)
            if job and job.status in (JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELED):
                return {
                    "status": job.status,
                    "logs": "\n".join(job.log_lines or []),
                    "result_summary": job.result_summary or {},
                }
            time.sleep(1)
        return {"status": "timeout", "logs": "", "result_summary": {}}

    def _require_job(self, job_id: str, reconcile: bool = True) -> JobRecord:
        job = self.get_job(job_id) if reconcile else self.job_repository.get(job_id)
        if job is None:
            raise ValueError(f"job not found: {job_id}")
        return job

    def _require_storage_profile(self, profile_id: str) -> StorageProfileRecord:
        profile = self.storage_profile_repository.get(profile_id)
        if profile is None:
            raise ValueError(f"storage profile not found: {profile_id}")
        return profile

    def _require_retention_policy(self, policy_id: Optional[str]) -> RetentionPolicyRecord:
        if not policy_id:
            raise ValueError("retention policy not configured")
        policy = self.retention_policy_repository.get(policy_id)
        if policy is None:
            raise ValueError(f"retention policy not found: {policy_id}")
        return policy

    def _require_secret(self, secret_id: str) -> SecretRecord:
        secret = self.secret_repository.get(secret_id)
        if secret is None:
            raise ValueError(f"secret not found: {secret_id}")
        return secret

    def _resolve_secret_refs(self, secret_refs: Dict[str, str]) -> Dict[str, str]:
        resolved = {}
        for env_name, secret_id in secret_refs.items():
            resolved[env_name] = self.secret_codec.decrypt(self._require_secret(secret_id).ciphertext)
        return resolved

    def _resolve_file_secret_refs(self, file_secret_refs: Dict[str, str]) -> List[Dict[str, str]]:
        resolved = []
        for container_path, secret_id in file_secret_refs.items():
            secret = self._require_secret(secret_id)
            resolved.append(
                {
                    "container_path": container_path,
                    "content": self.secret_codec.decrypt(secret.ciphertext),
                    "secret_id": secret.id,
                    "secret_name": secret.name,
                }
            )
        return resolved

    def _validate_storage_profile_file_secret_refs(self, backend_type: str, file_secret_refs: Dict[str, str]) -> None:
        if len(file_secret_refs) > 1:
            raise ValueError("storage profile supports only one file secret reference")
        if not file_secret_refs:
            return

        container_path, secret_id = next(iter(file_secret_refs.items()))
        if not container_path.strip():
            raise ValueError("file secret reference path is required")

        secret = self._require_secret(secret_id)
        if secret.secret_type != "file":
            raise ValueError("storage profile file secret reference must point to a file secret")

        if "rclone" not in backend_type.lower():
            return

        if not container_path.strip().endswith("rclone.conf"):
            raise ValueError("rclone storage profile file secret must mount to an rclone.conf path")

        content = self.secret_codec.decrypt(secret.ciphertext)
        self._validate_single_rclone_profile_content(content)

    @staticmethod
    def _validate_single_rclone_profile_content(content: str) -> None:
        section_headers = re.findall(r"(?m)^\s*\[([^\]\r\n]+)\]\s*$", content or "")
        if len(section_headers) != 1:
            raise ValueError("rclone profile secret must contain exactly one [profile] entry")
        if not re.search(r"(?m)^\s*type\s*=\s*\S+\s*$", content or ""):
            raise ValueError("rclone profile secret must include a type = ... entry")

    @staticmethod
    def _extract_rclone_remote_name_from_content(content: Any) -> Optional[str]:
        section_headers = re.findall(r"(?m)^\s*\[([^\]\r\n]+)\]\s*$", content or "")
        return section_headers[0] if section_headers else None

    def _extract_rclone_remote_name(self, secret_id: str) -> Optional[str]:
        secret = self.secret_repository.get(secret_id)
        if not secret:
            return None
        content = self.secret_codec.decrypt(secret.ciphertext)
        return self._extract_rclone_remote_name_from_content(content)

    def _sync_snapshots_from_result(self, target_id: str, worker_id: str, result_summary: Dict[str, Any]) -> None:
        raw_snapshots = result_summary.get("snapshots") or []
        snapshots: List[SnapshotRecord] = []
        for item in raw_snapshots:
            timestamp = item.get("time") or item.get("timestamp") or utcnow().isoformat()
            try:
                created_at = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).replace(tzinfo=None)
            except (ValueError, AttributeError):
                created_at = utcnow().replace(tzinfo=None)
            snapshots.append(
                SnapshotRecord(
                    target_id=target_id,
                    worker_id=worker_id,
                    snapshot_id=item.get("short_id") or item.get("id") or "unknown",
                    created_at=created_at,
                    hostname=item.get("hostname"),
                    paths=item.get("paths") or [],
                    tags=item.get("tags") or [],
                    summary=item,
                )
            )
        self.snapshot_repository.replace_for_target(target_id, snapshots)

    def _sync_stats_from_result(self, target_id: str, worker_id: str, result_summary: Dict[str, Any]) -> None:
        legacy_stats = self._safe_target_stats(result_summary.get("stats"))
        stats_by_mode = self._safe_target_stats_by_mode(result_summary.get("stats_by_mode"))
        if set(stats_by_mode) == set(self.TARGET_STATS_MODES):
            persisted_stats = dict(legacy_stats or stats_by_mode["raw-data"])
            persisted_stats["modes"] = stats_by_mode
        elif legacy_stats:
            # Keep older workers and existing consumers compatible while the
            # second mode is not available yet.
            persisted_stats = legacy_stats
        else:
            return
        stats_record = self.target_stats_repository.get_by_target(target_id) or TargetStatsRecord(
            target_id=target_id,
            worker_id=worker_id,
        )
        stats_record.worker_id = worker_id
        stats_record.stats = persisted_stats
        stats_record.updated_at = utcnow()
        self.target_stats_repository.save(stats_record)
