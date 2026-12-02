import base64
import inspect
import json
import logging
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional
from urllib.error import HTTPError

from src.control_plane.domain.models import JobStatus
from src.manual_backup_limits import MAX_MANUAL_BACKUP_BYTES, MANUAL_BACKUP_WRITE_COMMAND
from src.restic_executable import (
    resolve_restic_executable,
    restic_command_with_backend_options,
    restic_subprocess_environment,
)
from src.worker_agent.domain.models import WorkerAgentConfig, WorkerJobExecutionResult
from src.worker_agent.infrastructure.adapters.docker_runtime import DockerRuntimeAdapter
from src.worker_agent.infrastructure.adapters.manual_backup_runtime import (
    MANUAL_BACKUP_SNAPSHOT_PATH,
    write_manual_snapshot,
)
from src.worker_agent.infrastructure.adapters.native_runtime import NativeRuntimeAdapter
from src.worker_agent.infrastructure.filesystem_size_estimator import estimate_filesystem_size_bounded
from src.worker_agent.application.ports.runtime_port import RuntimePort
from src.worker_agent.infrastructure.adapters.live_file_runtime import LiveAccessDeniedError, LiveFileRuntime, LiveFileSource, LiveRuntimeError
from src.worker_agent.infrastructure.adapters.redis_cache import RedisSnapshotCache
from src.worker_agent.infrastructure.api_client.control_plane_client import (
    MANUAL_BACKUP_ENVIRONMENT_HEADER,
    ControlPlaneClient,
    _decode_manual_environment_header,
)
from src.worker_agent.application.services.live_target_session_manager import LiveTargetSessionKey, LiveTargetSessionManager
from src.worker_agent.infrastructure.security.job_recovery_journal import WorkerJobRecoveryJournal
from src.worker_agent.infrastructure.security.terminal_report_journal import WorkerTerminalReportJournal
from src.worker_agent.infrastructure.security.progress_report_journal import WorkerProgressReportJournal
import hashlib

logger = logging.getLogger(__name__)
LIVE_MOUNT_SOURCES_LIMIT = 64
LIVE_MOUNT_FOLDER_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
LIVE_FAILURE_REASONS = {
    "protected_volume",
    "source_unavailable",
    "helper_start_failed",
    "helper_request_failed",
    "live_session_unavailable",
    "invalid_source",
    "invalid_request",
}


class _LiveRequestFailure(RuntimeError):
    def __init__(self, reason: str):
        self.reason = reason if reason in LIVE_FAILURE_REASONS else "live_session_unavailable"
        super().__init__(self.reason)


# ---- manual backup version dump / retention (T5) ----------------------------

#: Manual download and retention commands; the durable Control Plane-side
#: values live in the download service and a test pins this equality.
MANUAL_BACKUP_VERSION_DUMP_COMMAND = "manual_backup.version_dump"
MANUAL_BACKUP_VERSION_RETENTION_COMMAND = "manual_backup.retention"
#: Bounded request metadata header for the signed result upload (never URL).
MANUAL_BACKUP_METADATA_HEADER = "X-Manual-Backup-Metadata"
_MANUAL_BACKUP_FORGET_ARG_LIMIT = 64
_MANUAL_BACKUP_FORGET_ARG_BYTES = 256
_MANUAL_RUN_TIMEOUT_SECONDS = 900
#: Bounded child runtime for one catalog listing and one Restic dump: a
#: stalled dump child must never hold the worker for minutes (the write
#: adapter bounds its single Restic attempt at 120 s the same way).
_MANUAL_BACKUP_RETRIEVAL_TIMEOUT_SECONDS = 60
_MANUAL_DUMP_TIMEOUT_SECONDS = 120
_MANUAL_BACKUP_SNAPSHOT_ID_PATTERN = re.compile(r"[0-9a-f]{64}")
_MANUAL_BACKUP_FORGET_ARG_PATTERN = re.compile(r"[A-Za-z0-9.:=_/\-][A-Za-z0-9.:=_/\-]{0,255}")


class ManualBackupVersionDumpError(RuntimeError):
    """A failure safe to report without Restic diagnostics or export contents."""


def manual_version_dump_claim(client, worker_id, job_id, lease_token):
    """Signed fetch of one confirmed dump lease's parameters and environment.

    The environment travels only in the bounded canonical
    ``X-Manual-Backup-Environment`` header (decoded exactly like the manual
    write export); the small JSON body carries the confirmed snapshot ID.
    Any failure is the caller's missing-data outcome; nothing is logged.
    """
    path = f"/api/v1/workers/{worker_id}/manual-backup-versions/{job_id}/dump"
    data = json.dumps({"lease_token": lease_token}).encode("utf-8")
    body, headers = client._post_binary(path, data, content_type="application/json")
    header_value = headers.get(MANUAL_BACKUP_ENVIRONMENT_HEADER) if headers is not None else None
    environment = _decode_manual_environment_header(header_value)
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ManualBackupVersionDumpError("Manual backup dump claim is invalid.") from None
    snapshot_id = parsed.get("snapshot_id") if isinstance(parsed, dict) else None
    if (
        not isinstance(snapshot_id, str)
        or not _MANUAL_BACKUP_SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id)
    ):
        raise ManualBackupVersionDumpError("Manual backup dump claim is invalid.")
    return snapshot_id, environment


def manual_version_result_post(client, worker_id, job_id, lease_token, contents):
    """Signed upload of the dumped bytes; the lease token travels only in the
    bounded metadata header, never in the URL or the body."""
    path = f"/api/v1/workers/{worker_id}/manual-backup-versions/{job_id}/result"
    metadata = base64.urlsafe_b64encode(
        json.dumps({"lease_token": lease_token}).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    client._post(path, bytes(contents), extra_headers={MANUAL_BACKUP_METADATA_HEADER: metadata})


def manual_retention_environment(client, worker_id, job_id, lease_token):
    """Signed fetch of a live manual retention job's per-lease environment."""
    path = f"/api/v1/workers/{worker_id}/manual-backup-jobs/{job_id}/environment"
    data = json.dumps({"lease_token": lease_token}).encode("utf-8")
    _, headers = client._post_binary(path, data, content_type="application/json")
    header_value = headers.get(MANUAL_BACKUP_ENVIRONMENT_HEADER) if headers is not None else None
    return _decode_manual_environment_header(header_value)


def _manual_snapshot_exists(snapshot_id: str, environment: Dict[str, str]) -> bool:
    """Cheap catalog check before a dump: ``True`` only on an exact match.

    A snapshot removed by a concurrent forget does not exist as a file, and
    Restic's backend layer spends minutes of internal exponential-backoff
    retries on that load error (observed ≥58 s with the rclone backend)
    before failing, which would hold the single worker for the whole retry
    window. One listing is decisive: a missing snapshot is a permanent
    condition, so the executor fails immediately and statically.
    """
    try:
        parsed = json.loads(restic_catalog_snapshots(environment) or b"[]")
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(parsed, list):
        return False
    return any(
        isinstance(entry, dict) and entry.get("id") == snapshot_id
        for entry in parsed
    )


def restic_catalog_snapshots(environment: Dict[str, str]) -> Optional[bytes]:
    """One bounded ``restic snapshots --json`` listing, or ``None`` on failure.

    Diagnostics are discarded: this is an existence gate for the dump
    executor, never a reporting path.
    """
    repository = environment.get("RESTIC_REPOSITORY", "") if isinstance(environment, dict) else ""
    if not isinstance(repository, str) or not repository.startswith("rclone:"):
        return None
    command = restic_command_with_backend_options(
        [resolve_restic_executable(), "snapshots", "--json"], environment,
    )
    try:
        prepared, temp_dir = _manual_rclone_environment(environment)
    except Exception:
        return None
    try:
        try:
            result = subprocess.run(
                command,
                env=restic_subprocess_environment(prepared),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=_MANUAL_BACKUP_RETRIEVAL_TIMEOUT_SECONDS,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout:
            return None
        return result.stdout
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)


def _validated_forget_args(forget_args):
    """Conservative argument shape: ``forget`` only, bounded safe tokens."""
    if not isinstance(forget_args, list) or not forget_args:
        raise ManualBackupVersionDumpError("Manual retention arguments are invalid.")
    if len(forget_args) > _MANUAL_BACKUP_FORGET_ARG_LIMIT:
        raise ManualBackupVersionDumpError("Manual retention arguments are invalid.")
    if forget_args[0] != "forget":
        raise ManualBackupVersionDumpError("Manual retention arguments are invalid.")
    for argument in forget_args:
        if (
            not isinstance(argument, str)
            or not argument
            or len(argument.encode("utf-8")) > _MANUAL_BACKUP_FORGET_ARG_BYTES
            or any(ord(character) < 0x20 or ord(character) == 0x7F for character in argument)
            or not _MANUAL_BACKUP_FORGET_ARG_PATTERN.fullmatch(argument)
        ):
            raise ManualBackupVersionDumpError("Manual retention arguments are invalid.")
    return list(forget_args)


def _manual_rclone_environment(environment):
    """Return ``(prepared_environment, cleanup)``; materialize an rclone
    configuration bound to a private temporary file only when the transient
    environment carries its content without a usable file path."""
    prepared = dict(environment)
    # The resolved manual environment carries only the three trusted keys;
    # a Restic child still needs the parent PATH to find the rclone backend
    # in source mode (the packaged rclone dir is injected in frozen mode).
    if "PATH" not in prepared:
        prepared["PATH"] = os.environ.get("PATH", "")
    temp_dir = None
    try:
        content = prepared.get("RCLONE_CONF_CONTENT")
        if isinstance(content, str) and content and not isinstance(prepared.get("RCLONE_CONFIG"), str):
            temp_dir = tempfile.mkdtemp(prefix="manual-backup-rclone-", dir=tempfile.gettempdir())
            conf_path = Path(temp_dir) / "rclone.conf"
            with open(conf_path, "w", encoding="utf-8") as handle:
                handle.write(content)
            try:
                os.chmod(conf_path, 0o600)
            except OSError:
                pass
            prepared["RCLONE_CONFIG"] = str(conf_path)
        return prepared, temp_dir
    except Exception:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def manual_dump_bytes(snapshot_id, environment) -> bytes:
    """Restic dump of one confirmed snapshot's manual export, bounded.

    The exact bytes are returned to the caller only; nothing is written to
    files, logs or results, and a failure is a static error without any
    Restic diagnostic.
    """
    repository = environment.get("RESTIC_REPOSITORY", "") if isinstance(environment, dict) else ""
    if (
        not isinstance(snapshot_id, str)
        or not _MANUAL_BACKUP_SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id)
        or not isinstance(repository, str)
        or not repository.startswith("rclone:")
    ):
        raise ManualBackupVersionDumpError("Manual backup dump environment is incomplete.")
    command = restic_command_with_backend_options(
        [resolve_restic_executable(), "dump", snapshot_id, MANUAL_BACKUP_SNAPSHOT_PATH.removeprefix("/")],
        environment,
    )
    # A snapshot forgotten between the claim and this executor is a
    # permanent condition Restic retried for minutes internally; one cheap
    # listing fails it immediately so a worker keeps serving its queue.
    if not _manual_snapshot_exists(snapshot_id, environment):
        raise ManualBackupVersionDumpError("Manual backup version dump failed.")
    try:
        prepared, temp_dir = _manual_rclone_environment(environment)
    except Exception:
        raise ManualBackupVersionDumpError("Manual backup version dump failed.") from None
    try:
        try:
            process = subprocess.Popen(
                command,
                env=restic_subprocess_environment(prepared),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, ValueError):
            raise ManualBackupVersionDumpError("Manual backup version dump failed.") from None
        timer = threading.Timer(_MANUAL_DUMP_TIMEOUT_SECONDS, process.kill)
        timer.daemon = True
        timer.start()
        try:
            chunks = []
            total = 0
            while True:
                chunk = process.stdout.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_MANUAL_BACKUP_BYTES:
                    process.kill()
                    raise ManualBackupVersionDumpError(
                        "Manual backup version dump exceeds the size limit."
                    )
                chunks.append(chunk)
            if process.wait(timeout=300) != 0:
                raise ManualBackupVersionDumpError("Manual backup version dump failed.")
        finally:
            timer.cancel()
            close = getattr(process.stdout, "close", None)
            if close is not None:
                close()
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
    return b"".join(chunks)


def run_manual_retention(forget_args, environment) -> None:
    """Restic forget/prune with the trusted transient environment.

    Snapshots not addressed by the policy are never touched (restic forget
    semantics over the target's exclusive repository); the outcome is static.
    """
    args = _validated_forget_args(forget_args)
    repository = environment.get("RESTIC_REPOSITORY", "") if isinstance(environment, dict) else ""
    if not isinstance(repository, str) or not repository.startswith("rclone:"):
        raise ManualBackupVersionDumpError("Manual backup retention environment is incomplete.")
    command = restic_command_with_backend_options(
        [resolve_restic_executable(), *args], environment,
    )
    try:
        prepared, temp_dir = _manual_rclone_environment(environment)
    except Exception:
        raise ManualBackupVersionDumpError("Manual backup retention run failed.") from None
    try:
        try:
            result = subprocess.run(
                command,
                env=restic_subprocess_environment(prepared),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_MANUAL_RUN_TIMEOUT_SECONDS,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ManualBackupVersionDumpError("Manual backup retention run failed.") from None
        if result.returncode != 0:
            raise ManualBackupVersionDumpError("Manual backup retention run failed.")
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)


def _safe_live_log_value(value: Any, fallback: str = "unknown") -> str:
    if not isinstance(value, str) or not value:
        return fallback
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", value)[:128] or fallback


def _safe_worker_error_type(error: Exception) -> str:
    name = error.__class__.__name__ if error is not None else "Exception"
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", name)[:96] or "Exception"


def _lease_error_category(error: Exception) -> tuple[str, Optional[str]]:
    status = getattr(error, "status", getattr(error, "code", None))
    if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599:
        category = "control_plane_rejection" if status < 500 else "control_plane_unavailable"
        return category, f"{status // 100}xx"
    if isinstance(error, (ConnectionError, TimeoutError, OSError)):
        return "connectivity", None
    return "unknown", None


class _LeaseDiagnosticState:
    """Keep bounded lease evidence available to progress and terminal reports."""

    _TEXT_FIELDS = {
        "job_id",
        "target_id",
        "worker_id",
        "command",
        "lease_issued_at",
        "lease_expires_at",
        "last_repository_update_at",
        "last_progress_at",
    }

    @staticmethod
    def _safe_renewal(value: Any) -> Dict[str, Any]:
        if not isinstance(value, dict):
            return {}
        safe: Dict[str, Any] = {}
        if value.get("outcome") in {"renewed", "failed", "unknown"}:
            safe["outcome"] = value["outcome"]
        at = value.get("at")
        if isinstance(at, str) and 0 < len(at) <= 256:
            try:
                datetime.fromisoformat(at.replace("Z", "+00:00"))
            except (TypeError, ValueError, OverflowError):
                at = None
            if at and not any(ord(ch) < 32 for ch in at):
                safe["at"] = at
        error_type = value.get("error_type")
        if isinstance(error_type, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:-]{0,95}", error_type):
            safe["error_type"] = error_type
        if value.get("error_category") in {"connectivity", "control_plane_rejection", "control_plane_unavailable", "unknown"}:
            safe["error_category"] = value["error_category"]
        if value.get("status_category") in {"1xx", "2xx", "3xx", "4xx", "5xx", "unknown"}:
            safe["status_category"] = value["status_category"]
        return safe

    def __init__(self, worker_id: str, job: Dict[str, Any]):
        self._lock = threading.RLock()
        self._context: Dict[str, Any] = {}
        if isinstance(worker_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", worker_id):
            self._context["worker_id"] = worker_id
        for key in self._TEXT_FIELDS:
            value = job.get(key)
            if isinstance(value, str) and value and len(value) <= 256 and not any(ord(ch) < 32 for ch in value):
                if key in {"job_id", "target_id", "worker_id", "command"} and not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value
                ):
                    continue
                if key not in {"job_id", "target_id", "worker_id", "command"}:
                    try:
                        datetime.fromisoformat(value.replace("Z", "+00:00"))
                    except (TypeError, ValueError, OverflowError):
                        continue
                self._context[key] = value
        for key in ("job_id", "target_id", "command"):
            value = job.get("id" if key == "job_id" else key)
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value):
                self._context.setdefault(key, value)
        summary = job.get("result_summary") if isinstance(job.get("result_summary"), dict) else {}
        existing = summary.get("lease_context") if isinstance(summary.get("lease_context"), dict) else {}
        for key in ("lease_issued_at", "lease_expires_at", "last_repository_update_at", "last_progress_at"):
            value = existing.get(key)
            if isinstance(value, str) and value and len(value) <= 256 and not any(ord(ch) < 32 for ch in value):
                try:
                    datetime.fromisoformat(value.replace("Z", "+00:00"))
                except (TypeError, ValueError, OverflowError):
                    continue
                self._context[key] = value
        sequence = existing.get("last_progress_sequence", summary.get("progress_sequence"))
        if isinstance(sequence, int) and not isinstance(sequence, bool) and 0 <= sequence <= 1_000_000_000:
            self._context["last_progress_sequence"] = sequence
        renewal = existing.get("last_renewal")
        if isinstance(renewal, dict):
            safe_renewal = self._safe_renewal(renewal)
            if safe_renewal:
                self._context["last_renewal"] = safe_renewal

    def record_renewal(self, error: Optional[Exception] = None) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if error is None:
                self._context["last_renewal"] = {"outcome": "renewed", "at": now}
            else:
                category, status_category = _lease_error_category(error)
                renewal = {
                    "outcome": "failed",
                    "at": now,
                    "error_type": _safe_worker_error_type(error),
                    "error_category": category,
                }
                if status_category:
                    renewal["status_category"] = status_category
                self._context["last_renewal"] = renewal
            return self.snapshot()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            snapshot = dict(self._context)
            if isinstance(self._context.get("last_renewal"), dict):
                snapshot["last_renewal"] = dict(self._context["last_renewal"])
            return {key: value for key, value in snapshot.items() if value is not None}


def _restic_backup_size_metrics(logs: Any) -> Dict[str, int]:
    """Extract exact Restic summary byte metrics from runtime output.

    Restic emits a final JSON record with ``message_type == "summary"`` carrying
    ``total_bytes_processed`` (source bytes processed) and ``data_added``
    (backend-reported stored bytes). Only exact nonnegative integers are accepted;
    bool, float, string, and missing values are dropped so each metric stays
    unavailable independently. Non-Restic strategies and jobs without an exact
    summary record therefore surface no size metric.
    """
    metrics: Dict[str, int] = {}
    if not isinstance(logs, str) or not logs:
        return metrics
    for raw_line in logs.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except (TypeError, ValueError):
            continue
        if not isinstance(record, dict) or record.get("message_type") != "summary":
            continue
        for source_field, target_key in (
            ("total_bytes_processed", "backup_bytes_processed"),
            ("data_added", "backup_bytes_added"),
        ):
            value = record.get(source_field)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                metrics[target_key] = value
        # Restic emits a single authoritative summary record; stop after it.
        break
    return metrics


def _phase_from_line(line: str) -> Optional[str]:
    text = " ".join(str(line or "").split())[:2048].casefold()
    phase_markers = (
        ("pruning finished successfully", "finalizing"),
        ("pruning old snapshots", "pruning"),
        ("repository not initialized", "initializing"),
        ("repository initialized successfully", "initializing"),
        ("running restic backup", "backup"),
        ("performing backup strategy", "preparing"),
        ("backup starting", "preparing"),
    )
    for marker, phase in phase_markers:
        if marker in text:
            return phase
    return None


def _restic_progress_from_line(line: str) -> Optional[Dict[str, Any]]:
    phase = _phase_from_line(line)
    try:
        record = json.loads(line)
    except (TypeError, ValueError):
        return {"phase": phase} if phase else None
    if not isinstance(record, dict) or record.get("message_type") != "status":
        return {"phase": phase} if phase else None
    progress: Dict[str, Any] = {"phase": "backup"}
    numeric_fields = ("percent_done", "files_done", "total_files", "bytes_done", "total_bytes")
    for field in numeric_fields:
        value = record.get(field)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            progress[field] = value
    current_file = record.get("current_file")
    if not isinstance(current_file, str):
        current_files = record.get("current_files")
        if isinstance(current_files, list) and current_files and isinstance(current_files[-1], str):
            current_file = current_files[-1]
    if isinstance(current_file, str):
        progress["current_file"] = current_file[:512]
    percent = progress.get("percent_done")
    if isinstance(percent, (int, float)) and not isinstance(percent, bool):
        # restic reports bytes_done / total_bytes as a 0..1 fraction; the
        # Control Plane and UI contract is a 0..100 percentage.
        progress["percent_done"] = min(99.9, max(0.0, round(float(percent) * 100, 1)))
    return progress


class _JobProgressReporter:
    """Coalesce runtime output into non-fatal, leased progress updates.

    ``emit`` runs on the runtime's output reader thread and never talks to the
    Control Plane: flushes are queued and a single sender thread performs the
    HTTP calls. When the sender falls behind, the oldest queued flush is dropped
    and its log lines fold into the next one, so memory stays bounded and the
    newest progress always wins. A slow or unreachable Control Plane therefore
    never back-pressures the runtime's stdout/stderr pipes.
    """

    # Keep live updates responsive without issuing one request for every runtime line.
    FLUSH_INTERVAL_SECONDS = 0.25
    MAX_PENDING_LINES = 32
    MAX_QUEUED_FLUSHES = 64
    FINISH_TIMEOUT_SECONDS = 5.0
    RETRY_MIN_SECONDS = 1.0
    RETRY_MAX_SECONDS = 30.0

    def __init__(self, client, worker_id: str, job: Dict[str, Any], lease_diagnostics: Optional[_LeaseDiagnosticState] = None, spool_directory=None):
        self.client = client
        self.worker_id = worker_id
        self.job_id = job.get("id")
        self.lease_token = job.get("lease_token")
        self.lease_diagnostics = lease_diagnostics
        self._job = job
        self._retention_warning_logged = False
        self._journal = None
        if spool_directory and self.job_id and self.lease_token:
            name = hashlib.sha256(f"{worker_id}:{self.job_id}:{self.lease_token}".encode()).hexdigest()
            self._journal = WorkerProgressReportJournal(str(Path(spool_directory) / f"{name}.json"))
        self.sequence = 0
        self.latest_progress: Dict[str, Any] = {}
        self._backup_size_metrics: Dict[str, int] = {}
        self._pending_lines: List[str] = []
        self._pending_line_timestamps: List[Optional[str]] = []
        self._partial_line = ""
        self._partial_line_timestamp: Optional[str] = None
        self._last_inferred_phase: Optional[str] = None
        self._last_sent = 0.0
        self._lock = threading.Lock()
        self._outbox: Deque[tuple[int, Dict[str, Any], List[str], Optional[List[Optional[str]]]]] = deque()
        if self._journal:
            for record in self._journal.load():
                if (record["worker_id"], record["job_id"], record["lease_token"]) != (worker_id, self.job_id, self.lease_token):
                    continue
                summary = record["result_summary"]
                self._outbox.append((summary["sequence"], summary["progress"], record["log_lines"], record.get("log_timestamps")))
                self.sequence = max(self.sequence, summary["sequence"])
        self._outbox_ready = threading.Condition(self._lock)
        self._closing = False
        self._sender: Optional[threading.Thread] = None
        method = getattr(type(client), "update_job_progress", None)
        if callable(method):
            self._send_method = getattr(client, "update_job_progress")
        else:
            values = getattr(client, "__dict__", {})
            configured = values.get("update_job_progress") if isinstance(values, dict) else None
            self._send_method = configured if callable(configured) else None

    @property
    def callback(self) -> Optional[Callable[..., None]]:
        if self._send_method is None:
            return None

        def line_callback(chunk: Any, timestamps: Optional[List[Optional[str]]] = None) -> None:
            self.emit(chunk, timestamps=timestamps)

        return line_callback

    @property
    def latest_backup_size_metrics(self) -> Dict[str, int]:
        with self._lock:
            return dict(self._backup_size_metrics)

    def start(self) -> None:
        self.emit("", {"phase": "starting"}, force=True)

    def emit(self, chunk: Any, progress: Optional[Dict[str, Any]] = None, force: bool = False, timestamps: Optional[List[Optional[str]]] = None) -> None:
        text = chunk.decode("utf-8", errors="replace") if isinstance(chunk, bytes) else str(chunk or "")
        with self._lock:
            if text:
                had_partial_line = bool(self._partial_line)
                previous_partial_timestamp = self._partial_line_timestamp
                text = self._partial_line + text
                parts = text.splitlines(keepends=True)
                self._partial_line = ""
                self._partial_line_timestamp = None
                timestamp_sources = timestamps if isinstance(timestamps, list) else []
                if parts and not parts[-1].endswith(("\n", "\r")):
                    self._partial_line = parts.pop()
                    if had_partial_line and not parts:
                        self._partial_line_timestamp = previous_partial_timestamp
                    else:
                        raw_stamp = timestamp_sources[len(parts)] if len(parts) < len(timestamp_sources) else None
                        self._partial_line_timestamp = raw_stamp if isinstance(raw_stamp, str) else None
                for index, part in enumerate(parts):
                    line = part.rstrip("\r\n")
                    if line:
                        raw_stamp = (
                            previous_partial_timestamp
                            if had_partial_line and index == 0
                            else timestamp_sources[index] if index < len(timestamp_sources) else None
                        )
                        self._pending_lines.append(WorkerAgentService._safe_job_text(self._job, line)[:16 * 1024])
                        self._pending_line_timestamps.append(raw_stamp if isinstance(raw_stamp, str) else None)
                        self._backup_size_metrics.update(_restic_backup_size_metrics(line))
                # Some runtimes do not terminate their final output line. The
                # summary can still be complete JSON, so inspect the partial line
                # without waiting for another callback or retaining raw output.
                if self._partial_line:
                    self._backup_size_metrics.update(_restic_backup_size_metrics(self._partial_line))
                self._pending_lines = self._pending_lines[-self.MAX_PENDING_LINES :]
                self._pending_line_timestamps = self._pending_line_timestamps[-self.MAX_PENDING_LINES :]
                phase_changed = False
                for line in parts:
                    parsed = _restic_progress_from_line(line.rstrip("\r\n"))
                    if parsed:
                        inferred_phase = parsed.get("phase")
                        if inferred_phase and inferred_phase != self._last_inferred_phase:
                            self._last_inferred_phase = inferred_phase
                            phase_changed = True
                        self.latest_progress = parsed
            else:
                phase_changed = False
            if progress:
                self.latest_progress = dict(progress)
            now = time.monotonic()
            should_flush = (
                force
                or phase_changed
                or len(self._pending_lines) >= self.MAX_PENDING_LINES
                or now - self._last_sent >= self.FLUSH_INTERVAL_SECONDS
            )
            if not should_flush:
                return
            lines = self._pending_lines
            line_times = self._pending_line_timestamps
            self._pending_lines = []
            self._pending_line_timestamps = []
            self.sequence += 1
            sequence = self.sequence
            progress_payload = dict(self.latest_progress)
            self._last_sent = now
            timestamps_payload = line_times if line_times and any(stamp is not None for stamp in line_times) else None
            self._enqueue_locked(sequence, progress_payload, lines, timestamps_payload)

    def finish(self) -> None:
        with self._lock:
            if self._partial_line:
                self._pending_lines.append(WorkerAgentService._safe_job_text(self._job, self._partial_line)[:16 * 1024])
                self._pending_line_timestamps.append(self._partial_line_timestamp)
                self._partial_line = ""
                self._partial_line_timestamp = None
        self.emit("", force=True)
        with self._lock:
            self._closing = True
            self._outbox_ready.notify_all()
            sender = self._sender
        if sender is None:
            return
        sender.join(timeout=self.FINISH_TIMEOUT_SECONDS)
        if sender.is_alive():
            logger.warning("Job progress sender for %s remains blocked; pending updates retained", self.job_id)

    def _persist_locked(self):
        if self._journal is None:
            return
        records = [WorkerProgressReportJournal.batch(
            self.worker_id, self.job_id, self.lease_token, sequence, progress, lines, ts
        ) for sequence, progress, lines, ts in self._outbox]
        try:
            self._journal.write(records)
        except (OSError, ValueError) as exc:
            logger.warning("Progress spool unavailable for %s (error_type=%s)", self.job_id, type(exc).__name__)

    def replay_pending(self):
        """One ordered replay pass; leave unacknowledged batches on disk."""
        while self._outbox:
            sequence, progress, lines, ts = self._outbox[0]
            if not self._send(sequence, progress, lines, ts):
                return
            self._outbox.popleft()
            self._persist_locked()

    @staticmethod
    def _merge_retained_timestamps(
        dropped_lines: List[str],
        dropped_ts: Optional[List[Optional[str]]],
        next_lines: List[str],
        next_ts: Optional[List[Optional[str]]],
    ) -> Optional[List[Optional[str]]]:
        """Fold-merge optional line timestamps, keeping line alignment intact."""
        left = list(dropped_ts) if isinstance(dropped_ts, list) else [None] * len(dropped_lines)
        right = list(next_ts) if isinstance(next_ts, list) else [None] * len(next_lines)
        left = (left + [None] * len(dropped_lines))[: len(dropped_lines)]
        right = (right + [None] * len(next_lines))[: len(next_lines)]
        merged = (left + right)
        return merged if any(stamp is not None for stamp in merged) else None

    def _enqueue_locked(self, sequence: int, progress: Dict[str, Any], lines: List[str], timestamps: Optional[List[Optional[str]]] = None) -> None:
        if not callable(self._send_method) or not self.job_id or not isinstance(self.lease_token, str):
            return
        if len(self._outbox) >= self.MAX_QUEUED_FLUSHES:
            # The head may be in flight: never mutate or merge its acknowledged logs.
            _, _, dropped_lines, dropped_ts = self._outbox[1]
            del self._outbox[1]
            next_sequence, next_progress, next_lines, next_ts = self._outbox[1]
            combined = dropped_lines + next_lines
            combined_ts = self._merge_retained_timestamps(
                dropped_lines, dropped_ts, next_lines, next_ts,
            )
            trimmed_lines = combined[-self.MAX_PENDING_LINES :]
            if combined_ts is not None:
                combined_ts = combined_ts[len(combined_ts) - len(trimmed_lines) :]
            self._outbox[1] = (next_sequence, next_progress, trimmed_lines, combined_ts)
            if len(combined) > self.MAX_PENDING_LINES and not self._retention_warning_logged:
                self._retention_warning_logged = True
                logger.warning("Progress log retention limit reached for job %s; oldest lines omitted", self.job_id)
        self._outbox.append((sequence, progress, lines, timestamps))
        self._persist_locked()
        if self._sender is None:
            self._sender = threading.Thread(target=self._drain, daemon=True, name=f"job-progress-{self.job_id}")
            self._sender.start()
        self._outbox_ready.notify()

    def _drain(self) -> None:
        retry_delay = self.RETRY_MIN_SECONDS
        while True:
            with self._outbox_ready:
                while not self._outbox and not self._closing:
                    self._outbox_ready.wait()
                if not self._outbox:
                    return
                sequence, progress, lines, ts = self._outbox[0]
            delivered = self._send(sequence, progress, lines, ts)
            with self._outbox_ready:
                if delivered:
                    if self._outbox and self._outbox[0][0] == sequence:
                        self._outbox.popleft()
                    self._persist_locked()
                    retry_delay = self.RETRY_MIN_SECONDS
                elif self._closing:
                    return
                else:
                    self._outbox_ready.wait(timeout=retry_delay)
                    retry_delay = min(self.RETRY_MAX_SECONDS, retry_delay * 2)

    def _send(self, sequence: int, progress: Dict[str, Any], lines: List[str], log_timestamps: Optional[List[Optional[str]]] = None) -> bool:
        if not callable(self._send_method) or not self.job_id or not isinstance(self.lease_token, str):
            return
        kwargs = {
            "worker_id": self.worker_id,
            "job_id": self.job_id,
            "sequence": sequence,
            "progress": progress,
            "log_lines": lines,
            "lease_token": self.lease_token,
        }
        if log_timestamps and any(stamp is not None for stamp in log_timestamps):
            kwargs["log_timestamps"] = list(log_timestamps)
        if self.lease_diagnostics is not None:
            lease_context = self.lease_diagnostics.snapshot()
            if lease_context:
                kwargs["lease_context"] = lease_context
        try:
            self._send_method(**kwargs)
        except TypeError as exc:
            match = re.search(
                r"unexpected keyword argument ['\"](lease_context|log_timestamps)['\"]",
                str(exc),
            )
            unsupported = [match.group(1)] if match else [
                key for key in ("lease_context", "log_timestamps") if key in kwargs
            ]
            if unsupported:
                for key in unsupported:
                    kwargs.pop(key, None)
                try:
                    self._send_method(**kwargs)
                except Exception as retry_exc:
                    logger.warning(
                        "Job progress update failed for %s (error_type=%s)",
                        self.job_id,
                        retry_exc.__class__.__name__,
                    )
                    return False
            else:
                logger.warning("Job progress update failed for %s (error_type=TypeError)", self.job_id)
                return False
        except Exception as exc:
            if WorkerAgentService._is_definitive_control_plane_rejection(exc):
                logger.warning("Progress for job %s rejected by the Control Plane; batch discarded (error_type=%s)", self.job_id, type(exc).__name__)
                return True
            logger.warning(
                "Job progress update failed for %s (error_type=%s)",
                self.job_id,
                exc.__class__.__name__,
            )
            return False
        return True


class _RemoteCancellationProbe:
    """Poll the Control Plane for cancellation on its own thread.

    The runtime's wait loop reads a flag that never blocks on HTTP. A failed
    probe leaves the flag untouched: an unreachable Control Plane must never
    cancel a running job.
    """

    def __init__(self, probe: Callable[[], bool], interval_seconds: float, job_id: Any):
        self._probe = probe
        self._interval = interval_seconds
        self._job_id = job_id
        self._canceled = threading.Event()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    def __call__(self) -> bool:
        with self._lock:
            if self._thread is None and not self._stop.is_set():
                self._thread = threading.Thread(target=self._run, daemon=True, name=f"job-cancel-probe-{self._job_id}")
                self._thread.start()
        return self._canceled.is_set()

    def close(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                if self._probe():
                    self._canceled.set()
                    return
            except Exception as exc:
                logger.debug(
                    "Cancellation probe failed for job %s (error_type=%s)",
                    self._job_id,
                    _safe_worker_error_type(exc),
                )
            if self._stop.wait(self._interval):
                return


class WorkerAgentService:
    MAX_LOG_LINES = 1000
    MAX_LOG_CHARS = 4 * 1024 * 1024
    MAX_RESULT_ERROR_CHARS = 2048
    MAX_SNAPSHOT_METADATA_LOG_CHARS = DockerRuntimeAdapter.MAX_SNAPSHOT_METADATA_LOG_BYTES
    MAX_SNAPSHOT_ENTRIES = 10_000
    MAX_LIVE_POLL_REQUESTS = 16
    MAX_LIVE_FILE_BYTES = 64 * 1024 * 1024
    MISSING_RESTIC_REPOSITORY_ERROR = (
        "Restic repository is not initialized or RESTIC_REPOSITORY points to the wrong path. "
        "Verify the target repository configuration before running restic init."
    )
    RESTIC_AUTHENTICATION_ERROR_CODE = "authentication"
    RESTIC_AUTHENTICATION_ERROR = (
        "Restic repository could not be unlocked. Verify the configured Restic password or key."
    )
    UNCONFIGURED_RESTIC_REPOSITORY_ERROR = (
        "Restic repository is not configured. Set RESTIC_REPOSITORY on the target, storage profile, or Settings before running this job."
    )
    JOB_LEASE_RENEWAL_INTERVAL_SECONDS = 60.0
    JOB_CANCEL_PROBE_INTERVAL_SECONDS = 5.0
    TERMINAL_REPORT_RETRY_MIN_SECONDS = 1.0
    TERMINAL_REPORT_RETRY_MAX_SECONDS = 300.0
    INTERACTIVE_COMMANDS = frozenset(
        {"snapshots.list", "snapshot.ls", "snapshot.search", "snapshot.find", "snapshot.dump", "snapshot.about", "stats.get", "storage.about"}
    )

    def __init__(
        self,
        config: WorkerAgentConfig,
        control_plane_client: ControlPlaneClient,
        docker_runtime: RuntimePort,
        snapshot_cache: Optional[RedisSnapshotCache] = None,
        recovery_file: Optional[str] = None,
        recovery_journal: Optional[WorkerJobRecoveryJournal] = None,
        live_session_manager: Optional[LiveTargetSessionManager] = None,
        terminal_report_journal: Optional[WorkerTerminalReportJournal] = None,
        local_schedule: Optional[Any] = None,
    ):
        self.config = config
        self.control_plane_client = control_plane_client
        self.runtime = docker_runtime
        # Keep the legacy attribute for callers that still use Docker-specific
        # live-file helpers while all job dispatch goes through RuntimePort.
        self.docker_runtime = docker_runtime
        self.snapshot_cache = snapshot_cache
        self.recovery_journal = recovery_journal or (
            WorkerJobRecoveryJournal(recovery_file) if recovery_file else None
        )
        self.terminal_report_journal = terminal_report_journal or (
            WorkerTerminalReportJournal(str(Path(recovery_file).with_name(f"{Path(recovery_file).stem}.terminal.json")))
            if recovery_file
            else None
        )
        self.local_schedule = local_schedule
        self.progress_spool_directory = str(Path(recovery_file).with_name("worker_progress")) if recovery_file else None
        self._pending_terminal_reports: Optional[List[Dict[str, Any]]] = None
        self._terminal_retry_delay = self.TERMINAL_REPORT_RETRY_MIN_SECONDS
        self._terminal_retry_at = 0.0
        self._progress_reporters = {}
        self.live_sessions = live_session_manager or LiveTargetSessionManager(runtime_factory=self._live_runtime_factory, change_publisher=self._publish_live_change)

    def ensure_registered(self) -> str:
        if self.config.worker_id and self.control_plane_client.credential_store and self.control_plane_client.credential_store.load():
            if hasattr(self.runtime, "worker_id"):
                self.runtime.worker_id = self.config.worker_id
            return self.config.worker_id
        response = self.control_plane_client.register_worker(
            name=self.config.name,
            host_name=self.config.host_name,
            version=self.config.version,
            labels=self.config.labels,
            worker_id=self.config.worker_id,
        )
        self.config.worker_id = response["worker_id"]
        if hasattr(self.runtime, "worker_id"):
            self.runtime.worker_id = self.config.worker_id
        return self.config.worker_id

    def cleanup_orphaned_runtime_containers(self) -> Dict[str, Any]:
        result = self.runtime.cleanup_orphaned_runtime_jobs(
            recover_callback=self._recover_orphaned_runtime_container
        )
        client = getattr(self.runtime, "client", None)
        if client is not None:
            try:
                result["live_helpers"] = self.live_sessions.cleanup_orphaned(client)
            except Exception:
                result["live_helpers"] = {"error": "live helper sweep failed"}
        return result

    def _live_runtime_factory(self, root: Any) -> LiveFileRuntime:
        store = getattr(self.control_plane_client, "credential_store", None)
        credential = store.load() if store and callable(getattr(store, "load", None)) else None
        secret = getattr(credential, "secret", None)
        if not isinstance(secret, (str, bytes)) or len(secret) < 32: raise RuntimeError("live worker credential is unavailable")
        return LiveFileRuntime(root, secret)

    def _resolve_live_source(self, source: Any, folder: str = "") -> Any:
        if not isinstance(source, str) or not source or len(source) > 4096 or "\x00" in source: raise ValueError("live mount source is invalid")
        if not isinstance(folder, str) or (folder and not LIVE_MOUNT_FOLDER_PATTERN.fullmatch(folder)): raise ValueError("live mount folder is invalid")
        if isinstance(self.runtime, NativeRuntimeAdapter):
            return LiveFileSource("local", source, None, "", folder=folder)
        helper_image = getattr(self.config, "live_helper_image", "docker-volume-backup-worker-local:dev")
        if os.path.isabs(source):
            normalized_source = source.rstrip("/") or "/"
            if DockerRuntimeAdapter._is_ignored_bind_source(normalized_source) or normalized_source in {"/var/lib/docker", "/var/lib/docker/volumes"}:
                raise ValueError("live mount source is unsafe")
            return LiveFileSource("bind", source, getattr(self.runtime, "client", None), helper_image, folder=folder)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", source): raise ValueError("live mount source is invalid")
        client = getattr(self.runtime, "client", None)
        volumes = getattr(client, "volumes", None)
        volume = volumes.get(source) if volumes and callable(getattr(volumes, "get", None)) else None
        if volume is None: raise ValueError("live mount source is unavailable")
        return LiveFileSource("volume", source, client, helper_image, folder=folder)

    def _resolve_live_sources(self, descriptors: Any) -> list[LiveFileSource]:
        if not isinstance(descriptors, list) or not descriptors or len(descriptors) > LIVE_MOUNT_SOURCES_LIMIT:
            raise ValueError("live mount sources are invalid")
        resolved, source_keys, folders = [], set(), set()
        for descriptor in descriptors:
            if not isinstance(descriptor, dict) or set(descriptor) != {"source", "folder"}:
                raise ValueError("live mount sources are invalid")
            source = descriptor.get("source")
            folder = descriptor.get("folder")
            if not isinstance(folder, str) or not LIVE_MOUNT_FOLDER_PATTERN.fullmatch(folder):
                raise ValueError("live mount folder is invalid")
            resolved_source = self._resolve_live_source(source, folder)
            source_key = (resolved_source.kind, resolved_source.source)
            if source_key in source_keys or folder in folders:
                raise ValueError("live mount sources are ambiguous")
            source_keys.add(source_key)
            folders.add(folder)
            resolved.append(resolved_source)
        return resolved

    def _publish_live_change(self, key, kind, path, entry_type, size, mtime_ns):
        try:
            self.control_plane_client.send_live_change(
                worker_id=key.worker_id, target_id=key.target_id, config_revision=key.config_revision,
                kind=kind, path=path, entry_type=entry_type, size=size, mtime_ns=mtime_ns,
            )
            return True
        except Exception as exc:
            logger.debug("Live change publication stopped (error_type=%s)", exc.__class__.__name__)
            return False

    def _process_live_request(self, worker_id: str, command: Dict[str, Any]) -> None:
        operation_id = command.get("operation_id") if isinstance(command, dict) else None
        operation = command.get("operation") if isinstance(command, dict) else None
        target_id = command.get("target_id") if isinstance(command, dict) else None
        try:
            if isinstance(command, dict) and operation == "filesystem.size_estimate":
                paths = command.get("filesystem_paths")
                if (not isinstance(operation_id, str) or not operation_id or command.get("worker_id") != worker_id
                        or not isinstance(self.runtime, NativeRuntimeAdapter) or not isinstance(paths, list)
                        or not 0 < len(paths) <= 64
                        or any(not isinstance(path, str) or len(path) > 4096 or not NativeRuntimeAdapter._is_absolute_native_path(path) for path in paths)):
                    raise _LiveRequestFailure("invalid_request")
                estimate = estimate_filesystem_size_bounded(paths)
                self.control_plane_client.send_live_response(worker_id, operation_id, {"status": 200, **estimate})
                return
            if (
                not isinstance(command, dict)
                or not isinstance(operation_id, str)
                or not operation_id
                or command.get("worker_id") != worker_id
                or not isinstance(target_id, str)
                or not target_id
                or not isinstance(command.get("config_revision"), str)
                or not command.get("config_revision")
                or operation not in {"watch", "unwatch", "entries", "file"}
            ):
                raise _LiveRequestFailure("invalid_request")
            key = LiveTargetSessionKey(target_id, command["config_revision"], worker_id)
            descriptors = command.get("mount_sources")
            try:
                if descriptors is None:
                    legacy_source = command.get("mount_source")
                    root = self._resolve_live_source(legacy_source)
                else:
                    root = self._resolve_live_sources(descriptors)
            except ValueError as exc:
                reason = "source_unavailable" if "unavailable" in str(exc).casefold() else "invalid_source"
                raise _LiveRequestFailure(reason) from None
            if operation == "watch":
                self.live_sessions.begin_watch(key, target_root=root)
                self.control_plane_client.send_live_response(worker_id, operation_id, {"status": 200})
                return
            if operation == "unwatch":
                self.live_sessions.end_watch(key)
                self.control_plane_client.send_live_response(worker_id, operation_id, {"status": 200})
                return
            handle = self.live_sessions.attach(key, target_root=root)
            try:
                if operation == "entries":
                    limit = max(1, min(int(command.get("limit", 100)), 1000))
                    result = handle.list_entries(command.get("path", "/"), limit, command.get("cursor"))
                    self.control_plane_client.send_live_response(worker_id, operation_id, {"status": 200, **result})
                elif operation == "file":
                    reader = iter(
                        handle.read_file(
                            command.get("path", "/"),
                            max_bytes=min(int(command.get("max_bytes", self.MAX_LIVE_FILE_BYTES)), self.MAX_LIVE_FILE_BYTES),
                        )
                    )
                    first_chunk = next(reader, None)
                    self.control_plane_client.send_live_response(worker_id, operation_id, {"status": 200, "content_type": "application/octet-stream"})
                    try:
                        if first_chunk is not None:
                            self.control_plane_client.send_live_chunk(worker_id, operation_id, first_chunk)
                        for chunk in reader:
                            self.control_plane_client.send_live_chunk(worker_id, operation_id, chunk)
                    finally:
                        self.control_plane_client.send_live_chunk(worker_id, operation_id, b"", final=True)
                else:
                    raise ValueError("live operation is not supported")
            finally:
                handle.release()
        except LiveAccessDeniedError:
            self._reject_live_request(worker_id, operation_id, operation, target_id, "protected_volume")
        except _LiveRequestFailure as exc:
            self._reject_live_request(worker_id, operation_id, operation, target_id, exc.reason)
        except LiveRuntimeError as exc:
            self._reject_live_request(worker_id, operation_id, operation, target_id, getattr(exc, "reason", "live_session_unavailable"))
        except (KeyError, TypeError, ValueError):
            self._reject_live_request(worker_id, operation_id, operation, target_id, "invalid_request")
        except PermissionError:
            self._reject_live_request(worker_id, operation_id, operation, target_id, "protected_volume")
        except Exception:
            self._reject_live_request(worker_id, operation_id, operation, target_id, "live_session_unavailable")

    def _reject_live_request(self, worker_id, operation_id, operation, target_id, reason):
        reason = reason if reason in LIVE_FAILURE_REASONS else "live_session_unavailable"
        if reason == "protected_volume":
            result = {"status": 403, "code": "live_access_denied", "reason": reason}
        elif reason in {"invalid_source", "invalid_request"}:
            result = {"status": 400, "code": "live_request_rejected", "reason": reason}
        else:
            result = {"status": 503, "code": "live_worker_unavailable", "reason": reason}
        response_sent = True
        try:
            self.control_plane_client.send_live_response(worker_id, operation_id, result)
        except Exception:
            response_sent = False
        safe_operation = operation if operation in {"watch", "unwatch", "entries", "file"} else "unknown"
        logger.warning(
            "Live operation rejected (operation=%s target_id=%s code=%s reason=%s response_sent=%s)",
            safe_operation,
            _safe_live_log_value(target_id),
            result["code"],
            result["reason"],
            response_sent,
        )

    def poll_live_once(self, limit: int = 4):
        worker_id = self.ensure_registered()
        self.live_sessions.cleanup()
        requests = self.control_plane_client.fetch_live_requests(worker_id, min(limit, self.MAX_LIVE_POLL_REQUESTS))
        for command in requests or []:
            if isinstance(command, dict): self._process_live_request(worker_id, command)
        return requests or []

    def _persist_recovery_record(self, worker_id: str, job: Dict[str, Any]) -> None:
        if self.recovery_journal is None:
            return
        self.recovery_journal.write(
            job_id=job.get("id"),
            worker_id=worker_id,
            command=job.get("command"),
            lease_token=job.get("lease_token"),
        )

    def _clear_recovery_record(self, job_id: Any) -> None:
        if self.recovery_journal is not None and isinstance(job_id, str):
            self.recovery_journal.clear(expected_job_id=job_id)

    def _pending_terminal_reports_loaded(self) -> List[Dict[str, Any]]:
        if self._pending_terminal_reports is None:
            self._pending_terminal_reports = self.terminal_report_journal.load() if self.terminal_report_journal else []
        return self._pending_terminal_reports

    def _persist_pending_terminal_reports(self) -> None:
        if self.terminal_report_journal is None:
            return
        try:
            self.terminal_report_journal.write(self._pending_terminal_reports_loaded())
        except (OSError, ValueError) as exc:
            logger.warning("Pending terminal reports could not be persisted (error_type=%s)", _safe_worker_error_type(exc))

    def _defer_terminal_report(
        self,
        worker_id: str,
        job: Dict[str, Any],
        execution: WorkerJobExecutionResult,
        result_summary: Dict[str, Any],
        error: Optional[Exception],
    ) -> bool:
        record = WorkerTerminalReportJournal.bounded_record(
            job_id=job.get("id"),
            worker_id=worker_id,
            lease_token=job.get("lease_token"),
            status=execution.status,
            result_summary=result_summary,
            log_lines=execution.log_lines,
            log_timestamps=execution.log_timestamps,
        )
        if record is None:
            logger.warning(
                "Terminal report for job %s cannot be deferred (unleased or oversized result); error_type=%s",
                job.get("id"),
                _safe_worker_error_type(error),
            )
            return False
        pending = self._pending_terminal_reports_loaded()
        pending[:] = [item for item in pending if item["job_id"] != record["job_id"]]
        pending.append(record)
        overflow = len(pending) - WorkerTerminalReportJournal.MAX_RECORDS
        if overflow > 0:
            for lost in pending[:overflow]:
                logger.warning("Dropped pending terminal report for job %s: retry queue is full", lost["job_id"])
            del pending[:overflow]
        self._persist_pending_terminal_reports()
        if error is None:
            return True
        logger.warning(
            "Terminal report for job %s deferred (error_type=%s); it is retried until the Control Plane accepts it",
            job.get("id"),
            _safe_worker_error_type(error),
        )
        return True

    def _ack_terminal_report(self, job_id):
        self._progress_reporters.pop(job_id, None)
        pending = self._pending_terminal_reports_loaded()
        pending[:] = [item for item in pending if item["job_id"] != job_id]
        self._persist_pending_terminal_reports()

    def flush_pending_progress(self, worker_id):
        if not self.progress_spool_directory:
            return
        for job_id, reporter in list(self._progress_reporters.items()):
            if reporter._sender is None or not reporter._sender.is_alive():
                self._progress_reporters.pop(job_id, None)
        for path in Path(self.progress_spool_directory).glob("*.json"):
            records = WorkerProgressReportJournal(str(path)).load()
            if not records or records[0]["worker_id"] != worker_id:
                logger.warning("Discarding expired, invalid or foreign worker progress spool %s", path.name)
                WorkerProgressReportJournal(str(path)).clear()
                continue
            record = records[0]
            if record["job_id"] in self._progress_reporters:
                continue  # A blocked sender still owns this spool file.
            reporter = _JobProgressReporter(
                self.control_plane_client, worker_id,
                {"id": record["job_id"], "lease_token": record["lease_token"]},
                spool_directory=self.progress_spool_directory,
            )
            reporter.replay_pending()

    def flush_pending_terminal_reports(self, worker_id: str) -> int:
        """Retry deferred terminal reports with backoff; never raises."""
        pending = self._pending_terminal_reports_loaded()
        if not pending or time.monotonic() < self._terminal_retry_at:
            return 0
        delivered = 0
        while pending:
            record = pending[0]
            if record["worker_id"] != worker_id:
                logger.warning("Dropped pending terminal report for job %s: worker identity changed", record["job_id"])
                pending.pop(0)
                continue
            try:
                if self.progress_spool_directory:
                    name = hashlib.sha256(f"{worker_id}:{record['job_id']}:{record['lease_token']}".encode()).hexdigest()
                    if (Path(self.progress_spool_directory) / f"{name}.json").exists():
                        break  # Deliver sequenced logs before committing the final result.
                self.control_plane_client.update_job_status(
                    worker_id=worker_id,
                    job_id=record["job_id"],
                    status=record["status"],
                    result_summary=record["result_summary"],
                    log_lines=record["log_lines"],
                    lease_token=record["lease_token"],
                    **({"log_timestamps": record["log_timestamps"]} if record.get("log_timestamps") else {}),
                )
            except Exception as exc:
                if self._is_definitive_control_plane_rejection(exc):
                    logger.warning(
                        "Pending terminal report for job %s rejected by the Control Plane (error_type=%s); dropped",
                        record["job_id"],
                        _safe_worker_error_type(exc),
                    )
                    pending.pop(0)
                    continue
                record["attempts"] = int(record.get("attempts", 0) or 0) + 1
                self._terminal_retry_at = time.monotonic() + self._terminal_retry_delay
                self._terminal_retry_delay = min(self.TERMINAL_REPORT_RETRY_MAX_SECONDS, self._terminal_retry_delay * 2)
                logger.warning(
                    "Pending terminal report for job %s still undeliverable after %s attempts (error_type=%s)",
                    record["job_id"],
                    record["attempts"],
                    _safe_worker_error_type(exc),
                )
                break
            else:
                logger.info(
                    "Pending terminal report for job %s delivered after %s retries",
                    record["job_id"],
                    int(record.get("attempts", 0) or 0) + 1,
                )
                pending.pop(0)
                delivered += 1
                self._terminal_retry_delay = self.TERMINAL_REPORT_RETRY_MIN_SECONDS
        self._persist_pending_terminal_reports()
        return delivered

    @staticmethod
    def _is_definitive_control_plane_rejection(error: Exception) -> bool:
        if isinstance(error, HTTPError):
            return error.code in (400, 404, 409, 410, 422)
        if isinstance(error, (ConnectionError, TimeoutError, OSError)):
            return False
        message = str(error).casefold()
        return any(
            marker in message
            for marker in (
                "canceled",
                "cancelled",
                "expired",
                "not found",
                "unknown job",
                "not in progress",
                "does not own",
                "invalid or stale",
                "lease is invalid",
            )
        )

    @classmethod
    def _parse_recovery_json(cls, logs: Any, default: Any) -> tuple[Any, bool]:
        text = str(logs or "")[: cls.MAX_LOG_CHARS]
        if not text.strip():
            return default, True
        try:
            return json.loads(text), True
        except json.JSONDecodeError:
            candidates = []
            for line in text.splitlines():
                line = line.strip()
                if line.startswith("[") or line.startswith("{"):
                    candidates.append(line)
            if not candidates:
                return default, False
            try:
                return json.loads("".join(candidates)), True
            except json.JSONDecodeError:
                return default, False

    def _recovery_log_lines(
        self,
        command: str,
        inspection: Dict[str, Any],
        status: str,
        error: Optional[str] = None,
    ) -> List[str]:
        lines = ["Worker restart recovered runtime (recovery=worker_restart_recovered)."]
        logs = self._safe_job_text({}, inspection.get("logs", ""))
        if logs.strip():
            lines.extend(logs[: self.MAX_LOG_CHARS].strip().splitlines()[-self.MAX_LOG_LINES :])
        if error:
            lines.append(error)
        if status == JobStatus.FAILED and not logs.strip() and not error:
            code = inspection.get("status_code")
            code_text = str(code) if isinstance(code, int) else "unavailable"
            lines.append(f"{command} runtime exited with status code {code_text} after worker restart.")
        return lines[-self.MAX_LOG_LINES :]

    def _build_recovery_result(
        self,
        command: str,
        inspection: Dict[str, Any],
    ) -> WorkerJobExecutionResult:
        status_code = inspection.get("status_code")
        runtime_ok = status_code == 0
        recovery = "worker_restart_recovered"

        if command == "snapshot.dump":
            error = "Binary snapshot output unavailable after worker restart."
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"status_code": status_code, "recovery": recovery, "error": error},
                log_lines=self._recovery_log_lines(command, inspection, JobStatus.FAILED, error),
            )

        if command == "snapshots.list":
            parsed, valid = self._parse_recovery_json(inspection.get("logs"), [])
            snapshots = parsed if isinstance(parsed, list) else [parsed] if isinstance(parsed, dict) else []
            snapshots = [item for item in snapshots if isinstance(item, dict)]
            if len(snapshots) > self.MAX_SNAPSHOT_ENTRIES:
                valid = False
                snapshots = []
            error = None
            if not runtime_ok:
                error = f"snapshots.list runtime exited with status code {status_code}."
            elif not valid:
                error = "Snapshot catalog output was unavailable after worker restart."
            status = JobStatus.SUCCEEDED if runtime_ok and valid else JobStatus.FAILED
            summary = {"status_code": status_code, "recovery": recovery, "snapshots": snapshots}
            if error:
                summary["error"] = error
            return WorkerJobExecutionResult(
                status=status,
                result_summary=summary,
                log_lines=self._recovery_log_lines(command, inspection, status, error),
            )

        if command == "snapshot.ls":
            error = "Snapshot listing was unavailable after worker restart."
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={
                    "status_code": status_code,
                    "recovery": recovery,
                    "entries": [],
                    "listing_mode": "direct",
                    "listing_complete": False,
                    "listing_entry_count": 0,
                    "listing_error_code": "runtime_failure",
                    "error": error,
                },
                log_lines=self._recovery_log_lines(command, inspection, JobStatus.FAILED, error),
            )

        if command in ("snapshot.search", "snapshot.find"):
            entries = self._parse_snapshot_ls_entries(inspection.get("logs", ""))
            error = None if runtime_ok else f"{command} runtime exited with status code {status_code}."
            status = JobStatus.SUCCEEDED if runtime_ok else JobStatus.FAILED
            summary = {"status_code": status_code, "recovery": recovery, "entries": entries}
            if error:
                summary["error"] = error
            return WorkerJobExecutionResult(
                status=status,
                result_summary=summary,
                log_lines=self._recovery_log_lines(command, inspection, status, error),
            )

        if command == "stats.get":
            parsed, valid = self._parse_recovery_json(inspection.get("logs"), {})
            stats = parsed if isinstance(parsed, dict) else {}
            error = None
            if not runtime_ok:
                error = f"stats.get runtime exited with status code {status_code}."
            elif not valid or not isinstance(parsed, dict):
                error = "Snapshot statistics output was unavailable after worker restart."
            status = JobStatus.SUCCEEDED if runtime_ok and valid and isinstance(parsed, dict) else JobStatus.FAILED
            summary = {"status_code": status_code, "recovery": recovery, "stats": stats}
            if error:
                summary["error"] = error
            return WorkerJobExecutionResult(
                status=status,
                result_summary=summary,
                log_lines=self._recovery_log_lines(command, inspection, status, error),
            )

        if command == "snapshot.about":
            parsed, valid = self._parse_recovery_json(inspection.get("logs"), {})
            stats: Dict[str, int] = {}
            if valid and isinstance(parsed, dict):
                try:
                    stats = DockerRuntimeAdapter.project_snapshot_stats(parsed)
                except ValueError:
                    valid = False
            error = None
            if not runtime_ok:
                error = f"snapshot.about runtime exited with status code {status_code}."
            elif not valid:
                error = "Snapshot details were unavailable after worker restart."
            status = JobStatus.SUCCEEDED if runtime_ok and valid else JobStatus.FAILED
            summary = {"status_code": status_code, "recovery": recovery, "stats": stats}
            if error:
                summary["error"] = error
            return WorkerJobExecutionResult(
                status=status,
                result_summary=summary,
                log_lines=[error] if error else ["Snapshot details recovered after worker restart."],
            )

        if command in ("backup.run", "retention.run", "restore.dry_run", "restore.run"):
            error = None if runtime_ok else (
                f"{command} runtime exited with status code {status_code}."
                if isinstance(status_code, int)
                else f"{command} runtime exit status unavailable after worker restart."
            )
            status = JobStatus.SUCCEEDED if runtime_ok else JobStatus.FAILED
            summary = {"status_code": status_code, "recovery": recovery}
            if error:
                summary["error"] = error
            return WorkerJobExecutionResult(
                status=status,
                result_summary=summary,
                log_lines=self._recovery_log_lines(command, inspection, status, error),
            )

        error = f"{command} cannot be recovered after worker restart."
        return WorkerJobExecutionResult(
            status=JobStatus.FAILED,
            result_summary={"status_code": status_code, "recovery": recovery, "error": error},
            log_lines=self._recovery_log_lines(command, inspection, JobStatus.FAILED, error),
        )

    def _recover_orphaned_runtime_container(self, job_id: Any, inspection: Dict[str, Any]) -> str:
        journal = self.recovery_journal
        if journal is None:
            return "remove"
        if not isinstance(job_id, str) or not job_id or job_id == "unknown":
            return "remove"
        record = journal.load()
        if not record or record["job_id"] != job_id or record["worker_id"] != self.config.worker_id:
            return "remove"

        execution = self._build_recovery_result(record["command"], inspection)
        execution.log_lines = [
            DockerRuntimeAdapter._redact_text(line, {record["lease_token"]})
            for line in execution.log_lines
        ]
        execution.log_timestamps = record.get("log_timestamps", [])
        try:
            self.control_plane_client.update_job_status(
                worker_id=record["worker_id"],
                job_id=record["job_id"],
                status=execution.status,
                result_summary=execution.result_summary,
                log_lines=execution.log_lines,
                lease_token=record["lease_token"],
                **({"log_timestamps": execution.log_timestamps} if any(execution.log_timestamps) else {}),
            )
        except Exception as exc:
            if self._is_definitive_control_plane_rejection(exc):
                journal.clear(expected_job_id=record["job_id"])
                return "remove"
            logger.warning(
                "Runtime orphan recovery deferred (job_id=%s error_type=%s)",
                record["job_id"],
                exc.__class__.__name__,
            )
            return "retain"
        journal.clear(expected_job_id=record["job_id"])
        return "remove"

    def send_heartbeat(self):
        worker_id = self.ensure_registered()
        return self.control_plane_client.send_heartbeat(
            worker_id=worker_id,
            version=self.config.version,
            labels=self.config.labels,
        )

    @staticmethod
    def _parse_snapshot_ls_entries(
        logs: str,
        max_entries: Optional[int] = None,
        path: Optional[str] = None,
        max_log_bytes: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        if not isinstance(logs, str) or not logs:
            return []

        limit = max_entries if max_entries is not None else WorkerAgentService.MAX_SNAPSHOT_ENTRIES
        if not isinstance(limit, int) or limit <= 0:
            raise ValueError("snapshot entry limit must be positive")
        limit = min(limit, WorkerAgentService.MAX_SNAPSHOT_ENTRIES)
        log_limit = max_log_bytes if max_log_bytes is not None else WorkerAgentService.MAX_LOG_CHARS
        if (
            isinstance(log_limit, bool)
            or not isinstance(log_limit, int)
            or log_limit <= 0
            or log_limit > WorkerAgentService.MAX_SNAPSHOT_METADATA_LOG_CHARS
        ):
            raise ValueError("snapshot metadata log limit is outside the permitted bounds")
        logs = logs[:log_limit]
        requested_path = None
        if path is not None:
            requested_path = posixpath.normpath(path or "/")
            if not requested_path.startswith("/"):
                requested_path = f"/{requested_path}"

        decoder = json.JSONDecoder()
        entries: List[Dict[str, Any]] = []
        offset = 0
        while offset < len(logs):
            while offset < len(logs) and logs[offset].isspace():
                offset += 1
            if offset >= len(logs):
                break
            try:
                value, end = decoder.raw_decode(logs, offset)
            except json.JSONDecodeError:
                newline = logs.find("\n", offset)
                if newline == -1:
                    break
                offset = newline + 1
                continue
            offset = end

            values = value if isinstance(value, list) else (value,) if isinstance(value, dict) else ()
            for entry in values:
                if not isinstance(entry, dict):
                    continue
                if entry.get("struct_type") != "node" and entry.get("type") not in ("file", "dir"):
                    continue
                if requested_path is not None:
                    entry_path = entry.get("path")
                    if not isinstance(entry_path, str) or not entry_path.startswith("/"):
                        continue
                    normalized_entry_path = posixpath.normpath(entry_path)
                    if normalized_entry_path == "/" or posixpath.dirname(normalized_entry_path) != requested_path:
                        continue
                entries.append(entry)
                if len(entries) >= limit:
                    return entries
        return entries

    @staticmethod
    def _parse_snapshot_tree_entries(
        logs: str,
        path: Optional[str] = None,
        max_entries: Optional[int] = None,
        max_log_bytes: Optional[int] = None,
    ) -> tuple[List[Dict[str, Any]], bool, Optional[str], int]:
        limit = max_entries if max_entries is not None else WorkerAgentService.MAX_SNAPSHOT_ENTRIES
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError("snapshot entry limit must be positive")
        limit = min(limit, WorkerAgentService.MAX_SNAPSHOT_ENTRIES)
        log_limit = max_log_bytes if max_log_bytes is not None else DockerRuntimeAdapter.MAX_LOG_BYTES
        if (
            isinstance(log_limit, bool)
            or not isinstance(log_limit, int)
            or log_limit <= 0
            or log_limit > WorkerAgentService.MAX_SNAPSHOT_METADATA_LOG_CHARS
        ):
            raise ValueError("snapshot metadata log limit is outside the permitted bounds")

        try:
            requested_path = DockerRuntimeAdapter.normalize_snapshot_path(path or "/")
        except (TypeError, ValueError):
            return [], False, "snapshot tree path is invalid", 0
        if not isinstance(logs, str) or not logs.strip():
            return [], False, "snapshot tree JSON is empty or incomplete", 0
        try:
            tree = json.loads(logs[:log_limit])
        except json.JSONDecodeError:
            return [], False, "snapshot tree JSON is malformed or incomplete", 0
        if not isinstance(tree, dict) or not isinstance(tree.get("nodes"), list):
            return [], False, "snapshot tree JSON is malformed or incomplete", 0

        nodes = tree["nodes"]
        if len(nodes) > WorkerAgentService.MAX_SNAPSHOT_ENTRIES:
            return [], False, "snapshot tree listing exceeded the permitted entry limit", WorkerAgentService.MAX_SNAPSHOT_ENTRIES + 1

        entries: List[Dict[str, Any]] = []
        base_path = requested_path.rstrip("/") or "/"
        for node in nodes:
            if not isinstance(node, dict):
                return [], False, "snapshot tree JSON is malformed or incomplete", 0
            name = node.get("name")
            node_type = node.get("type")
            if (
                not isinstance(name, str)
                or not name
                or name in {".", ".."}
                or "/" in name
                or "\\" in name
                or "\x00" in name
                or any(ord(character) < 32 for character in name)
                or len(name) > DockerRuntimeAdapter.MAX_SNAPSHOT_PATH_LENGTH
                or node_type not in {"file", "dir", "symlink"}
            ):
                return [], False, "snapshot tree JSON is malformed or incomplete", 0

            child_path = posixpath.normpath(posixpath.join(base_path, name))
            prefix = "/" if base_path == "/" else f"{base_path}/"
            if not child_path.startswith(prefix) or child_path == requested_path:
                return [], False, "snapshot tree JSON is malformed or incomplete", 0

            entry: Dict[str, Any] = {
                "struct_type": "node",
                "type": node_type,
                "path": child_path,
            }
            size = node.get("size")
            if isinstance(size, int) and not isinstance(size, bool) and 0 <= size <= (1 << 63) - 1:
                entry["size"] = size
            subtree = node.get("subtree")
            if isinstance(subtree, str) and re.fullmatch(r"[0-9a-f]{64}", subtree, re.IGNORECASE):
                entry["subtree"] = subtree
            for metadata_name in ("mtime", "atime", "ctime"):
                metadata_value = node.get(metadata_name)
                if isinstance(metadata_value, str) and len(metadata_value) <= 128:
                    entry[metadata_name] = metadata_value
            if len(entries) < limit:
                entries.append(entry)

        return entries, True, None, len(nodes)

    @staticmethod
    def _filter_snapshot_entries(entries: List[Dict[str, Any]], query: Optional[str], max_entries: Optional[int]) -> List[Dict[str, Any]]:
        if query is not None:
            needle = query.casefold()
            entries = [entry for entry in entries if needle in str(entry.get("path", "")).casefold()]
        if max_entries is not None:
            entries = entries[:max_entries]
        return entries

    @staticmethod
    def _is_missing_restic_repository_error(text: str) -> bool:
        normalized = text.casefold()
        return all(
            marker in normalized
            for marker in ("unable to open config file", "repository", "does not exist")
        )

    @staticmethod
    def _is_restic_authentication_error(text: str) -> bool:
        return re.search(r"\bwrong\s+\S+\s+or\s+no\s+key\s+found\b", text.casefold()) is not None

    def _classify_snapshot_runtime_error(
        self,
        command: str,
        payload: Dict[str, Any],
        summary: Dict[str, Any],
    ) -> str:
        safe_sources = []
        for source in (summary.get("error"), summary.get("stderr"), summary.get("logs")):
            safe_source = self._safe_job_text(payload, source).strip()
            if safe_source:
                safe_sources.append(safe_source[: self.MAX_LOG_CHARS])

        safe_text = "\n".join(safe_sources)[: self.MAX_LOG_CHARS]
        if self._is_missing_restic_repository_error(safe_text):
            return self.MISSING_RESTIC_REPOSITORY_ERROR
        if self._is_restic_authentication_error(safe_text):
            return self.RESTIC_AUTHENTICATION_ERROR

        for source in safe_sources:
            lines = [line.strip() for line in source.splitlines() if line.strip()]
            if lines:
                return lines[-1]

        status_code = summary.get("status_code")
        code_text = str(status_code) if isinstance(status_code, int) else "unavailable"
        return f"{command} runtime exited with status code {code_text}."

    @staticmethod
    def _snapshot_listing_output_limit(payload: Dict[str, Any]) -> int:
        value = payload.get("max_log_bytes")
        if (
            isinstance(value, int)
            and not isinstance(value, bool)
            and 0 < value <= DockerRuntimeAdapter.MAX_SNAPSHOT_METADATA_LOG_BYTES
        ):
            return value
        return DockerRuntimeAdapter.MAX_LOG_BYTES

    @staticmethod
    def _snapshot_listing_error_code(status_code: Any, error: Any) -> str:
        text = str(error or "").casefold()
        if "could not be unlocked" in text or "repository authentication" in text:
            return WorkerAgentService.RESTIC_AUTHENTICATION_ERROR_CODE
        if "malformed" in text or "incomplete" in text or "tree json" in text:
            return "malformed_tree"
        if "entry limit" in text:
            return "entry_limit"
        if status_code == 413 or any(marker in text for marker in ("exceed", "limit", "too large", "truncat")):
            return "output_limit"
        if status_code == 124 or "timed out" in text or "timeout" in text:
            return "timeout"
        if "repository" in text and ("not initialized" in text or "not configured" in text):
            return "repository"
        if any(marker in text for marker in ("path", "snapshot", "tree target")) and status_code not in (None, 0):
            return "path_failure"
        return "runtime_failure"

    @staticmethod
    def _snapshot_cache_context(command: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        environment = payload.get("environment") or {}
        if not isinstance(environment, dict):
            return None
        repository = environment.get("RESTIC_REPOSITORY")
        target_id = payload.get("target_id")
        if not isinstance(repository, str) or not repository or target_id is None:
            return None
        try:
            repository_fingerprint = DockerRuntimeAdapter.repository_fingerprint(repository)
        except (TypeError, ValueError):
            return None
        max_log_bytes = payload.get("max_log_bytes")
        if max_log_bytes is None:
            max_log_bytes = DockerRuntimeAdapter.MAX_LOG_BYTES
        return {
            "target_id": target_id,
            "repository": repository,
            "repository_fingerprint": repository_fingerprint,
            "cache_generation": payload.get("cache_generation", 0),
            "operation": command,
            "snapshot_id": payload.get("snapshot_id"),
            "path": payload.get("path") or "/",
            "query": payload.get("query"),
            "max_entries": payload.get("max_entries"),
            "max_log_bytes": max_log_bytes,
        }

    def _execute_snapshot_about(
        self,
        payload: Dict[str, Any],
        cancel_check: Callable[[], bool] | None,
        progress_reporter: _JobProgressReporter | None = None,
    ) -> WorkerJobExecutionResult:
        image = payload.get("image") or self.config.backup_runtime_image
        snapshot_id = payload.get("snapshot_id")
        direct_log_lines: List[str] = []

        if self._storage_repository_unconfigured(payload):
            error = self.UNCONFIGURED_RESTIC_REPOSITORY_ERROR
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={
                    "target_id": payload.get("target_id"),
                    "snapshot_id": snapshot_id,
                    "error": error,
                },
                log_lines=[error],
            )

        def compute() -> Dict[str, Any]:
            summary = self._invoke_runtime(
                self.runtime.get_restic_snapshot_stats,
                image,
                payload,
                cancel_check,
                progress_reporter.callback if progress_reporter else None,
            )
            status = self._runtime_status(summary)
            error = None
            if status == JobStatus.CANCELED:
                error = "snapshot.about runtime was canceled."
            elif status != JobStatus.SUCCEEDED:
                classified_error = self._classify_snapshot_runtime_error("snapshot.about", payload, summary)
                error = (
                    classified_error
                    if classified_error
                    in (self.MISSING_RESTIC_REPOSITORY_ERROR, self.RESTIC_AUTHENTICATION_ERROR)
                    else f"snapshot.about runtime exited with status code {summary.get('status_code', 'unavailable')}."
                )
            stats: Dict[str, int] = {}
            if status == JobStatus.SUCCEEDED:
                try:
                    stats = DockerRuntimeAdapter.project_snapshot_stats(summary.get("stats"))
                except ValueError:
                    status = JobStatus.FAILED
                    error = "snapshot stats JSON is invalid"
            value = {
                "schema_version": 1,
                "status": status,
                "status_code": summary.get("status_code"),
                "target_id": payload.get("target_id"),
                "stats": stats,
            }
            if error:
                value["error"] = error
            if error in (self.MISSING_RESTIC_REPOSITORY_ERROR, self.RESTIC_AUTHENTICATION_ERROR):
                direct_log_lines[:] = [error]
            else:
                if error and not direct_log_lines:
                    direct_log_lines.append(error)
            return value

        context = self._snapshot_cache_context("snapshot.about", payload)
        cache_hit = False
        source = "restic-fallback"
        if self.snapshot_cache is not None and context is not None:
            value, cache_hit, source = self.snapshot_cache.get_or_compute(
                context,
                compute,
                cacheable=lambda result: result.get("status") == JobStatus.SUCCEEDED,
                cancel_check=cancel_check,
            )
        else:
            value = compute()

        result_summary = {
            "status_code": value.get("status_code"),
            "target_id": payload.get("target_id"),
            "snapshot_id": snapshot_id,
            "stats": value.get("stats", {}),
            "cache_hit": bool(cache_hit),
            "source": source,
        }
        if progress_reporter and progress_reporter.latest_progress:
            result_summary["progress"] = dict(progress_reporter.latest_progress)
        if value.get("error"):
            result_summary["error"] = value["error"]
        log_lines = direct_log_lines if not cache_hit else direct_log_lines + ["Snapshot about served from Redis"]
        return WorkerJobExecutionResult(
            status=value.get("status", JobStatus.FAILED),
            result_summary=result_summary,
            log_lines=log_lines,
        )

    def _execute_snapshot_metadata(
        self,
        command: str,
        payload: Dict[str, Any],
        cancel_check: Callable[[], bool] | None,
        progress_reporter: _JobProgressReporter | None = None,
    ) -> WorkerJobExecutionResult:
        image = payload.get("image") or self.config.backup_runtime_image
        context_line = self._storage_context_log_line(payload)
        direct_log_lines: List[str] = [context_line] if context_line else []

        if self._storage_repository_unconfigured(payload):
            error = self.UNCONFIGURED_RESTIC_REPOSITORY_ERROR
            result_summary = {
                "target_id": payload.get("target_id"),
                "storage_context": self._storage_context(payload),
                "error": error,
            }
            if command == "snapshot.ls":
                result_summary.update(
                    {
                        "listing_mode": "direct",
                        "listing_complete": False,
                        "listing_entry_count": 0,
                        "listing_output_limit_bytes": self._snapshot_listing_output_limit(payload),
                        "listing_error_code": "repository",
                    }
                )
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary=result_summary,
                log_lines=direct_log_lines + [error],
            )

        def compute() -> Dict[str, Any]:
            if command == "snapshots.list":
                summary = self._invoke_runtime(
                    self.runtime.list_restic_snapshots,
                    image,
                    payload,
                    cancel_check,
                    progress_reporter.callback if progress_reporter else None,
                )
                status = self._runtime_status(summary)
                error = (
                    self._classify_snapshot_runtime_error(command, payload, summary)
                    if status != JobStatus.SUCCEEDED
                    else None
                )
                value = {
                    "schema_version": 1,
                    "status": status,
                    "status_code": summary.get("status_code"),
                    "target_id": payload.get("target_id"),
                    "snapshots": summary.get("snapshots", []),
                }
                if error:
                    value["error"] = error
                    value["listing_error_code"] = self._snapshot_listing_error_code(
                        summary.get("status_code"), error
                    )
                if error in (self.MISSING_RESTIC_REPOSITORY_ERROR, self.RESTIC_AUTHENTICATION_ERROR):
                    direct_log_lines[:] = ([context_line] if context_line else []) + [error]
                else:
                    direct_log_lines.extend(
                        self._bounded_log_lines(
                            payload,
                            summary.get("logs"),
                            summary.get("stderr"),
                        )
                    )
                    if error and not direct_log_lines:
                        direct_log_lines.append(error)
                return value

            summary = self._invoke_runtime(
                self.runtime.run_runtime_job,
                image,
                payload,
                cancel_check,
                progress_reporter.callback if progress_reporter else None,
            )
            status = self._runtime_status(summary)
            error = (
                self._classify_snapshot_runtime_error(command, payload, summary)
                if status != JobStatus.SUCCEEDED
                else None
            )
            listing_fields: Dict[str, Any] = {}
            if command == "snapshot.ls":
                listing_limit = self._snapshot_listing_output_limit(payload)
                listing_fields = {
                    "listing_mode": "direct",
                    "listing_complete": False,
                    "listing_entry_count": 0,
                    "listing_output_limit_bytes": listing_limit,
                }
                entries: List[Dict[str, Any]] = []
                if status == JobStatus.SUCCEEDED:
                    entries = self._parse_snapshot_ls_entries(
                        summary.get("logs", ""),
                        payload.get("max_entries"),
                        path=payload.get("path"),
                        max_log_bytes=listing_limit,
                    )
                    listing_fields["listing_complete"] = True
                    listing_fields["listing_entry_count"] = len(entries)
                else:
                    listing_fields["listing_error_code"] = self._snapshot_listing_error_code(
                        summary.get("status_code"), error
                    )
            else:
                entries = self._parse_snapshot_ls_entries(
                    summary.get("logs", ""),
                    None if command in ("snapshot.search", "snapshot.find") else payload.get("max_entries"),
                    path=None,
                    max_log_bytes=payload.get("max_log_bytes"),
                )
            if command in ("snapshot.search", "snapshot.find"):
                entries = self._filter_snapshot_entries(entries, payload.get("query"), payload.get("max_entries"))
            value = {
                "schema_version": 1,
                "status": status,
                "status_code": summary.get("status_code"),
                "target_id": payload.get("target_id"),
                "entries": entries,
                **listing_fields,
            }
            if command == "snapshot.ls" and error and "listing_error_code" not in listing_fields:
                listing_fields["listing_error_code"] = self._snapshot_listing_error_code(
                    summary.get("status_code"), error
                )
                value["listing_error_code"] = listing_fields["listing_error_code"]
            if error:
                value["error"] = error
            if error in (self.MISSING_RESTIC_REPOSITORY_ERROR, self.RESTIC_AUTHENTICATION_ERROR):
                direct_log_lines[:] = ([context_line] if context_line else []) + [error]
            else:
                direct_log_lines.extend(
                    self._bounded_log_lines(
                        payload,
                        summary.get("logs"),
                        summary.get("stderr"),
                    )
                )
                if error and not direct_log_lines:
                    direct_log_lines.append(error)
            return value

        context = self._snapshot_cache_context(command, payload)
        cache_hit = False
        source = "restic-fallback"
        if self.snapshot_cache is not None and context is not None:
            value, cache_hit, source = self.snapshot_cache.get_or_compute(
                context,
                compute,
                cacheable=lambda result: result.get("status") == JobStatus.SUCCEEDED,
                cancel_check=cancel_check,
            )
        else:
            value = compute()

        result_summary = {
            "status_code": value.get("status_code"),
            "target_id": payload.get("target_id"),
            "cache_hit": bool(cache_hit),
            "source": source,
        }
        storage_context = self._storage_context(payload)
        if storage_context:
            result_summary["storage_context"] = storage_context
        if progress_reporter and progress_reporter.latest_progress:
            result_summary["progress"] = dict(progress_reporter.latest_progress)
        if command == "snapshots.list":
            result_summary["snapshots"] = value.get("snapshots", [])
            if "listing_error_code" in value:
                result_summary["listing_error_code"] = value["listing_error_code"]
        else:
            result_summary["entries"] = value.get("entries", [])
            if command == "snapshot.ls":
                for key in (
                    "listing_mode",
                    "listing_complete",
                    "listing_entry_count",
                    "listing_output_limit_bytes",
                    "listing_error_code",
                ):
                    if key in value:
                        result_summary[key] = value[key]
        if value.get("error"):
            result_summary["error"] = value["error"]
        log_lines = direct_log_lines if not cache_hit else direct_log_lines + ["Snapshot metadata served from Redis"]
        return WorkerJobExecutionResult(
            status=value.get("status", JobStatus.FAILED),
            result_summary=result_summary,
            log_lines=log_lines,
        )

    @staticmethod
    def _optional_method(instance: Any, name: str):
        method = getattr(type(instance), name, None)
        if callable(method):
            return getattr(instance, name)
        values = getattr(instance, "__dict__", {})
        configured = values.get(name) if isinstance(values, dict) else None
        return configured if callable(configured) else None

    @staticmethod
    def _runtime_status(summary: Dict[str, Any]) -> str:
        if summary.get("canceled") or summary.get("status_code") == 130:
            return JobStatus.CANCELED
        return JobStatus.SUCCEEDED if summary.get("success") else JobStatus.FAILED

    @staticmethod
    def _storage_context(payload: Dict[str, Any]) -> Dict[str, Any]:
        context = payload.get("storage_context") if isinstance(payload, dict) else None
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
        result = {}
        for key in allowed:
            value = context.get(key)
            if value is None:
                continue
            if isinstance(value, str):
                result[key] = " ".join(value.split())[:256]
        return result

    @classmethod
    def _storage_repository_unconfigured(cls, payload: Dict[str, Any]) -> bool:
        context = cls._storage_context(payload)
        return context.get("repository_source") == "unconfigured"

    @classmethod
    def _storage_context_log_line(cls, payload: Dict[str, Any]) -> Optional[str]:
        context = cls._storage_context(payload)
        if not context:
            return None
        if context.get("repository_source") == "unconfigured" or not context.get("repository_display"):
            return "Storage no configurado; Repositorio no configurado."
        profile = context.get("storage_profile_name") or context.get("storage_profile_id") or "sin perfil"
        backend = context.get("backend_type") or context.get("repository_kind") or "unknown"
        return f"Storage profile: {profile}; backend: {backend}; repository: {context.get('repository_display')}"

    @staticmethod
    def _about_metrics(value: Any) -> Dict[str, int]:
        if not isinstance(value, dict):
            return {}
        metrics: Dict[str, int] = {}
        for field in ("total", "used", "free", "trashed"):
            raw = value.get(field)
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                continue
            metrics[field] = int(raw)
        return metrics

    @classmethod
    def _is_unsupported_about_error(cls, text: str) -> bool:
        lowered = text.casefold()
        return any(
            marker in lowered
            for marker in (
                "not supported by this backend",
                "about is not supported",
                "does not support about",
                "doesn't support about",
                "about: not supported",
            )
        )

    def _execute_storage_about(
        self,
        payload: Dict[str, Any],
        cancel_check: Callable[[], bool] | None,
    ) -> WorkerJobExecutionResult:
        remote = payload.get("remote")
        try:
            DockerRuntimeAdapter._validated_rclone_remote(remote)
        except (TypeError, ValueError) as exc:
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "transient-failure", "error": self._safe_job_text(payload, exc)},
                log_lines=[self._safe_job_text(payload, exc)],
            )
        argv = ["rclone", "about", remote, "--json"]
        about_payload = {**payload, "command": argv}
        image = payload.get("image") or self.config.backup_runtime_image
        summary = self._invoke_runtime(self.runtime.run_runtime_job, image, about_payload, cancel_check)
        logs = summary.get("logs", "")
        safe_logs = self._safe_job_text(payload, logs)

        if not summary.get("success"):
            error = self._safe_job_text(payload, summary.get("error", "") or summary.get("logs", ""))
            if self._is_unsupported_about_error(error) or self._is_unsupported_about_error(safe_logs):
                return WorkerJobExecutionResult(
                    status=JobStatus.SUCCEEDED,
                    result_summary={"state": "about-unsupported"},
                    log_lines=["Remote does not support the about operation."],
                )
            state = "transient-failure"
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": state, "error": error},
                log_lines=self._bounded_log_lines(payload, summary.get("logs"), summary.get("stderr"), error),
            )

        try:
            parsed = json.loads(logs or "{}")
        except (json.JSONDecodeError, TypeError):
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "transient-failure", "error": "failed to parse rclone about JSON"},
                log_lines=["Failed to parse rclone about JSON."],
            )
        metrics = self._about_metrics(parsed)
        if not metrics:
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "transient-failure", "error": "rclone about JSON is missing capacity fields"},
                log_lines=["Failed to parse rclone about JSON."],
            )
        return WorkerJobExecutionResult(
            status=JobStatus.SUCCEEDED,
            result_summary={"state": "available", "metrics": metrics},
            log_lines=self._bounded_log_lines(payload, summary.get("logs"), summary.get("stderr")),
        )

    @staticmethod
    def _safe_job_text(payload: Dict[str, Any], value: Any) -> str:
        secrets = DockerRuntimeAdapter._collect_secret_values(payload)
        return DockerRuntimeAdapter._redact_text(value, secrets)

    def _bounded_log_lines(self, payload: Dict[str, Any], *values: Any) -> List[str]:
        combined = "\n".join(str(value or "") for value in values if value is not None)
        combined = self._safe_job_text(payload, combined)[: self.MAX_LOG_CHARS]
        return combined.strip().splitlines()[-self.MAX_LOG_LINES :]

    def _aligned_runtime_log_timestamps(
        self,
        payload: Dict[str, Any],
        summary: Dict[str, Any],
        log_lines: List[str],
        *,
        prefix_count: int = 0,
        has_additional_output: bool = False,
    ) -> List[Optional[str]]:
        timestamps = summary.get("log_timestamps")
        if has_additional_output or not isinstance(timestamps, list):
            return []
        runtime_lines = self._bounded_log_lines(payload, summary.get("logs"))
        if runtime_lines != log_lines[prefix_count:] or len(timestamps) != len(runtime_lines):
            return []
        return [None] * prefix_count + [value if isinstance(value, str) else None for value in timestamps]

    def _runtime_stop_error(self, payload: Dict[str, Any], summary: Dict[str, Any]) -> str:
        """The runtime's own stop reason (wall clock, silence, cleanup) when it is not already in the logs."""
        error = summary.get("error")
        if not isinstance(error, str) or not error or error in (summary.get("stderr"), summary.get("logs")):
            return ""
        return self._safe_job_text(payload, error)[: self.MAX_RESULT_ERROR_CHARS]

    def _cancel_probe_interval(self) -> float:
        raw = os.environ.get("WORKER_CANCEL_PROBE_INTERVAL_SECONDS")
        try:
            value = float(raw) if raw else self.JOB_CANCEL_PROBE_INTERVAL_SECONDS
        except (TypeError, ValueError):
            value = self.JOB_CANCEL_PROBE_INTERVAL_SECONDS
        return min(300.0, max(0.05, value))

    def _cancellation_check(self, job: Dict[str, Any]) -> Callable[[], bool] | None:
        payload = job.get("payload") or {}
        event = payload.get("_cancel_event") if isinstance(payload, dict) else None
        hook = payload.get("_cancel_check") if isinstance(payload, dict) else None
        if not callable(hook):
            hook = job.get("cancel_check")
        client_probe = self._optional_method(self.control_plane_client, "is_job_cancelled")
        remote = None
        if not callable(hook) and callable(client_probe):
            worker_id, job_id = self.config.worker_id, job.get("id")

            def probe() -> bool:
                try:
                    return bool(client_probe(worker_id, job_id))
                except TypeError:
                    return bool(client_probe(job_id))

            remote = _RemoteCancellationProbe(probe, self._cancel_probe_interval(), job_id)
        if not callable(hook) and remote is None and not (event and callable(getattr(event, "is_set", None))):
            return None

        def check() -> bool:
            if (
                JobStatus.normalize(str(job.get("status") or "")) == JobStatus.CANCELED
                or bool(job.get("canceled"))
                or bool(job.get("cancelled"))
            ):
                return True
            if event is not None and callable(getattr(event, "is_set", None)) and event.is_set():
                return True
            if callable(hook):
                try:
                    return bool(hook())
                except Exception as exc:
                    logger.debug("Cancellation hook failed for job %s: %s", job.get("id"), self._safe_job_text(payload, exc))
                    return False
            return remote() if remote is not None else False

        if remote is not None:
            check.close = remote.close
        return check

    @staticmethod
    def _invoke_runtime(
        method: Callable[..., Dict[str, Any]],
        image: str,
        payload: Dict[str, Any],
        cancel_check,
        output_callback=None,
    ):
        kwargs: Dict[str, Any] = {"image": image, "payload": payload}
        if cancel_check is not None:
            kwargs["cancel_check"] = cancel_check
        if output_callback is not None:
            try:
                parameters = inspect.signature(method).parameters
                accepts_callback = "output_callback" in parameters or any(
                    parameter.kind == inspect.Parameter.VAR_KEYWORD for parameter in parameters.values()
                )
            except (TypeError, ValueError):
                accepts_callback = True
            if accepts_callback:
                kwargs["output_callback"] = output_callback
        return method(**kwargs)

    def _start_lease_renewal(
        self,
        worker_id: str,
        job: Dict[str, Any],
        lease_diagnostics: Optional[_LeaseDiagnosticState] = None,
    ):
        renew = self._optional_method(self.control_plane_client, "renew_job_lease")
        job_id = job.get("id")
        lease_token = job.get("lease_token")
        if not callable(renew) or not job_id or not isinstance(lease_token, str) or not lease_token:
            return None
        stop_event = threading.Event()

        def renew_until_done():
            while not stop_event.wait(self.JOB_LEASE_RENEWAL_INTERVAL_SECONDS):
                try:
                    renew(worker_id, job_id, lease_token)
                    if lease_diagnostics is not None:
                        lease_diagnostics.record_renewal()
                except Exception as exc:
                    context = lease_diagnostics.record_renewal(exc) if lease_diagnostics is not None else None
                    logger.warning(
                        "Job lease renewal failed for %s (error_type=%s)",
                        job_id,
                        _safe_worker_error_type(exc),
                    )
                    report = self._optional_method(self.control_plane_client, "report_job_lease_diagnostic")
                    if callable(report) and context:
                        try:
                            report(
                                worker_id=worker_id,
                                job_id=job_id,
                                lease_context=context,
                                lease_token=lease_token,
                            )
                        except Exception as report_error:
                            logger.debug(
                                "Lease renewal diagnostic report failed for %s (error_type=%s)",
                                job_id,
                                _safe_worker_error_type(report_error),
                            )

        thread = threading.Thread(target=renew_until_done, daemon=True, name=f"job-lease-{job_id}")
        thread.start()
        return stop_event, thread

    @staticmethod
    def _stop_lease_renewal(renewal) -> None:
        if not renewal:
            return
        stop_event, thread = renewal
        stop_event.set()
        thread.join(timeout=1)

    def _execute_manual_backup_write(self, job: Dict[str, Any]) -> WorkerJobExecutionResult:
        """Write one manual export snapshot with trusted target storage.

        The staged export and the transient per-lease runtime environment
        travel from the Control Plane's signed export response inside this
        call and nowhere else: neither the bytes, the resolved secrets nor
        any Restic diagnostic ever enter the result summary, the job logs or
        an exception. The terminal report is a static summary (the snapshot
        ID is only reported after Restic itself confirmed it), and a failure
        is a single attempt with no retry and no partial publication. A
        missing or invalid environment header is the missing-staged-data
        failure: the worker tries exactly once and never publishes.
        """
        job_id = job.get("id")
        try:
            contents, environment = self.control_plane_client.fetch_manual_backup_export(
                self.config.worker_id, job_id, job.get("lease_token")
            )
        except Exception:
            logger.info("Manual backup write failed for job %s (export unavailable)", job_id)
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "failed"},
                log_lines=["manual backup export unavailable"],
            )
        try:
            snapshot_id = write_manual_snapshot(contents, environment)
        except Exception:
            logger.info("Manual backup write failed for job %s (%s)", job_id, "snapshot not confirmed")
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "failed"},
                log_lines=["manual backup snapshot write failed"],
            )
        logger.info("Manual backup snapshot written for job %s", job_id)
        return WorkerJobExecutionResult(
            status=JobStatus.SUCCEEDED,
            result_summary={"snapshot_id": snapshot_id, "state": "succeeded"},
            log_lines=["manual backup snapshot written"],
        )

    def _execute_manual_backup_version_dump(self, job: Dict[str, Any]) -> WorkerJobExecutionResult:
        """Dump one confirmed manual version and hand its exact bytes over.

        The leased claim supplies the confirmed snapshot ID and the transient
        per-lease environment through the same signed header channel as the
        manual write export. The bytes travel only through the signed result
        upload into the Control Plane's volatile download lane: never into
        the result summary, the logs, a payload or any file. A failure is a
        single static attempt with no retry and no publication."""
        job_id = job.get("id")
        lease_token = job.get("lease_token")
        try:
            snapshot_id, environment = manual_version_dump_claim(
                self.control_plane_client, self.config.worker_id, job_id, lease_token
            )
        except Exception:
            logger.info("Manual backup version download unavailable for job %s", job_id)
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "failed"},
                log_lines=["manual backup version download unavailable"],
            )
        try:
            contents = manual_dump_bytes(snapshot_id, environment)
        except Exception:
            logger.info("Manual backup version dump failed for job %s (dump failed)", job_id)
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "failed"},
                log_lines=["manual backup version dump failed"],
            )
        try:
            manual_version_result_post(
                self.control_plane_client, self.config.worker_id, job_id, lease_token, contents
            )
        except Exception:
            logger.info("Manual backup version result unavailable for job %s", job_id)
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "failed"},
                log_lines=["manual backup version result unavailable"],
            )
        logger.info("Manual backup version dump transferred for job %s", job_id)
        return WorkerJobExecutionResult(
            status=JobStatus.SUCCEEDED,
            result_summary={"state": "succeeded"},
            log_lines=["manual backup version dump transferred"],
        )

    def _execute_manual_backup_version_retention(self, job: Dict[str, Any]) -> WorkerJobExecutionResult:
        """Apply one explicitly dispatched manual retention policy.

        The forget/prune arguments were validated Control Plane-side and are
        revalidated here before any Restic run; the per-lease environment is
        the only credential carrier and is never logged or reported. A failed
        run is a single static attempt; snapshots not addressed by the policy
        are never touched."""
        job_id = job.get("id")
        payload = job.get("payload") if isinstance(job.get("payload"), dict) else {}
        try:
            environment = manual_retention_environment(
                self.control_plane_client, self.config.worker_id, job_id, job.get("lease_token")
            )
        except Exception:
            logger.info("Manual backup retention unavailable for job %s", job_id)
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "failed"},
                log_lines=["manual backup retention unavailable"],
            )
        try:
            run_manual_retention(payload.get("forget_args"), environment)
        except Exception:
            logger.info("Manual backup retention failed for job %s (forget failed)", job_id)
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"state": "failed"},
                log_lines=["manual backup retention failed"],
            )
        logger.info("Manual backup retention applied for job %s", job_id)
        return WorkerJobExecutionResult(
            status=JobStatus.SUCCEEDED,
            result_summary={"state": "succeeded"},
            log_lines=["manual backup retention applied"],
        )

    def _fetch_jobs(self, worker_id: str, interactive: bool) -> List[Dict[str, Any]]:
        if interactive:
            fetch_interactive = self._optional_method(self.control_plane_client, "fetch_interactive_jobs")
            if fetch_interactive:
                try:
                    return fetch_interactive(worker_id)
                except (AttributeError, NotImplementedError):
                    logger.debug("Interactive job lane unavailable; using durable polling")
        return self.control_plane_client.fetch_jobs(worker_id)

    def _process_jobs(self, worker_id: str, jobs: List[Dict[str, Any]]):
        results = []
        for job in jobs or []:
            self._persist_recovery_record(worker_id, job)
            lease_diagnostics = _LeaseDiagnosticState(worker_id, job)
            renewal = self._start_lease_renewal(worker_id, job, lease_diagnostics)
            progress_reporter = _JobProgressReporter(
                self.control_plane_client,
                worker_id,
                job,
                lease_diagnostics=lease_diagnostics,
                spool_directory=self.progress_spool_directory,
            )
            self._progress_reporters[job.get("id")] = progress_reporter
            progress_reporter.start()
            try:
                execution = self.execute_job(job, progress_reporter=progress_reporter)
            finally:
                progress_reporter.finish()
                self._stop_lease_renewal(renewal)
            try:
                result_summary = dict(execution.result_summary) if isinstance(execution.result_summary, dict) else {}
                lease_context = lease_diagnostics.snapshot()
                if lease_context:
                    result_summary["lease_context"] = lease_context
                self._defer_terminal_report(worker_id, job, execution, result_summary, None)
                if progress_reporter._outbox:
                    raise ConnectionError("progress delivery pending")
                updated = self.control_plane_client.update_job_status(
                    worker_id=worker_id,
                    job_id=job["id"],
                    status=execution.status,
                    result_summary=result_summary,
                    log_lines=execution.log_lines,
                    lease_token=job.get("lease_token"),
                    **({"log_timestamps": execution.log_timestamps} if any(execution.log_timestamps) else {}),
                )
            except Exception as exc:
                if execution.status == JobStatus.CANCELED and isinstance(exc, ValueError) and "canceled" in str(exc).lower():
                    self._ack_terminal_report(job.get("id"))
                    self._clear_recovery_record(job.get("id"))
                    updated = job
                elif self._is_definitive_control_plane_rejection(exc):
                    self._ack_terminal_report(job.get("id"))
                    self._clear_recovery_record(job.get("id"))
                    raise
                elif self._defer_terminal_report(worker_id, job, execution, result_summary, exc):
                    # The runtime finished and the result is captured: the worker is
                    # free for new work while the report is retried from the loop.
                    self._clear_recovery_record(job.get("id"))
                    updated = {**job, "status": execution.status}
                else:
                    raise
            else:
                self._ack_terminal_report(job.get("id"))
                self._clear_recovery_record(job.get("id"))
            results.append(updated)
        return results

    def execute_offline_backup(
        self, payload: Dict[str, Any], entry_or_schedule_key: Any, schedule_key: Optional[str] = None,
    ) -> WorkerJobExecutionResult:
        """Run one scheduled backup offline through the normal job execution path.

        The control plane cannot dispatch or cancel what it cannot see, so the
        remote cancellation probe is bypassed: cancellation of offline jobs is
        not a supported contract.
        """
        effective_key = schedule_key if schedule_key is not None else entry_or_schedule_key
        job_id = "offline-" + hashlib.sha256(str(effective_key).encode()).hexdigest()[:16]
        job = {"id": job_id, "command": "backup.run", "payload": payload}
        return self.execute_job(job, cancel_check=lambda: False)

    def poll_local_schedule(self, worker_id: Optional[str]) -> Dict[str, Any]:
        """Refresh, replay and evaluate the durable local schedule once."""
        if self.local_schedule is None:
            return {"configured": False, "schedule": "not_configured", "replayed": 0, "executed": 0}
        try:
            return self.local_schedule.poll(worker_id)
        except Exception as exc:
            logger.warning(
                "Local schedule lane failed (error_type=%s)",
                _safe_worker_error_type(exc),
            )
            return {"configured": True, "error": True}

    def sync_inventory(self):
        worker_id = self.ensure_registered()
        inventory = self.runtime.collect_inventory()
        return self.control_plane_client.sync_inventory(worker_id, inventory)

    def poll_once(self, interactive: bool = False):
        worker_id = self.ensure_registered()
        self.flush_pending_progress(worker_id)
        self.flush_pending_terminal_reports(worker_id)
        jobs = self._fetch_jobs(worker_id, interactive=interactive)
        if interactive:
            jobs = sorted(jobs or [], key=lambda item: item.get("command") not in self.INTERACTIVE_COMMANDS)
        return self._process_jobs(worker_id, jobs)

    def poll_interactive_once(self):
        """Use the optional fast lane and fall back to the durable job fetch once."""
        return self.poll_once(interactive=True)

    def execute_job(
        self,
        job: Dict[str, Any],
        cancel_check: Callable[[], bool] | None = None,
        progress_reporter: _JobProgressReporter | None = None,
    ) -> WorkerJobExecutionResult:
        command = job.get("command")
        payload = job.get("payload") or {}
        if isinstance(payload, dict) and job.get("id") is not None:
            payload = {**payload, "_job_id": job["id"]}
        logger.info("Executing worker job %s (%s)", job.get("id"), self._safe_job_text(payload, command))

        cancel_check = cancel_check or self._cancellation_check(job)
        if JobStatus.normalize(str(job.get("status") or "")) == JobStatus.CANCELED:
            return WorkerJobExecutionResult(
                status=JobStatus.CANCELED,
                result_summary={"error": "job canceled before execution"},
                log_lines=["Job canceled before execution"],
            )

        try:
            if command == MANUAL_BACKUP_WRITE_COMMAND:
                # Manual export writes are handled early: a bounded, static
                # outcome flow that never shares the generic command processing.
                return self._execute_manual_backup_write(job)

            if command == MANUAL_BACKUP_VERSION_DUMP_COMMAND:
                # Manual version downloads are handled early: a bounded, static
                # outcome flow whose bytes never enter results, logs or payloads.
                return self._execute_manual_backup_version_dump(job)

            if command == MANUAL_BACKUP_VERSION_RETENTION_COMMAND:
                # Explicitly dispatched manual retention; static outcome only.
                return self._execute_manual_backup_version_retention(job)

            if command == "inventory.refresh":
                inventory = self.runtime.collect_inventory()
                self.control_plane_client.sync_inventory(self.config.worker_id, inventory)
                return WorkerJobExecutionResult(
                    status=JobStatus.SUCCEEDED,
                    result_summary={"docker_available": inventory.get("docker_available", False)},
                    log_lines=["Inventory synchronized"],
                )

            if command == "worker.self_check":
                summary = self.runtime.self_check()
                return WorkerJobExecutionResult(
                    status=JobStatus.SUCCEEDED,
                    result_summary=summary,
                    log_lines=["Self check completed"],
                )

            if command == "containers.stop":
                summary = self.runtime.stop_containers(payload.get("container_ids") or [])
                return WorkerJobExecutionResult(
                    status=JobStatus.SUCCEEDED if not summary["errors"] else JobStatus.FAILED,
                    result_summary=summary,
                    log_lines=["Stop containers executed"],
                )

            if command == "containers.start":
                summary = self.runtime.start_containers(payload.get("container_ids") or [])
                return WorkerJobExecutionResult(
                    status=JobStatus.SUCCEEDED if not summary["errors"] else JobStatus.FAILED,
                    result_summary=summary,
                    log_lines=["Start containers executed"],
                )

            if command == "containers.restart":
                summary = self.runtime.restart_containers(payload.get("container_ids") or [])
                return WorkerJobExecutionResult(
                    status=JobStatus.SUCCEEDED if not summary["errors"] else JobStatus.FAILED,
                    result_summary=summary,
                    log_lines=["Restart containers executed"],
                )

            if command == "backup.run":
                if self._storage_repository_unconfigured(payload):
                    error = self.UNCONFIGURED_RESTIC_REPOSITORY_ERROR
                    context_line = self._storage_context_log_line(payload)
                    return WorkerJobExecutionResult(
                        status=JobStatus.FAILED,
                        result_summary={
                            "target_id": payload.get("target_id"),
                            "compose_project": payload.get("compose_project"),
                            "storage_context": self._storage_context(payload),
                            "error": error,
                        },
                        log_lines=([context_line] if context_line else []) + [error],
                    )
                image = payload.get("image") or self.config.backup_runtime_image
                summary = self._invoke_runtime(
                    self.runtime.run_runtime_job,
                    image,
                    payload,
                    cancel_check,
                    progress_reporter.callback if progress_reporter else None,
                )
                result_summary = {
                    "status_code": summary.get("status_code"),
                    "target_id": payload.get("target_id"),
                    "compose_project": payload.get("compose_project"),
                }
                storage_context = self._storage_context(payload)
                if storage_context:
                    result_summary["storage_context"] = storage_context
                if progress_reporter and progress_reporter.latest_progress:
                    result_summary["progress"] = dict(progress_reporter.latest_progress)
                size_metrics: Dict[str, int] = {}
                if str(payload.get("backup_strategy") or "").strip().lower() == "restic":
                    size_metrics = _restic_backup_size_metrics(summary.get("logs"))
                    if progress_reporter is not None:
                        size_metrics.update(progress_reporter.latest_backup_size_metrics)
                if size_metrics:
                    result_summary.update(size_metrics)
                stop_error = self._runtime_stop_error(payload, summary)
                if stop_error:
                    result_summary["error"] = stop_error
                log_lines = self._bounded_log_lines(payload, summary.get("logs"), summary.get("stderr"), stop_error)
                context_line = self._storage_context_log_line(payload)
                if context_line:
                    log_lines = [context_line] + log_lines
                log_timestamps = self._aligned_runtime_log_timestamps(
                    payload,
                    summary,
                    log_lines,
                    prefix_count=1 if context_line else 0,
                    has_additional_output=bool(summary.get("stderr")) or bool(stop_error),
                )
                return WorkerJobExecutionResult(
                    status=self._runtime_status(summary),
                    result_summary=result_summary,
                    log_lines=log_lines,
                    log_timestamps=log_timestamps,
                )

            if command == "snapshots.list":
                return self._execute_snapshot_metadata(command, payload, cancel_check, progress_reporter)

            if command in ("snapshot.ls", "snapshot.search", "snapshot.find"):
                return self._execute_snapshot_metadata(command, payload, cancel_check, progress_reporter)

            if command == "snapshot.about":
                return self._execute_snapshot_about(payload, cancel_check, progress_reporter)

            if command == "snapshot.dump":
                image = payload.get("image") or self.config.backup_runtime_image
                summary = self._invoke_runtime(self.runtime.run_runtime_job_binary, image, payload, cancel_check)
                stdout_bytes = summary.get("stdout_bytes", b"")
                b64_content = base64.b64encode(stdout_bytes).decode("ascii") if stdout_bytes else ""
                return WorkerJobExecutionResult(
                    status=self._runtime_status(summary),
                    result_summary={
                        "status_code": summary.get("status_code"),
                        "target_id": payload.get("target_id"),
                        "b64_content": b64_content,
                        "stderr": self._safe_job_text(payload, summary.get("stderr", "")),
                    },
                    log_lines=self._bounded_log_lines(payload, summary.get("stderr")),
                )

            if command == "stats.get":
                image = payload.get("image") or self.config.backup_runtime_image
                summary = self._invoke_runtime(
                    self.runtime.get_restic_stats,
                    image,
                    payload,
                    cancel_check,
                    progress_reporter.callback if progress_reporter else None,
                )
                log_lines = self._bounded_log_lines(payload, summary.get("logs"), summary.get("stderr"))
                log_timestamps = self._aligned_runtime_log_timestamps(
                    payload,
                    summary,
                    log_lines,
                    has_additional_output=bool(summary.get("stderr")),
                )
                return WorkerJobExecutionResult(
                    status=self._runtime_status(summary),
                    result_summary={
                        "status_code": summary.get("status_code"),
                        "target_id": payload.get("target_id"),
                        "stats": summary.get("stats", {}),
                        "stats_by_mode": summary.get("stats_by_mode", {}),
                    },
                    log_lines=log_lines,
                    log_timestamps=log_timestamps,
                )

            if command == "storage.about":
                return self._execute_storage_about(payload, cancel_check)

            if command == "retention.run":
                image = payload.get("image") or self.config.backup_runtime_image
                summary = self._invoke_runtime(
                    self.runtime.run_runtime_job,
                    image,
                    payload,
                    cancel_check,
                    progress_reporter.callback if progress_reporter else None,
                )
                retention_summary = {
                    "status_code": summary.get("status_code"),
                    "target_id": payload.get("target_id"),
                    "retention_command": payload.get("command"),
                }
                stop_error = self._runtime_stop_error(payload, summary)
                if stop_error:
                    retention_summary["error"] = stop_error
                log_lines = self._bounded_log_lines(payload, summary.get("logs"), summary.get("stderr"), stop_error)
                log_timestamps = self._aligned_runtime_log_timestamps(
                    payload,
                    summary,
                    log_lines,
                    has_additional_output=bool(summary.get("stderr")) or bool(stop_error),
                )
                return WorkerJobExecutionResult(
                    status=self._runtime_status(summary),
                    result_summary=retention_summary,
                    log_lines=log_lines,
                    log_timestamps=log_timestamps,
                )

            if command in ("restore.dry_run", "restore.run"):
                image = payload.get("image") or self.config.backup_runtime_image
                payload = {**payload, "_restore_result_transport": True}
                summary = self._invoke_runtime(
                    self.runtime.run_runtime_job,
                    image,
                    payload,
                    cancel_check,
                    progress_reporter.callback if progress_reporter else None,
                )
                status = self._runtime_status(summary)
                safe_error = self._safe_job_text(payload, summary.get("error", ""))
                safe_stderr = self._safe_job_text(payload, summary.get("stderr", ""))
                ownership = summary.get("restore_ownership")
                if ownership is not None and (not isinstance(ownership, dict) or ownership.get("status") not in {"succeeded", "failed", "blocked"}):
                    ownership = {"schema_version": 1, "status": "failed", "category": "result_unavailable", "error": "restore result is malformed", "partial": True, "destructive_state": "unknown"}
                if isinstance(ownership, dict):
                    status = JobStatus.FAILED if ownership.get("status") != "succeeded" else status
                    safe_error = safe_error or self._safe_job_text(payload, ownership.get("error", ""))
                restore_summary = {
                    "status_code": summary.get("status_code"),
                    "target_id": payload.get("target_id"),
                    "dry_run": command == "restore.dry_run",
                }
                if isinstance(ownership, dict):
                    restore_summary["restore_ownership"] = ownership
                if safe_error:
                    restore_summary["error"] = safe_error
                if safe_stderr:
                    restore_summary["stderr"] = safe_stderr
                log_lines = self._bounded_log_lines(
                    payload,
                    summary.get("logs"),
                    summary.get("stderr"),
                    summary.get("error"),
                )
                if not log_lines:
                    log_lines = [
                        "Restore runtime failed without logs."
                        if status == JobStatus.FAILED
                        else "Restore runtime completed without logs."
                    ]
                log_timestamps = self._aligned_runtime_log_timestamps(
                    payload,
                    summary,
                    log_lines,
                    has_additional_output=bool(summary.get("stderr")) or bool(summary.get("error")),
                )
                return WorkerJobExecutionResult(
                    status=status,
                    result_summary=restore_summary,
                    log_lines=log_lines,
                    log_timestamps=log_timestamps,
                )

            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"error": f"unsupported command: {command}"},
                log_lines=[f"Unsupported command: {command}"],
            )
        except Exception as exc:
            logger.exception("Worker job failed")
            error = self._safe_job_text(payload, exc)
            return WorkerJobExecutionResult(
                status=JobStatus.FAILED,
                result_summary={"error": error, "command": command},
                log_lines=[error][: self.MAX_LOG_LINES],
            )
        finally:
            close_probe = getattr(cancel_check, "close", None)
            if callable(close_probe):
                close_probe()
