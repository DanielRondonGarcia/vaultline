"""Authorized manual backup downloads, history and retention (T5, S3/S4/S5/S6).

This trusted application service owns four focused surfaces for manual
backup targets and is independent of HTTP:

- ``list_versions``: the confirmed-only, target-scoped, newest-first history
  authorized through the T7 view gate (``view_target``). Disabled targets
  stay readable for their members and administrators.
- ``submission_status``: one bounded, projection-only metadata read for the
  newest visible manual write attempt on a target (own attempts for members,
  any attempt for administrators, same T7 gate), judged by the confirmed
  version record and never by the job outcome, with the fixed static
  vocabulary ``pending``/``running``/``confirmed``/``failed``/``unconfirmed``
  (T4, S3).
- ``download``: dispatches one durable, payload-free
  ``manual_backup.version_dump`` job and waits, bounded, for the exact bytes
  the assigned worker reports back over the signed worker routes. The bytes
  live only in the process-local volatile :class:`ManualBackupDumpLane` and
  are discarded exactly when the waiting download takes them (lazy TTL expiry
  otherwise). The version must be confirmed and belong to the exact target,
  and the target's repository fingerprint must still match the confirmed
  record (revalidated through T7); any change fails closed with
  :class:`ManualBackupDownloadStorageChanged` before anything is dispatched.
- ``accept_dump_result`` / ``claim_dump``: the leased, worker-side gates for
  the signed dump claim (snapshot ID plus T7-resolved environment) and the
  raw result upload. All denials are uniform misses; results are bounded by
  the shared manual export ceiling and one live entry per job.
- ``dispatch_retention`` and ``resolve_retention_environment``: the
  explicitly dispatched, admin-gated manual retention path. A target needs a
  configured retention policy; nothing auto-enables retention and snapshots
  not addressed by the policy stay unchanged (``restic forget`` semantics
  over a repository exclusive to this target). Known confirmed versions
  participate in the fail-closed storage binding: any fingerprint mismatch
  against the verified current identity — and any confirmed version that
  appears meanwhile — refuses dispatch and the live claim, so retention can
  never act on a repository the target's own history does not vouch for.

Hard limits the Control Plane relies on:

- The volatile download lane is process-local state with a bounded entry
  count and age. It is suitable only for a single Control Plane instance:
  the worker reports to the instance that dispatched the job, so no staged
  bytes are ever durable anywhere.
- Version metadata is the only durable manual state; export bytes,
  credentials and job payloads never enter the version records, the job
  payloads, the static terminal summaries (``{"state": ...}``), or logs.
- The terminal report for a dump job carries no content fields at all:
  ``b64_content`` never reaches any Control Plane-persisted record.
"""

import hmac
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from uuid import uuid4

from src.control_plane.application.ports.manual_backup_versions import (
    ManualBackupVersionRepository,
)
from src.control_plane.application.ports.ports import (
    JobRepository,
    MANUAL_BACKUP_RETENTION_COMMAND,
    RetentionPolicyRepository,
)
from src.control_plane.auth import ROLE_ADMIN
from src.control_plane.domain.models import JobRecord, JobStatus
from src.control_plane.domain.manual_backup_versions import ManualBackupVersionRecord
from src.restic_retention import build_restic_forget_command
from src.manual_backup_limits import MANUAL_BACKUP_WRITE_COMMAND, MAX_MANUAL_BACKUP_BYTES

from src.control_plane.application.services.manual_backup_targets import (
    MANUAL_TARGET_LIFECYCLE_LOCK,
    ManualBackupTargetService,
)

#: Durable manual commands: the scoped dump behind authorized downloads and
#: the explicitly dispatched manual retention application. The worker module
#: mirrors these values (a test pins the equality so they cannot drift).
MANUAL_BACKUP_VERSION_DUMP_COMMAND = "manual_backup.version_dump"
#: Shared with the job repositories through ``ports`` so the guarded delete
#: can answer its bounded retention-reference query without importing this
#: service module.
MANUAL_BACKUP_VERSION_RETENTION_COMMAND = MANUAL_BACKUP_RETENTION_COMMAND

#: Safe fixed job labels, shared with the manual submission write job.
MANUAL_BACKUP_JOB_REQUESTED_BY = "manual_backups"
MANUAL_BACKUP_JOB_TRIGGER = "manual_backups"

#: Bounded wait for one dump's bytes; the download lane is volatile, so a
#: timed-out attempt leaves only the durable metadata job state behind.
MANUAL_DOWNLOAD_WAIT_SECONDS = 120.0
MANUAL_DOWNLOAD_POLL_SECONDS = 0.05
MANUAL_DOWNLOAD_SLOTS = 2
#: At most two accepted results waiting for their downloads, each bounded by
#: the shared manual export ceiling, expiring lazily after ten minutes.
MANUAL_DOWNLOAD_LANE_CAPACITY = 2
MANUAL_DOWNLOAD_LANE_TTL_SECONDS = 600.0

#: Static submission-status vocabulary for the bounded projection endpoint
#: (T4). Exactly these tokens (or ``null`` for no visible attempt) ever
#: leave it; no job identifier, filename, snapshot or attempt detail does.
MANUAL_SUBMISSION_STATUS_PENDING = "pending"
MANUAL_SUBMISSION_STATUS_RUNNING = "running"
MANUAL_SUBMISSION_STATUS_CONFIRMED = "confirmed"
MANUAL_SUBMISSION_STATUS_FAILED = "failed"
MANUAL_SUBMISSION_STATUS_UNCONFIRMED = "unconfirmed"
#: Distinct from the uniform miss: an authorized target with no visible
#: attempt answers the 200 ``{"status": null}`` projection, never a 404.
MANUAL_SUBMISSION_STATUS_NONE = ""


class ManualBackupDownloadError(Exception):
    """Base type for manual backup download coordination outcomes."""


class ManualBackupDownloadMiss(ManualBackupDownloadError):
    """Uniform miss: unauthorized, absent target or unknown/unconfirmed version."""


class ManualBackupDownloadStorageChanged(ManualBackupDownloadError):
    """The target's repository identity changed since the version was confirmed."""


class ManualBackupDownloadCapacity(ManualBackupDownloadError):
    """The bounded download lane or slot capacity is exhausted."""


class ManualBackupDownloadInvalidResult(ManualBackupDownloadError):
    """The worker result is not bounded bytes acceptable to the lane."""


class ManualBackupDownloadUnavailable(ManualBackupDownloadError):
    """A bounded wait outcome: the dump failed, was not answered in time, or
    the retention target/store cannot be acted upon."""


class ManualBackupRetentionAccessDenied(ManualBackupDownloadError):
    """Manual retention dispatch is restricted to administrators."""


class ManualBackupRetentionMissingPolicy(ManualBackupDownloadError):
    """The target has no retention policy configured; nothing is dispatched."""


class ManualBackupDumpLane:
    """Bounded volatile lane for one dump's bytes, keyed by job ID.

    Nothing here touches durable state: an entry is consumed exactly once by
    its waiting download (``take``) or expires lazily. A duplicate offer for
    a live entry is refused. Only suitable for a single Control Plane
    instance (the assigned worker reports bytes to the dispatching instance).
    """

    def __init__(self, *, byte_limit: int = MAX_MANUAL_BACKUP_BYTES, capacity: int = MANUAL_DOWNLOAD_LANE_CAPACITY, ttl_seconds: float = MANUAL_DOWNLOAD_LANE_TTL_SECONDS):
        if not isinstance(capacity, int) or capacity < 1:
            raise ValueError("capacity must be a positive integer")
        if not isinstance(ttl_seconds, (int, float)) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if not isinstance(byte_limit, int) or byte_limit <= 0:
            raise ValueError("byte_limit must be positive")
        self.byte_limit = byte_limit
        self.capacity = capacity
        self.ttl_seconds = float(ttl_seconds)
        self._entries: Dict[str, Tuple[float, bytes]] = {}
        self._lock = threading.Lock()

    def offer(self, job_id: str, contents: bytes) -> bool:
        if not isinstance(job_id, str) or not job_id or not isinstance(contents, bytes):
            return False
        if len(contents) > self.byte_limit:
            return False
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            if job_id in self._entries or len(self._entries) >= self.capacity:
                return False
            self._entries[job_id] = (now + self.ttl_seconds, contents)
            return True

    def take(self, job_id: str) -> Optional[bytes]:
        if not isinstance(job_id, str) or not job_id:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._entries.pop(job_id, None)
        if entry is None:
            return None
        expires_at, contents = entry
        if expires_at <= now:
            return None
        return contents

    def discard(self, job_id: str) -> None:
        """Remove a stale or unconsumed entry; a volatile cleanup only."""
        if not isinstance(job_id, str) or not job_id:
            return
        with self._lock:
            self._entries.pop(job_id, None)

    def _evict_expired_locked(self, now: float) -> None:
        for key in [
            key for key, (expires_at, _) in self._entries.items() if expires_at <= now
        ]:
            del self._entries[key]


class ManualBackupDownloadService:
    """Trusted coordinator for manual backup history, downloads and retention."""

    def __init__(
        self,
        *,
        targets: ManualBackupTargetService,
        versions: ManualBackupVersionRepository,
        jobs: JobRepository,
        retention_policies: RetentionPolicyRepository,
        repository_fingerprint: Callable[[Any], Optional[str]],
        version_environment: Callable[[str], Optional[Dict[str, str]]],
        target_environment: Callable[[Any], Optional[Dict[str, str]]],
        clock: Callable[[], datetime],
        wait_seconds: float = MANUAL_DOWNLOAD_WAIT_SECONDS,
        poll_seconds: float = MANUAL_DOWNLOAD_POLL_SECONDS,
        download_slots: int = MANUAL_DOWNLOAD_SLOTS,
        lane_capacity: int = MANUAL_DOWNLOAD_LANE_CAPACITY,
        lane_ttl_seconds: float = MANUAL_DOWNLOAD_LANE_TTL_SECONDS,
    ):
        self.targets = targets
        self.versions = versions
        self.jobs = jobs
        self.retention_policies = retention_policies
        self.repository_fingerprint = repository_fingerprint
        self.version_environment = version_environment
        self.target_environment = target_environment
        self.clock = clock
        if not isinstance(wait_seconds, (int, float)) or wait_seconds <= 0:
            raise ValueError("wait_seconds must be positive")
        self.wait_seconds = float(wait_seconds)
        self.poll_seconds = max(float(poll_seconds), 0.01)
        self.lane = ManualBackupDumpLane(
            capacity=lane_capacity, ttl_seconds=lane_ttl_seconds
        )
        self._slots = threading.Semaphore(download_slots)

    # ---- history (S3) ---------------------------------------------------------

    def list_versions(self, username: str, role: str, target_id: str) -> Optional[List[Dict[str, Any]]]:
        """Confirmed-only history for a T7-readable target; uniform miss otherwise."""
        view = self._view(username, role, target_id)
        if view is None:
            return None
        records = self.versions.list_confirmed(view.id)
        return [self._version_view(record) for record in records]

    def get_version(self, username: str, role: str, target_id: str, job_id: str) -> Optional[Dict[str, Any]]:
        """Return one confirmed version's metadata, scoped to a readable target."""
        view = self._view(username, role, target_id)
        if view is None:
            return None
        record = self.versions.get_confirmed(view.id, job_id)
        if record is None:
            return None
        return {**self._version_view(record), "snapshot_id": record.snapshot_id}

    @staticmethod
    def _version_view(record: ManualBackupVersionRecord) -> Dict[str, Any]:
        """Expose only the eight-character Restic prefix in shared version metadata."""
        return {
            "job_id": record.job_id,
            "filename": record.filename,
            "snapshot_short_id": record.snapshot_id[:8],
            "uploader": record.uploader_username,
            "submitted_at": record.submitted_at,
            "confirmed_at": record.confirmed_at,
            "change_ticket": record.change_ticket,
            "note": record.note,
        }

    # ---- newest submission status (T4, S3) -------------------------------------

    def submission_status(self, username: str, role: str, target_id: str) -> Optional[str]:
        """One static token for the newest visible manual write attempt.

        The read is the same T7 view gate and uniform miss as the history:
        only a target-readable state answers, so a nonmember, an absent
        target or a malformed identity is the same ``None``. An authorized
        target with no attempt in scope is instead the
        :data:`MANUAL_SUBMISSION_STATUS_NONE` outcome — the HTTP boundary
        serves it as ``200 {"status": null}``. The newest
        submission metadata on the target wins — for administrators across
        every uploader, for any other authorized member only their own
        attempts, so other submissions are never exposed — through a
        bounded, projection-only repository read carrying nothing beyond the
        associated job identifier and confirmed-ness.

        The outcome is judged by the confirmed version record, never by the
        job outcome: a succeeded ``manual_backup.write`` job whose submission
        was never confirmed stays ``unconfirmed``. A missing or incompatible
        associated job fails safely to ``unconfirmed`` and never to
        "confirmed"; a read failure of the projections themselves propagates
        for the HTTP boundary's static 500 instead of guessing.
        """
        view = self._view(username, role, target_id)
        if view is None:
            return None
        head = self.versions.latest_submission(
            view.id, None if role == ROLE_ADMIN else username
        )
        if head is None:
            return MANUAL_SUBMISSION_STATUS_NONE
        if head.is_confirmed:
            return MANUAL_SUBMISSION_STATUS_CONFIRMED
        try:
            job = self.jobs.get(head.job_id)
        except Exception:
            job = None
        if job is None or job.command != MANUAL_BACKUP_WRITE_COMMAND:
            return MANUAL_SUBMISSION_STATUS_UNCONFIRMED
        status = JobStatus.normalize(job.status) if isinstance(job.status, str) else None
        if status == JobStatus.PENDING:
            return MANUAL_SUBMISSION_STATUS_PENDING
        if status == JobStatus.IN_PROGRESS:
            return MANUAL_SUBMISSION_STATUS_RUNNING
        if status in (JobStatus.FAILED, JobStatus.CANCELED):
            return MANUAL_SUBMISSION_STATUS_FAILED
        return MANUAL_SUBMISSION_STATUS_UNCONFIRMED

    # ---- authorized download (S3/S4/S5) ---------------------------------------

    def download(self, username: str, role: str, target_id: str, job_id: str) -> Tuple[bytes, str]:
        """Authorize, dispatch one dump job and await its exact volatile bytes.

        Failures before dispatch are the uniform
        :class:`ManualBackupDownloadMiss` or the fail-closed storage-changed
        outcome; failures during the bounded wait are the static
        :class:`ManualBackupDownloadUnavailable`. The returned bytes leave the
        lane immediately and are never persisted anywhere.
        """
        view = self._view(username, role, target_id)
        if view is None:
            raise ManualBackupDownloadMiss()
        record = self.versions.get_confirmed(view.id, job_id) if _is_text(job_id) else None
        if record is None:
            raise ManualBackupDownloadMiss()
        fingerprint = self._safe_fingerprint(view)
        if fingerprint is None or not hmac.compare_digest(
            str(record.repository_fingerprint), fingerprint
        ):
            raise ManualBackupDownloadStorageChanged()
        if not self._slots.acquire(blocking=False):
            raise ManualBackupDownloadCapacity()
        try:
            job = self._dispatch_dump_job(view.worker_id, record.job_id)
            try:
                return self._await_dump_bytes(job.id, record.filename), record.filename
            finally:
                self.lane.discard(job.id)
        finally:
            self._slots.release()

    def _dispatch_dump_job(self, worker_id: str, confirmed_job_id: str) -> JobRecord:
        """One durable, worker-bound dump job per download.

        The payload is the opaque version identifier only: the confirmed job
        ID that produced the snapshot. Contents, credentials and any target
        metadata never enter the durable payload."""
        job = JobRecord(
            id=str(uuid4()),
            worker_id=worker_id,
            command=MANUAL_BACKUP_VERSION_DUMP_COMMAND,
            payload={"version_job_id": confirmed_job_id},
            requested_by=MANUAL_BACKUP_JOB_REQUESTED_BY,
            target_id=None,
            trigger=MANUAL_BACKUP_JOB_TRIGGER,
        )
        self.jobs.save(job)
        return job

    def _await_dump_bytes(self, job_id: str, filename: str) -> bytes:
        """Bounded wait for the lane entry; terminal state fails fast.

        The lane take runs before every status read so a result accepted
        while the terminal report lands can never be mistaken for a failed
        download: the bytes leave the lane before the wait concludes.
        """
        deadline = time.monotonic() + self.wait_seconds
        while True:
            contents = self.lane.take(job_id)
            if contents is not None:
                return contents
            stored = None
            try:
                stored = self.jobs.get(job_id)
            except Exception:
                stored = None
            status = JobStatus.normalize(stored.status) if stored is not None else None
            if stored is not None and status in (JobStatus.FAILED, JobStatus.CANCELED, JobStatus.UNCONFIRMED):
                raise ManualBackupDownloadUnavailable()
            if stored is not None and status == JobStatus.SUCCEEDED:
                contents = self.lane.take(job_id)
                if contents is not None:
                    return contents
                raise ManualBackupDownloadUnavailable()
            if time.monotonic() >= deadline:
                raise ManualBackupDownloadUnavailable()
            time.sleep(self.poll_seconds)

    # ---- leased worker gates ---------------------------------------------------

    def claim_dump(self, worker_id: str, job_id: str, lease_token: str) -> Optional[Dict[str, Any]]:
        """Signed dump claim: leased gate, confirmed version, target binding and
        T7 fingerprint revalidation; answers with the confirmed snapshot ID and
        the transient environment for the exact version. Any failure is the
        uniform ``None``."""
        job = self._gate(job_id, worker_id, lease_token, MANUAL_BACKUP_VERSION_DUMP_COMMAND)
        if job is None:
            return None
        confirmed_job_id = self._version_job_id(job)
        if confirmed_job_id is None:
            return None
        record = self.versions.get_submission(confirmed_job_id)
        if record is None or record.is_pending:
            return None
        target = self.targets.manual_targets.get(record.target_id)
        # Disabled targets keep their history readable, so claims remain valid.
        if target is None:
            return None
        if not _same_text(target.worker_id, worker_id):
            return None
        fingerprint = self._safe_fingerprint(target)
        if fingerprint is None or not hmac.compare_digest(
            str(record.repository_fingerprint), fingerprint
        ):
            return None
        return {
            "snapshot_id": record.snapshot_id,
            "environment": self.version_environment(confirmed_job_id),
        }

    def accept_dump_result(self, worker_id: str, job_id: str, lease_token: str, contents: Optional[bytes]) -> bool:
        """Bounded result intake for a live lease; raises typed outcomes."""
        job = self._gate(job_id, worker_id, lease_token, MANUAL_BACKUP_VERSION_DUMP_COMMAND)
        if job is None:
            raise ManualBackupDownloadMiss()
        confirmed_job_id = self._version_job_id(job)
        if confirmed_job_id is None:
            raise ManualBackupDownloadMiss()
        record = self.versions.get_submission(confirmed_job_id)
        if record is None or record.is_pending:
            raise ManualBackupDownloadMiss()
        target = self.targets.manual_targets.get(record.target_id)
        if target is None or not _same_text(target.worker_id, worker_id):
            raise ManualBackupDownloadMiss()
        if not isinstance(contents, bytes) or len(contents) > self.lane.byte_limit:
            raise ManualBackupDownloadInvalidResult()
        if not self.lane.offer(job_id, contents):
            raise ManualBackupDownloadCapacity()
        return True

    def resolve_retention_environment(self, worker_id: str, job_id: str, lease_token: str) -> Optional[Dict[str, str]]:
        """Signed retention gate: the manual target's current T7-revalidated
        environment for a live lease whose storage fingerprint still matches
        the one pinned at dispatch and that every known confirmed version
        vouches for. Uniform ``None`` on any miss — including a changed or
        unresolvable storage binding between dispatch and claim, or a
        meanwhile-confirmed version with a mismatching fingerprint — and only
        enabled targets participate in retention."""
        job = self._gate(job_id, worker_id, lease_token, MANUAL_BACKUP_VERSION_RETENTION_COMMAND)
        if job is None:
            return None
        payload = job.payload if isinstance(job.payload, dict) else {}
        manual_target_id = payload.get("manual_target_id")
        if not _is_text(manual_target_id):
            return None
        target = self.targets.manual_targets.get(manual_target_id)
        if target is None or not target.enabled:
            return None
        if not _same_text(target.worker_id, worker_id):
            return None
        pinned_fingerprint = payload.get("repository_fingerprint")
        if not _is_text(pinned_fingerprint):
            return None
        current_fingerprint = self._safe_fingerprint(target)
        if current_fingerprint is None or not hmac.compare_digest(
            str(pinned_fingerprint), current_fingerprint
        ):
            return None
        # A confirmed version that appeared meanwhile (with any fingerprint
        # mismatching the verified current identity) closes the live claim too.
        if not self._known_versions_match_storage(target.id, current_fingerprint):
            return None
        return self.target_environment(target)

    def _known_versions_match_storage(self, target_id: str, current_fingerprint: str) -> bool:
        """Known confirmed versions all vouch for the verified current storage.

        Only version *metadata* fingerprints are compared (constant-time
        against ``current_fingerprint``): no version content, no snapshot data
        and no export bytes are ever read or exported here. An empty history
        keeps the previous valid behavior. A missing or unreadable fingerprint
        on a confirmed record, or a failing version store read, is the same
        fail-closed outcome — retention never guesses.
        """
        try:
            records = self.versions.list_confirmed(target_id)
        except Exception:
            return False
        for record in records or []:
            stored = getattr(record, "repository_fingerprint", None)
            if not isinstance(stored, str) or not stored:
                return False
            try:
                if not hmac.compare_digest(stored, current_fingerprint):
                    return False
            except (TypeError, ValueError):
                return False
        return True

    # ---- explicit retention (S2, no silent auto-enable) ------------------------

    def dispatch_retention(self, username: str, role: str, target_id: str, requested_by: str = "manual_backups") -> str:
        """Dispatch one manual retention job; admin-only, policy-configured."""
        username, role = self._identity(username, role)
        if role != ROLE_ADMIN:
            raise ManualBackupRetentionAccessDenied()
        if not _is_text(target_id):
            raise ManualBackupDownloadMiss()
        target = self.targets.manual_targets.get(str(target_id).strip())
        if target is None:
            raise ManualBackupDownloadMiss()
        if self.targets.view_target(username, role, target.id) is None:
            raise ManualBackupDownloadMiss()
        policy = (
            self.retention_policies.get(target.retention_policy_id)
            if target.retention_policy_id
            else None
        )
        if policy is None:
            raise ManualBackupRetentionMissingPolicy()
        if not target.enabled:
            raise ManualBackupDownloadUnavailable()
        # From here until the durable save the dispatch runs inside the shared
        # single-deployment MANUAL_TARGET_LIFECYCLE_LOCK: the target-service
        # revalidation through the verified repository fingerprint and the
        # bounded version-history check precede the durable job write inside
        # the same critical section, so a concurrent guarded admin delete can
        # never interleave between revalidation and enqueue — the delete
        # either sees the saved job and refuses, or ran first and the
        # revalidation below fails closed on the removed target. The lock is
        # never held across waiting for worker results: dispatch returns as
        # soon as the job is durably saved.
        with MANUAL_TARGET_LIFECYCLE_LOCK:
            # The dispatch pins the current storage fingerprint: the claim
            # gate revalidates it, so a changed (or unresolvable) storage
            # binding between dispatch and claim always fails closed instead
            # of running retention against an unauthorized repository.
            fingerprint = self._safe_fingerprint(target)
            if fingerprint is None:
                raise ManualBackupDownloadUnavailable()
            # Known confirmed versions must all vouch for the verified current
            # storage fingerprint; any known mismatch fails closed before
            # dispatch.
            if not self._known_versions_match_storage(target.id, fingerprint):
                raise ManualBackupDownloadUnavailable()
            try:
                command_parts = build_restic_forget_command(
                    keep_last=policy.keep_last,
                    keep_hourly=policy.keep_hourly,
                    keep_daily=policy.keep_daily,
                    keep_weekly=policy.keep_weekly,
                    keep_monthly=policy.keep_monthly,
                    keep_yearly=policy.keep_yearly,
                    prune=bool(policy.prune),
                )
            except (TypeError, ValueError):
                raise ManualBackupRetentionMissingPolicy() from None
            job = JobRecord(
                id=str(uuid4()),
                worker_id=target.worker_id,
                command=MANUAL_BACKUP_VERSION_RETENTION_COMMAND,
                payload={
                    "manual_target_id": target.id,
                    "forget_args": command_parts[1:],
                    "repository_fingerprint": fingerprint,
                },
                requested_by=MANUAL_BACKUP_JOB_REQUESTED_BY,
                target_id=None,
                trigger=MANUAL_BACKUP_JOB_TRIGGER,
            )
            self.jobs.save(job)
            return job.id

    # ---- helpers ----------------------------------------------------------------

    def _view(self, username: str, role: str, target_id: str):
        """The T7 read gate; malformed identities are the same miss here."""
        try:
            return self.targets.view_target(username, role, target_id)
        except Exception:
            return None

    def _identity(self, username: str, role: str):
        """Identity-shape validation; anything malformed is admin-denied."""
        if not _is_text(username) or not _is_text(role):
            raise ManualBackupRetentionAccessDenied()
        return username, role

    def _gate(self, job_id: str, worker_id: str, lease_token: str, command: str):
        """Command, live status, owner binding, constant-time token and a
        strictly-future lease deadline under the injected clock."""
        if not _is_text(job_id) or not _is_text(worker_id) or not _is_text(lease_token):
            return None
        try:
            job = self.jobs.get(job_id)
        except Exception:
            return None
        if job is None or job.command != command:
            return None
        status = JobStatus.normalize(job.status) if isinstance(job.status, str) else job.status
        if status != JobStatus.IN_PROGRESS:
            return None
        if not _same_text(job.worker_id, worker_id) or not _same_text(job.owner_worker_id, worker_id):
            return None
        stored, supplied = job.lease_token, lease_token
        if not isinstance(stored, str) or not stored:
            return None
        try:
            if not hmac.compare_digest(stored, supplied):
                return None
        except (TypeError, ValueError):
            return None
        deadline = job.lease_expires_at
        now = self.clock()
        if not isinstance(deadline, datetime) or not isinstance(now, datetime):
            return None
        if deadline.tzinfo is None:
            deadline = deadline.replace(tzinfo=timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        if now >= deadline:
            return None
        return job

    def _safe_fingerprint(self, target) -> Optional[str]:
        try:
            fingerprint = self.repository_fingerprint(target)
        except Exception:
            return None
        if not isinstance(fingerprint, str) or not fingerprint:
            return None
        return fingerprint

    def _version_job_id(self, job: JobRecord) -> Optional[str]:
        """The opaque confirmed-version identifier of a durable manual job."""
        payload = job.payload if isinstance(job.payload, dict) else {}
        value = payload.get("version_job_id") if job.command == MANUAL_BACKUP_VERSION_DUMP_COMMAND else None
        return value if _is_text(value) else None


def build_manual_backup_download_service(
    control_plane_service,
    *,
    targets: ManualBackupTargetService,
    versions: ManualBackupVersionRepository,
    clock: Optional[Callable[[], datetime]] = None,
    wait_seconds: float = MANUAL_DOWNLOAD_WAIT_SECONDS,
    download_slots: int = MANUAL_DOWNLOAD_SLOTS,
    lane_capacity: int = MANUAL_DOWNLOAD_LANE_CAPACITY,
    lane_ttl_seconds: float = MANUAL_DOWNLOAD_LANE_TTL_SECONDS,
) -> ManualBackupDownloadService:
    """Assemble the download service over an application's real collaborators.

    The environment resolvers reuse the exact per-lease channel of the manual
    write flow (T7 revalidation through
    :func:`~src.control_plane.application.services.manual_backup_confirmation.
    resolve_manual_backup_worker_environment`); for confirmed versions the
    same resolution runs at the signed claim and never rests or logs a value.
    Applications or fixtures without real collaborators still construct, but
    every route fails closed (``None`` environments, missing jobs).
    """
    from src.control_plane.application.services.manual_backup_confirmation import (
        resolve_manual_backup_worker_environment,
    )
    from src.control_plane.application.services.manual_backup_transfer_runtime import (
        resolve_manual_backup_repository_identity,
    )

    def target_environment(target) -> Optional[Dict[str, str]]:
        try:
            return resolve_manual_backup_worker_environment(
                control_plane_service, targets, target
            )
        except Exception:
            return None

    def version_environment(job_id: str) -> Optional[Dict[str, str]]:
        try:
            record = versions.get_submission(job_id)
        except Exception:
            return None
        if record is None or record.is_pending:
            return None
        target = targets.manual_targets.get(record.target_id)
        if target is None:
            return None
        return target_environment(target)

    return ManualBackupDownloadService(
        targets=targets,
        versions=versions,
        jobs=getattr(control_plane_service, "job_repository", None),
        retention_policies=targets.retention_policies,
        repository_fingerprint=lambda target: resolve_manual_backup_repository_identity(
            targets, target
        ),
        version_environment=version_environment,
        target_environment=target_environment,
        clock=clock if clock is not None else (lambda: datetime.now(timezone.utc)),
        wait_seconds=wait_seconds,
        download_slots=download_slots,
        lane_capacity=lane_capacity,
        lane_ttl_seconds=lane_ttl_seconds,
    )


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _same_text(stored: Any, supplied: Any) -> bool:
    return isinstance(stored, str) and stored != "" and stored == supplied
