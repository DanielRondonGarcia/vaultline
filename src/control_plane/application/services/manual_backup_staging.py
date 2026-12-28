"""Bounded process-local staging for manual backup exports (T2, S2/S6).

Manual export bytes travel through the Control Plane only as volatile,
in-memory state: nothing here touches the database, the filesystem, job
payloads, logs, email, or audit records, and a process restart or a TTL
expiry silently destroys in-flight submissions instead of publishing a
version.

Caller obligations (the future T4 endpoints and dispatch integration):

- only a trusted application service may call into this module. Registration
  happens only after it has validated the operator and target authorization;
  reads happen only after it has validated the active worker lease for the
  (job, target, worker) triple;
- registration accepts exactly the validated export bytes; they are stored
  and returned immutable and value-exact. One staging slot is held per job
  ID: a registration for a job ID that already has staged bytes is rejected
  even if it names a different target or worker;
- reads require the exact job ID, target ID, and assigned worker ID. A
  missing, mismatched, or expired submission is always the same external
  miss (``None``), never a diagnostic;
- on every terminal outcome (confirmed publication, confirmed failure,
  lease expiry) the caller must invoke :meth:`ManualBackupStaging.discard`
  so the volatile bytes and their quota are released;
- the eventual periodic maintenance lane must invoke
  :meth:`ManualBackupStaging.purge` so idle expired contents are cleaned up;
  there is deliberately no timer thread here.

Rejection surface: ``register`` returns ``False`` and ``read``/``discard``
treat absent, mismatched, expired, or over-quota states as an ordinary
miss; this module raises no exceptions and never echoes export contents.
"""

import threading
import time
from dataclasses import dataclass, field

from src.manual_backup_limits import MAX_MANUAL_BACKUP_BYTES

MANUAL_BACKUP_STAGE_TOTAL_BYTES = 64 * 1024 * 1024
MANUAL_BACKUP_STAGE_MAX_ENTRIES = 128
MANUAL_BACKUP_STAGE_TTL_SECONDS = 900


@dataclass(frozen=True)
class ManualBackupStageKey:
    job_id: str
    target_id: str
    worker_id: str


@dataclass(frozen=True)
class _StagedExport:
    key: ManualBackupStageKey
    contents: bytes = field(repr=False)
    registered_at: float = field(repr=False)


class ManualBackupStaging:
    """Volatile, quota-bounded store: one staged export per job ID, keyed by
    the exact (job ID, target ID, assigned worker ID) lease triple."""

    def __init__(
        self,
        *,
        clock=None,
        max_export_bytes=MAX_MANUAL_BACKUP_BYTES,
        max_total_bytes=MANUAL_BACKUP_STAGE_TOTAL_BYTES,
        max_entries=MANUAL_BACKUP_STAGE_MAX_ENTRIES,
        ttl_seconds=MANUAL_BACKUP_STAGE_TTL_SECONDS,
    ):
        limits = (max_export_bytes, max_total_bytes, max_entries, ttl_seconds)
        if not all(isinstance(value, int) and value > 0 for value in limits):
            raise ValueError("staging limits must be positive integers")
        self.max_export_bytes, self.max_total_bytes = max_export_bytes, max_total_bytes
        self.max_entries, self.ttl_seconds = max_entries, ttl_seconds
        self.clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._staged: dict[ManualBackupStageKey, _StagedExport] = {}
        self._total_bytes = 0

    def register(self, job_id, target_id, worker_id, contents):
        """Stage the exact bytes for one lease, or reject without staging anything."""
        if not isinstance(contents, bytes):
            return False
        key = self._key(job_id, target_id, worker_id)
        if key is None or len(contents) > self.max_export_bytes:
            return False
        now = self.clock()
        with self._lock:
            self._drop_expired(now)
            if key in self._staged or any(
                staged.key.job_id == key.job_id for staged in self._staged.values()
            ):
                return False
            if (
                len(self._staged) >= self.max_entries
                or self._total_bytes + len(contents) > self.max_total_bytes
            ):
                return False
            self._staged[key] = _StagedExport(key, contents, now)
            self._total_bytes += len(contents)
            return True

    def read(self, job_id, target_id, worker_id):
        """Return the staged bytes only for the exact triple, else ``None``."""
        key = self._key(job_id, target_id, worker_id)
        if key is None:
            return None
        with self._lock:
            now = self.clock()
            self._drop_expired(now)
            staged = self._staged.get(key)
            return staged.contents if staged is not None else None

    def discard(self, job_id, target_id, worker_id):
        """Drop the staged bytes at a terminal outcome; ``False`` when already gone."""
        key = self._key(job_id, target_id, worker_id)
        if key is None:
            return False
        with self._lock:
            now = self.clock()
            self._drop_expired(now)
            staged = self._staged.pop(key, None)
            if staged is None:
                return False
            self._total_bytes -= len(staged.contents)
            return True

    def purge(self):
        """Remove expired submissions; the future maintenance hook calls this."""
        with self._lock:
            return len(self._drop_expired(self.clock()))

    def _drop_expired(self, now) -> list:
        expired = [key for key, staged in self._staged.items() if now - staged.registered_at >= self.ttl_seconds]
        for key in expired:
            self._total_bytes -= len(self._staged.pop(key).contents)
        return expired

    @staticmethod
    def _key(job_id, target_id, worker_id):
        if not all(isinstance(value, str) and value for value in (job_id, target_id, worker_id)):
            return None
        return ManualBackupStageKey(job_id, target_id, worker_id)
