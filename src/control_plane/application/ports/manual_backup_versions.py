"""Persistence port for manual backup version metadata.

The port carries the metadata-only submission and confirmation lifecycle
for manual backup versions. ``register`` accepts a pending record only and
rejects reuse of a job ID without overwriting anything; ``get_submission``
is reserved for the trusted coordinator that confirmed the Restic outcome;
``confirm`` atomically sets the paired snapshot ID and confirmation
timestamp exactly once per known pending job — an identical snapshot retry
is idempotent and keeps the initial timestamp, while a conflicting ID or
malformed input is rejected without touching stored state. ``discard_pending``
supports enqueue rollback and must never delete a confirmed version.

Nothing here accepts or persists export bytes, credentials, job payloads,
statuses or log fields, and no actor-permission or user-input coercion
decision belongs in an implementation: callers pass validated typed fields.
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import List, Optional


from src.control_plane.domain.manual_backup_versions import (
    ManualBackupSubmissionHead,
    ManualBackupVersionRecord,
)


class ManualBackupVersionError(Exception):
    """Base class for manual backup version lifecycle failures."""


class ManualBackupVersionJobIdInUseError(ManualBackupVersionError):
    """A submission already exists under this job ID; never overwritten."""


class ManualBackupVersionNotPendingError(ManualBackupVersionError):
    """``register`` accepts pending records only."""


class ManualBackupVersionUnknownJobError(ManualBackupVersionError):
    """``confirm`` requires a previously registered job."""


class ManualBackupVersionConfirmationConflictError(ManualBackupVersionError):
    """An already confirmed job keeps its initial outcome; conflicts are refused."""


class ManualBackupVersionRepository(ABC):
    """Isolated storage for manual backup version metadata.

    Implementations must keep versions outside every legacy table (so no
    generic-target or job path can observe them), treat stored metadata as
    durable state (confirmation is an atomic state transition, never an
    in-place mutation of a read record), and expose confirmed versions only
    through the explicitly target-scoped reads.
    """

    @abstractmethod
    def register(self, record: ManualBackupVersionRecord) -> ManualBackupVersionRecord:
        """Insert one pending submission by job ID. Rejects reuse and non-pending input."""

    @abstractmethod
    def get_submission(self, job_id: str) -> Optional[ManualBackupVersionRecord]:
        """Return the submission with this job ID in any state, or None."""

    @abstractmethod
    def confirm(
        self, job_id: str, snapshot_id: str, confirmed_at: datetime
    ) -> ManualBackupVersionRecord:
        """Atomically confirm a pending job once; identical retries are idempotent."""

    @abstractmethod
    def list_confirmed(self, target_id: str) -> List[ManualBackupVersionRecord]:
        """That target's confirmed versions, newest first with a stable tie-breaker."""

    @abstractmethod
    def get_confirmed(
        self, target_id: str, job_id: str
    ) -> Optional[ManualBackupVersionRecord]:
        """Return the confirmed version only when both keys match, else None."""

    @abstractmethod
    def discard_pending(self, job_id: str) -> bool:
        """Remove a still-pending submission; never delete a confirmed version."""

    @abstractmethod
    def latest_submission(
        self, target_id: str, uploader_username: Optional[str] = None
    ) -> Optional[ManualBackupSubmissionHead]:
        """Newest submission metadata for one target, any state, bounded.

        Returns the projection of only the needed fields (the job identifier
        and confirmed-ness) of the newest submission on the target — ordered
        by submitted time with the job identifier as tie-breaker — optionally
        scoped to one uploader's own attempts, or ``None`` when nothing is
        visible. Implementations select only this metadata and read nothing
        beyond it; other targets and other uploaders' attempts are never
        observable through this read.
        """

    @abstractmethod
    def list_pending_job_ids(self, target_id: str) -> List[str]:
        """That target's still-pending submission job identifiers, bounded.

        The bounded, target-scoped projection the guarded delete relies on:
        implementations select only the job identifiers (never filenames,
        fingerprints or other metadata) and return them newest first with the
        job identifier as tie-breaker. A target without pending submissions
        answers an empty list; unknown targets are the same empty list.
        """
