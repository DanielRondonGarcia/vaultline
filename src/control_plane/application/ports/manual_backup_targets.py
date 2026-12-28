"""Persistence port for manual backup target metadata.

The port is intentionally small: save/upsert one metadata record, get by
identifier, list everything in a deterministic order, and remove one record
by identifier (the guarded admin delete is the only removal path; it never
touches version metadata, jobs, storage profiles or Restic data). Actor
permission decisions, reference validation and admin filtering live in the
consuming layers. Nothing here accepts or persists export bytes,
credentials, schedules or runtime paths.
"""

from abc import ABC, abstractmethod
from typing import List, Optional

from src.control_plane.domain.manual_backup_targets import ManualBackupTargetRecord


class ManualBackupTargetRepository(ABC):
    """Isolated storage for manual backup target metadata.

    Implementations must keep manual targets outside the legacy ``targets``
    table so no existing generic-target query path can observe them, must
    treat saved metadata as durable state (an update is an explicit
    replacement by identifier, never in-place mutation of a read record),
    and must list results in a deterministic order with the identifier as
    tie-breaker.
    """

    @abstractmethod
    def save(self, target: ManualBackupTargetRecord) -> ManualBackupTargetRecord:
        """Insert or replace one manual target record by its identifier."""

    @abstractmethod
    def get(self, target_id: str) -> Optional[ManualBackupTargetRecord]:
        """Return the manual target with this identifier, or None."""

    @abstractmethod
    def delete(self, target_id: str) -> bool:
        """Remove the manual target record under this identifier.

        A successful removal removes only the target registry record; the
        return value reports whether a record was actually removed, so a
        second delete of the same identifier reports absence. Implementations
        must never cascade into version metadata, jobs, storage profiles or
        remote data.
        """

    @abstractmethod
    def list(self) -> List[ManualBackupTargetRecord]:
        """All manual targets, ordered by name then identifier."""
