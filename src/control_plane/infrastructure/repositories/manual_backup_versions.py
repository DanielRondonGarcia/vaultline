"""Isolated persistence for manual backup version metadata.

Two interchangeable modes back the manual-backup-version persistence port:

- ``InMemoryManualBackupVersionRepository`` — process-local store for tests
  and memory mode.
- ``SQLiteManualBackupVersionRepository`` — a dedicated
  ``manual_backup_versions`` table that each repository instance initializes
  idempotently, so it can share a database file with the other Control
  Plane repositories without coordination with them.

Both modes store and read metadata only, share no storage with the legacy
``targets`` or job tables, and enforce the port's lifecycle rules
identically: register accepts pending records only and never overwrites a
job ID — a racing registration in another process conflicts on a single
INSERT that inserts only for the first claimant; confirm decides on its
first statement, a conditional UPDATE only a still-pending row can match,
and reports the row it read back from the same transaction instead of an
unobserved proposed value, keeping the initial outcome and instant on an
identical retry and refusing conflicting input without a write; confirmed
projection reads are target-scoped and newest first; ``discard_pending``
never deletes a confirmed version. Records are frozen value objects; reads
never expose mutable state.
"""

import sqlite3
from dataclasses import replace
from datetime import datetime
from threading import Lock
from typing import List, Optional

from src.control_plane.application.ports.manual_backup_versions import (
    ManualBackupVersionConfirmationConflictError,
    ManualBackupVersionJobIdInUseError,
    ManualBackupVersionNotPendingError,
    ManualBackupVersionRepository,
    ManualBackupVersionUnknownJobError,
)
from src.control_plane.domain.manual_backup_versions import (
    ManualBackupSubmissionHead,
    ManualBackupVersionRecord,
    ensure_full_hex_id,
    ensure_utc_aware,
)
from src.control_plane.infrastructure.sqlite_runtime import SQLiteConnection

_MANUAL_VERSIONS_DDL = """
CREATE TABLE IF NOT EXISTS manual_backup_versions (
    job_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    uploader_username TEXT NOT NULL,
    filename TEXT NOT NULL,
    repository_fingerprint TEXT NOT NULL,
    submitted_at TEXT NOT NULL,
    change_ticket TEXT,
    note TEXT,
    snapshot_id TEXT,
    confirmed_at TEXT,
    CHECK (
        (snapshot_id IS NULL AND confirmed_at IS NULL)
        OR (snapshot_id IS NOT NULL AND confirmed_at IS NOT NULL)
    )
)
"""

_MANUAL_VERSIONS_INDEX_DDL = """
CREATE INDEX IF NOT EXISTS idx_manual_backup_versions_target_order
    ON manual_backup_versions (target_id, submitted_at, job_id)
"""


def _confirmed_order_key(record: ManualBackupVersionRecord):
    """Deterministic projection order: newest first, job ID as tie-breaker."""
    return (record.submitted_at, record.job_id)


class InMemoryManualBackupVersionRepository(ManualBackupVersionRepository):
    """Process-local manual-version store for tests and memory mode.

    Reads and the confirm transition run inside the same lock the writes
    use, so a confirm is atomic with respect to readers and to a concurrent
    second confirm.
    """

    def __init__(self):
        self._items = {}
        self._lock = Lock()

    def register(self, record: ManualBackupVersionRecord) -> ManualBackupVersionRecord:
        if not record.is_pending:
            raise ManualBackupVersionNotPendingError(
                "only pending submissions can be registered"
            )
        with self._lock:
            if record.job_id in self._items:
                raise ManualBackupVersionJobIdInUseError(
                    "a submission already exists under this job ID"
                )
            self._items[record.job_id] = record
        return record

    def get_submission(self, job_id: str) -> Optional[ManualBackupVersionRecord]:
        with self._lock:
            return self._items.get(job_id)

    def confirm(
        self, job_id: str, snapshot_id: str, confirmed_at: datetime
    ) -> ManualBackupVersionRecord:
        snapshot_id = ensure_full_hex_id(snapshot_id, "snapshot_id")
        confirmed_at = ensure_utc_aware(confirmed_at, "confirmed_at")
        with self._lock:
            stored = self._items.get(job_id)
            if stored is None:
                raise ManualBackupVersionUnknownJobError(
                    "confirm requires a previously registered job"
                )
            if not stored.is_pending:
                if stored.snapshot_id != snapshot_id:
                    raise ManualBackupVersionConfirmationConflictError(
                        "an already confirmed job keeps its initial outcome"
                    )
                return stored
            confirmed = replace(
                stored,
                snapshot_id=snapshot_id,
                confirmed_at=confirmed_at.astimezone(stored.submitted_at.tzinfo),
            )
            self._items[job_id] = confirmed
        return confirmed

    def list_confirmed(self, target_id: str) -> List[ManualBackupVersionRecord]:
        with self._lock:
            snapshot = [
                record
                for record in self._items.values()
                if record.target_id == target_id and not record.is_pending
            ]
        return sorted(
            snapshot, key=_confirmed_order_key, reverse=True
        )

    def get_confirmed(
        self, target_id: str, job_id: str
    ) -> Optional[ManualBackupVersionRecord]:
        with self._lock:
            record = self._items.get(job_id)
        if record is None or record.target_id != target_id or record.is_pending:
            return None
        return record

    def discard_pending(self, job_id: str) -> bool:
        with self._lock:
            record = self._items.get(job_id)
            if record is None or not record.is_pending:
                return False
            del self._items[job_id]
        return True

    def latest_submission(
        self, target_id: str, uploader_username: Optional[str] = None
    ) -> Optional[ManualBackupSubmissionHead]:
        """Projection-only read inside the write lock; scope is exact."""
        best = None
        best_key = None
        with self._lock:
            for record in self._items.values():
                if record.target_id != target_id:
                    continue
                if uploader_username is not None and record.uploader_username != uploader_username:
                    continue
                key = (record.submitted_at, record.job_id)
                if best_key is None or key > best_key:
                    best, best_key = record, key
        if best is None:
            return None
        return ManualBackupSubmissionHead(
            job_id=best.job_id, is_confirmed=not best.is_pending
        )

    def list_pending_job_ids(self, target_id: str) -> List[str]:
        """Bounded target-scoped job-id projection inside the write lock."""
        with self._lock:
            pending = [
                record
                for record in self._items.values()
                if record.target_id == target_id and record.is_pending
            ]
        return [
            record.job_id
            for record in sorted(pending, key=_confirmed_order_key, reverse=True)
        ]


class SQLiteManualBackupVersionRepository(ManualBackupVersionRepository):
    """Dedicated-table SQLite store using the shared connection policy."""

    def __init__(self, database_path: str):
        self.database_path = database_path
        self._lock = Lock()
        self._initialize()

    def _connect(self) -> SQLiteConnection:
        return SQLiteConnection(self.database_path)

    def _initialize(self):
        """Create the dedicated table and index if missing (idempotent)."""
        with self._connect() as connection:
            connection.execute(_MANUAL_VERSIONS_DDL)
            connection.execute(_MANUAL_VERSIONS_INDEX_DDL)

    def register(self, record: ManualBackupVersionRecord) -> ManualBackupVersionRecord:
        if not record.is_pending:
            raise ManualBackupVersionNotPendingError(
                "only pending submissions can be registered"
            )
        with self._lock, self._connect() as connection:
            # A single INSERT decides the claim: a racing registration in
            # another process either inserts first or conflicts here, so no
            # SELECT-before-INSERT window can lose a claim or leak an
            # unhandled IntegrityError across the domain boundary.
            cursor = connection.execute(
                """
                INSERT INTO manual_backup_versions (
                    job_id, target_id, uploader_username, filename,
                    repository_fingerprint, submitted_at, change_ticket, note,
                    snapshot_id, confirmed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (job_id) DO NOTHING
                """,
                (
                    record.job_id,
                    record.target_id,
                    record.uploader_username,
                    record.filename,
                    record.repository_fingerprint,
                    record.submitted_at.isoformat(),
                    record.change_ticket,
                    record.note,
                    record.snapshot_id,
                    record.confirmed_at.isoformat() if record.confirmed_at else None,
                ),
            )
            if cursor.rowcount != 1:
                raise ManualBackupVersionJobIdInUseError(
                    "a submission already exists under this job ID"
                )
        return record

    def get_submission(self, job_id: str) -> Optional[ManualBackupVersionRecord]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM manual_backup_versions WHERE job_id = ?", (job_id,)
            ).fetchone()
        return self._row_to_record(row) if row else None

    def confirm(
        self, job_id: str, snapshot_id: str, confirmed_at: datetime
    ) -> ManualBackupVersionRecord:
        # Validate the input before any storage decision so malformed calls
        # can neither write nor leak values through an error path.
        snapshot_id = ensure_full_hex_id(snapshot_id, "snapshot_id")
        confirmed_at = ensure_utc_aware(confirmed_at, "confirmed_at")
        with self._lock, self._connect() as connection:
            # The first statement decides. A still-pending row is the only
            # match for this conditional UPDATE, so a racing process that
            # confirmed first makes every later attempt observe the stored
            # outcome instead of a proposed one.
            cursor = connection.execute(
                """
                UPDATE manual_backup_versions
                SET snapshot_id = ?, confirmed_at = ?
                WHERE job_id = ? AND snapshot_id IS NULL AND confirmed_at IS NULL
                """,
                (snapshot_id, confirmed_at.isoformat(), job_id),
            )
            row = connection.execute(
                "SELECT * FROM manual_backup_versions WHERE job_id = ?", (job_id,)
            ).fetchone()
            if row is None:
                raise ManualBackupVersionUnknownJobError(
                    "confirm requires a previously registered job"
                )
            stored = self._row_to_record(row)
            if cursor.rowcount == 1:
                return stored
            if stored.is_pending:
                raise ManualBackupVersionConfirmationConflictError(
                    "the stored pending row could not be transitioned by this caller"
                )
            if stored.snapshot_id != snapshot_id:
                raise ManualBackupVersionConfirmationConflictError(
                    "an already confirmed job keeps its initial outcome"
                )
            return stored

    def list_confirmed(self, target_id: str) -> List[ManualBackupVersionRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM manual_backup_versions
                WHERE target_id = ?
                  AND snapshot_id IS NOT NULL AND confirmed_at IS NOT NULL
                ORDER BY submitted_at DESC, job_id DESC
                """,
                (target_id,),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def get_confirmed(
        self, target_id: str, job_id: str
    ) -> Optional[ManualBackupVersionRecord]:
        record = self.get_submission(job_id)
        if record is None or record.target_id != target_id or record.is_pending:
            return None
        return record

    def discard_pending(self, job_id: str) -> bool:
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                """
                DELETE FROM manual_backup_versions
                WHERE job_id = ? AND snapshot_id IS NULL AND confirmed_at IS NULL
                """,
                (job_id,),
            )
        return cursor.rowcount == 1

    def latest_submission(
        self, target_id: str, uploader_username: Optional[str] = None
    ) -> Optional[ManualBackupSubmissionHead]:
        """One bounded, projection-only row over the target-order index.

        Only the job identifier and the confirmed pair NULL-ness are
        selected; nothing else about the submission is read here.
        """
        sql = (
            "SELECT job_id, snapshot_id IS NOT NULL AND confirmed_at IS NOT NULL "
            "FROM manual_backup_versions WHERE target_id = ?"
        )
        params = [target_id]
        if uploader_username is not None:
            sql += " AND uploader_username = ?"
            params.append(uploader_username)
        sql += " ORDER BY submitted_at DESC, job_id DESC LIMIT 1"
        with self._connect() as connection:
            row = connection.execute(sql, params).fetchone()
        if row is None:
            return None
        return ManualBackupSubmissionHead(job_id=row["job_id"], is_confirmed=bool(row[1]))

    def list_pending_job_ids(self, target_id: str) -> List[str]:
        """Bounded projection: job identifiers only, over the target index."""
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT job_id FROM manual_backup_versions
                WHERE target_id = ?
                  AND snapshot_id IS NULL AND confirmed_at IS NULL
                ORDER BY submitted_at DESC, job_id DESC
                """,
                (target_id,),
            ).fetchall()
        return [row["job_id"] for row in rows]

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ManualBackupVersionRecord:
        confirmed_at = (
            datetime.fromisoformat(row["confirmed_at"])
            if row["confirmed_at"]
            else None
        )
        return ManualBackupVersionRecord(
            job_id=row["job_id"],
            target_id=row["target_id"],
            uploader_username=row["uploader_username"],
            filename=row["filename"],
            repository_fingerprint=row["repository_fingerprint"],
            change_ticket=row["change_ticket"],
            note=row["note"],
            snapshot_id=row["snapshot_id"],
            confirmed_at=confirmed_at,
            submitted_at=datetime.fromisoformat(row["submitted_at"]),
        )
