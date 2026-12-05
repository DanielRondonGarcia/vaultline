"""Isolated persistence for manual backup target metadata.

Two interchangeable modes back the manual-target persistence port:

- ``InMemoryManualBackupTargetRepository`` — process-local store for tests
  and memory mode.
- ``SQLiteManualBackupTargetRepository`` — a dedicated ``manual_backup_targets``
  table that each repository instance initializes idempotently, so it can
  share a database file with the other Control Plane repositories without
  coordination with them.

Both modes store and read metadata only, share no storage with the legacy
``targets`` table (so no generic-target path — scheduler, restore, snapshot
reads, dashboard, worker ownership — can observe manual targets), and list
results in a deterministic order with the identifier as tie-breaker. Records
are frozen value objects; reads never expose mutable state, and updates are
explicit replacements saved by identifier. ``delete`` removes exactly one
registry record and never cascades: version metadata, jobs, storage profiles
and remote data are entirely outside this port.
"""

import json
import sqlite3
from threading import Lock
from typing import List, Optional

from src.control_plane.application.ports.manual_backup_targets import (
    ManualBackupTargetRepository,
)
from src.control_plane.domain.manual_backup_targets import (
    MANUAL_BACKUP_GRANTABLE_ROLES,
    ManualBackupTargetRecord,
)
from src.control_plane.infrastructure.sqlite_runtime import SQLiteConnection

_MANUAL_TARGETS_DDL = """
CREATE TABLE IF NOT EXISTS manual_backup_targets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    storage_profile_id TEXT NOT NULL,
    retention_policy_id TEXT,
    allowed_usernames_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    allowed_roles_json TEXT
)
"""


def list_order_key(target: ManualBackupTargetRecord):
    """Deterministic public ordering: name first, identifier as tie-breaker."""
    return (target.name, target.id)


class InMemoryManualBackupTargetRepository(ManualBackupTargetRepository):
    """Process-local manual-target store for tests and memory mode.

    Read paths snapshot the store inside the same lock the writes use, so a
    concurrent reader sees either the previous or the new value of a saved
    replacement, never a mid-update mix.
    """

    def __init__(self):
        self._items = {}
        self._lock = Lock()

    def save(self, target: ManualBackupTargetRecord) -> ManualBackupTargetRecord:
        with self._lock:
            self._items[target.id] = target
        return target

    def get(self, target_id: str) -> Optional[ManualBackupTargetRecord]:
        with self._lock:
            return self._items.get(target_id)

    def list(self) -> List[ManualBackupTargetRecord]:
        with self._lock:
            snapshot = list(self._items.values())
        return sorted(snapshot, key=list_order_key)

    def delete(self, target_id: str) -> bool:
        """Remove the target record by identifier; report actual removal."""
        with self._lock:
            return self._items.pop(target_id, None) is not None


class SQLiteManualBackupTargetRepository(ManualBackupTargetRepository):
    """Dedicated-table SQLite store using the shared connection policy."""

    def __init__(self, database_path: str):
        self.database_path = database_path
        self._lock = Lock()
        self._initialize()

    def _connect(self) -> SQLiteConnection:
        return SQLiteConnection(self.database_path)

    def _initialize(self):
        """Create or additively upgrade the dedicated table without rewriting rows."""
        with self._connect() as connection:
            # Serialize the schema check and ALTER even across processes.
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(_MANUAL_TARGETS_DDL)
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(manual_backup_targets)")
            }
            if "allowed_roles_json" not in columns:
                connection.execute(
                    "ALTER TABLE manual_backup_targets ADD COLUMN allowed_roles_json TEXT"
                )

    def save(self, target: ManualBackupTargetRecord) -> ManualBackupTargetRecord:
        # The upsert updates the existing row in place on identifier
        # conflict instead of replacing it, so the persisted identity a
        # version history would reference stays stable across updates.
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO manual_backup_targets (
                    id, name, worker_id, storage_profile_id,
                    retention_policy_id, allowed_usernames_json, enabled, allowed_roles_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (id) DO UPDATE SET
                    name = excluded.name,
                    worker_id = excluded.worker_id,
                    storage_profile_id = excluded.storage_profile_id,
                    retention_policy_id = excluded.retention_policy_id,
                    allowed_usernames_json = excluded.allowed_usernames_json,
                    enabled = excluded.enabled,
                    allowed_roles_json = excluded.allowed_roles_json
                """,
                (
                    target.id,
                    target.name,
                    target.worker_id,
                    target.storage_profile_id,
                    target.retention_policy_id,
                    json.dumps(list(target.allowed_usernames)),
                    1 if target.enabled else 0,
                    None if target.allowed_roles is None else json.dumps(target.allowed_roles),
                ),
            )
        return target

    def get(self, target_id: str) -> Optional[ManualBackupTargetRecord]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM manual_backup_targets WHERE id = ?", (target_id,)
            ).fetchone()
        return self._row_to_record(row) if row else None

    def list(self) -> List[ManualBackupTargetRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM manual_backup_targets ORDER BY name ASC, id ASC"
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def delete(self, target_id: str) -> bool:
        """One targeted DELETE; the affected row count is the only truth."""
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM manual_backup_targets WHERE id = ?", (target_id,)
            )
        return cursor.rowcount == 1

    @staticmethod
    def _decode_allowed_roles(raw: Optional[str]) -> Optional[tuple[str, ...]]:
        if raw is None:
            return None
        # Only SQL NULL means legacy mode. Invalid stored roles must not
        # re-enable username grants or turn object keys into role grants.
        try:
            roles = json.loads(raw)
        except (TypeError, ValueError):
            return ()
        if not isinstance(roles, list) or any(role not in MANUAL_BACKUP_GRANTABLE_ROLES for role in roles):
            return ()
        return tuple(roles)

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ManualBackupTargetRecord:
        return ManualBackupTargetRecord(
            id=row["id"],
            name=row["name"],
            worker_id=row["worker_id"],
            storage_profile_id=row["storage_profile_id"],
            retention_policy_id=row["retention_policy_id"],
            allowed_usernames=tuple(json.loads(row["allowed_usernames_json"])),
            enabled=bool(row["enabled"]),
            allowed_roles=SQLiteManualBackupTargetRepository._decode_allowed_roles(row["allowed_roles_json"]),
        )
