"""Isolated persistence contract for manual backup target metadata.

Manual targets must never touch the legacy ``targets`` table: the generic
target list feeds scheduler, restore, snapshot reads, dashboard and worker
ownership paths, so every check below goes through the public repositories
only and proves separation by observably different stored records under the
same identifier. No internal table inspection happens anywhere. Records are
frozen value objects: reads cannot mutate them, and an update is an
explicit ``dataclasses.replace`` saved by identifier.
"""

import dataclasses
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone

from src.control_plane.application.ports.manual_backup_targets import (
    ManualBackupTargetRepository,
)
from src.control_plane.domain.manual_backup_targets import ManualBackupTargetRecord
from src.control_plane.domain.manual_backup_versions import (
    ManualBackupVersionRecord,
)
from src.control_plane.domain.models import BackupTargetRecord, JobRecord, JobStatus
from src.control_plane.infrastructure.repositories.in_memory import (
    InMemoryJobRepository,
    InMemoryTargetRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_targets import (
    InMemoryManualBackupTargetRepository,
    SQLiteManualBackupTargetRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_versions import (
    InMemoryManualBackupVersionRepository,
    SQLiteManualBackupVersionRepository,
)
from src.control_plane.infrastructure.repositories.sqlite import (
    SQLiteJobRepository,
    SQLiteTargetRepository,
)

MODEL_FIELD_NAMES = {
    "id",
    "name",
    "worker_id",
    "storage_profile_id",
    "retention_policy_id",
    "allowed_usernames",
    "allowed_roles",
    "enabled",
}


def make_manual_target(**overrides):
    fields = dict(
        name="edge-router",
        worker_id="worker-a",
        storage_profile_id="profile-1",
    )
    fields.update(overrides)
    return ManualBackupTargetRecord(**fields)


class ManualBackupTargetRepositoryContract:
    """Shared behavior that every persistence mode must satisfy."""

    def make_repository(self):
        raise NotImplementedError

    def test_minimal_record_defaults_cover_id_acl_and_enabled(self):
        repository = self.make_repository()
        saved = repository.save(make_manual_target())
        for field in ("id", "name", "worker_id", "storage_profile_id"):
            self.assertTrue(getattr(saved, field), field)
        self.assertEqual(saved.allowed_usernames, ())
        self.assertIsNone(saved.allowed_roles)
        self.assertTrue(saved.enabled)

    def test_model_carries_identifiers_and_metadata_only(self):
        self.assertEqual(
            {field.name for field in dataclasses.fields(ManualBackupTargetRecord)},
            MODEL_FIELD_NAMES,
            "no export bytes, credentials, schedule or runtime path fields",
        )

    def test_save_creates_then_an_explicit_replacement_updates_by_id(self):
        repository = self.make_repository()
        saved = repository.save(make_manual_target())
        self.assertEqual(repository.get(saved.id), saved)

        updated = repository.save(
            dataclasses.replace(saved, name="edge-router-renamed", enabled=False)
        )
        self.assertEqual(updated.id, saved.id)
        self.assertFalse(updated.enabled)
        self.assertTrue(saved.enabled, "the superseded record object stays as saved")
        loaded = repository.get(saved.id)
        self.assertEqual(loaded.name, "edge-router-renamed")
        self.assertFalse(loaded.enabled)

        listed = repository.list()
        self.assertEqual([item.id for item in listed], [saved.id])
        self.assertEqual(listed[0].name, "edge-router-renamed")

    def test_records_are_frozen_so_reads_cannot_mutate_them(self):
        repository = self.make_repository()
        saved = repository.save(make_manual_target(allowed_usernames=["alice"]))
        loaded = repository.get(saved.id)
        for attribute, value in (
            ("name", "renamed-in-place"),
            ("enabled", False),
            ("allowed_usernames", ("mallory",)),
            ("id", "reassigned-id"),
            ("storage_profile_id", "other-profile"),
        ):
            with self.subTest(attribute=attribute):
                with self.assertRaises(dataclasses.FrozenInstanceError):
                    setattr(loaded, attribute, value)
        self.assertEqual(repository.get(saved.id), saved)

    def test_saved_state_cannot_change_without_save(self):
        repository = self.make_repository()
        saved = repository.save(
            make_manual_target(enabled=True, allowed_usernames=["op-one"])
        )
        for attribute, value in (
            ("enabled", False),
            ("allowed_usernames", ("intruder",)),
            ("name", "silently-renamed"),
        ):
            with self.subTest(attribute=attribute):
                with self.assertRaises(dataclasses.FrozenInstanceError):
                    setattr(saved, attribute, value)
        loaded = repository.get(saved.id)
        self.assertTrue(loaded.enabled)
        self.assertEqual(loaded.allowed_usernames, ("op-one",))
        self.assertEqual(loaded.name, "edge-router")

    def test_list_returns_an_independent_snapshot(self):
        repository = self.make_repository()
        saved = repository.save(make_manual_target())
        first = repository.list()
        first.append(repository.get(saved.id))
        repository.save(dataclasses.replace(saved, name="moved"))
        second = repository.list()
        self.assertEqual([item.id for item in second], [saved.id])
        self.assertEqual(second[0].name, "moved")

    def test_delisting_the_record_reports_absence_afterwards(self):
        repository = self.make_repository()
        saved = repository.save(make_manual_target())
        keeper = repository.save(make_manual_target(name="keeper", id="keeper-id"))
        self.assertTrue(repository.delete(saved.id))
        self.assertIsNone(repository.get(saved.id))
        self.assertEqual([item.id for item in repository.list()], ["keeper-id"])
        self.assertFalse(repository.delete(saved.id), "a second delete reports absence")
        self.assertFalse(repository.delete("never-existed"))
        self.assertEqual(repository.get("keeper-id"), keeper)

    def test_get_unknown_id_returns_none(self):
        repository = self.make_repository()
        self.assertIsNone(repository.get("missing-target-id"))

    def test_list_is_deterministic_by_name_with_id_tie_breaker(self):
        repository = self.make_repository()
        records = [
            make_manual_target(name="charlie", id="c-id"),
            make_manual_target(name="alpha", id="z-id"),
            make_manual_target(name="bravo", id="b-id"),
            make_manual_target(name="alpha", id="a-id"),
        ]
        for record in records:
            repository.save(record)
        self.assertEqual(
            [(item.name, item.id) for item in repository.list()],
            [
                ("alpha", "a-id"),
                ("alpha", "z-id"),
                ("bravo", "b-id"),
                ("charlie", "c-id"),
            ],
        )

    def test_allowed_usernames_round_trip_exactly_and_stay_immutable(self):
        repository = self.make_repository()
        saved = repository.save(
            make_manual_target(allowed_usernames=["alice", "bob"])
        )
        self.assertEqual(saved.allowed_usernames, ("alice", "bob"))
        self.assertEqual(
            repository.get(saved.id).allowed_usernames, ("alice", "bob")
        )
        with self.assertRaises(AttributeError, msg="tuple ACL cannot be mutated"):
            saved.allowed_usernames.append("mallory")

    def test_list_input_acl_is_normalized_to_an_immutable_tuple(self):
        repository = self.make_repository()
        saved = repository.save(
            make_manual_target(allowed_usernames=["carol"])
        )
        self.assertEqual(saved.allowed_usernames, ("carol",))
        self.assertEqual(
            repository.get(saved.id).allowed_usernames, ("carol",)
        )

    def test_role_modes_round_trip_on_replacement_without_changing_usernames(self):
        repository = self.make_repository()
        legacy = repository.save(make_manual_target(allowed_usernames=["legacy-user"]))
        for roles, expected in ((["viewer", "operator"], ("viewer", "operator")), ([], ()), (None, None)):
            with self.subTest(roles=roles):
                saved = repository.save(dataclasses.replace(legacy, allowed_roles=roles))
                self.assertEqual(saved.allowed_roles, expected)
                self.assertEqual(saved.allowed_usernames, ("legacy-user",))
                self.assertEqual(repository.get(legacy.id), saved)
                self.assertEqual(repository.list(), [saved])

    def test_legacy_records_stay_visible_to_legacy_repository_only(self):
        manual_repository = self.make_repository()
        legacy_repository = self.make_legacy_repository()
        shared_id = "shared-target-id"
        manual_repository.save(
            make_manual_target(name="manual-only", id=shared_id)
        )
        legacy_repository.save(
            BackupTargetRecord(name="legacy-only", worker_id="w", id=shared_id)
        )
        self.assertEqual(manual_repository.get(shared_id).name, "manual-only")
        self.assertEqual(legacy_repository.get(shared_id).name, "legacy-only")
        self.assertEqual(
            [item.id for item in manual_repository.list()], [shared_id]
        )
        self.assertEqual(
            [item.id for item in legacy_repository.list()], [shared_id]
        )


class InMemoryManualBackupTargetRepositoryTests(
    ManualBackupTargetRepositoryContract, unittest.TestCase
):
    def make_legacy_repository(self):
        return InMemoryTargetRepository()

    def make_repository(self):
        return InMemoryManualBackupTargetRepository()


class SQLiteManualBackupTargetRepositoryTests(
    ManualBackupTargetRepositoryContract, unittest.TestCase
):
    def setUp(self):
        self._temp_directory = tempfile.mkdtemp(prefix="manual-targets-")
        self.addCleanup(shutil.rmtree, self._temp_directory, True)
        self.database_path = f"{self._temp_directory}/manual-targets.sqlite3"

    def make_legacy_repository(self):
        return SQLiteTargetRepository(self.database_path)

    def make_repository(self):
        return SQLiteManualBackupTargetRepository(self.database_path)

    def test_reopening_the_database_preserves_metadata_and_acl(self):
        first = self.make_repository()
        target = first.save(
            make_manual_target(
                id="persistent-target",
                allowed_usernames=("op-one",),
                enabled=False,
            )
        )
        expected = first.get(target.id)
        reopened = SQLiteManualBackupTargetRepository(self.database_path)
        self.assertEqual(reopened.get(target.id), expected)
        reopened_target = reopened.get(target.id)
        self.assertEqual(reopened_target.allowed_usernames, ("op-one",))
        self.assertFalse(reopened_target.enabled)
        self.assertEqual(
            [item.id for item in reopened.list()], ["persistent-target"]
        )
        self.assertEqual(reopened.save(target).id, target.id)
        self.assertEqual(reopened.get(target.id), expected)

    def test_open_upgrades_old_schema_without_rewriting_the_legacy_grant(self):
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            # Deliberately independent of the current repository DDL.
            connection.executescript("""
                CREATE TABLE manual_backup_targets (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    storage_profile_id TEXT NOT NULL,
                    retention_policy_id TEXT,
                    allowed_usernames_json TEXT NOT NULL DEFAULT '[]',
                    enabled INTEGER NOT NULL DEFAULT 1
                );
                INSERT INTO manual_backup_targets VALUES (
                    'old-id', 'legacy-target', 'old-worker', 'old-profile',
                    'old-retention', '["legacy-user"]', 0
                );
                CREATE TRIGGER no_legacy_update BEFORE UPDATE ON manual_backup_targets
                WHEN OLD.id = 'old-id' BEGIN
                    SELECT RAISE(ABORT, 'legacy row must not be rewritten');
                END;
            """)

        expected = ManualBackupTargetRecord(
            "legacy-target", "old-worker", "old-profile", "old-retention",
            ("legacy-user",), False, "old-id",
        )
        for repository in (self.make_repository(), self.make_repository()):
            self.assertEqual(repository.get("old-id"), expected)
            self.assertIsNone(repository.get("old-id").allowed_roles)
            self.assertEqual(repository.list(), [expected])

        # The upgraded table must also accept both role-managed modes.
        repository = self.make_repository()
        managed = [
            repository.save(make_manual_target(id="role-id", allowed_roles=("operator", "viewer"))),
            repository.save(make_manual_target(id="empty-id", allowed_roles=())),
        ]
        reopened = self.make_repository()
        self.assertEqual([reopened.get(record.id) for record in managed], managed)
        self.assertEqual(reopened.list(), [managed[1], managed[0], expected])

    def test_invalid_stored_role_values_cannot_enable_legacy_or_role_grants(self):
        repository = self.make_repository()
        target = repository.save(make_manual_target(allowed_usernames=("legacy-user",), allowed_roles=()))
        for invalid in ('{"operator":false}', '"viewer"', 'null', '["viewer", "unknown"]', '["operator", 1]', '{'):
            with self.subTest(invalid=invalid):
                with closing(sqlite3.connect(self.database_path)) as connection, connection:
                    connection.execute(
                        "UPDATE manual_backup_targets SET allowed_roles_json = ? WHERE id = ?",
                        (invalid, target.id),
                    )
                self.assertEqual(repository.get(target.id), target)
                self.assertEqual(repository.list(), [target])

    def test_deleted_targets_stay_deleted_after_reopening_the_database(self):
        first = self.make_repository()
        target = first.save(make_manual_target(id="gone-target"))
        first.save(make_manual_target(name="keeper", id="keeper-target"))
        self.assertTrue(first.delete(target.id))
        reopened = SQLiteManualBackupTargetRepository(self.database_path)
        self.assertIsNone(reopened.get("gone-target"))
        self.assertEqual([item.id for item in reopened.list()], ["keeper-target"])
        reopened.save(target)
        self.assertEqual(reopened.get("gone-target"), target)

    def test_two_repository_instances_share_one_dedicated_table(self):
        first = self.make_repository()
        second = self.make_repository()
        second_first_target = first.save(make_manual_target(id="t-one"))
        second.save(make_manual_target(name="second", id="t-two"))
        self.assertEqual(
            [item.id for item in first.list()], ["t-one", "t-two"]
        )
        self.assertEqual(
            first.get(second_first_target.id).name, "edge-router"
        )


PROJECTION_NOW = datetime(2025, 3, 1, 12, 30, 0, tzinfo=timezone.utc)
PROJECTION_FINGERPRINT = "c" * 64


def version_record(job_id, target_id, *, submitted_at=PROJECTION_NOW):
    return ManualBackupVersionRecord(
        job_id=job_id,
        target_id=target_id,
        uploader_username="op-1",
        filename="edge.cfg",
        repository_fingerprint=PROJECTION_FINGERPRINT,
        submitted_at=submitted_at,
    )


class ManualBackupDeletionGuardProjectionContract:
    """Bounded metadata reads the guarded DELETE relies on (both modes).

    The delete guard never loads whole job histories or payloads: it reads a
    target-scoped pending-submission projection from the version store and a
    command-scoped active-retention flag from the job repository.
    """

    def make_targets(self):
        raise NotImplementedError

    def make_versions(self):
        raise NotImplementedError

    def make_jobs(self):
        raise NotImplementedError

    def test_pending_submission_projection_is_target_scoped_and_newest_first(self):
        versions = self.make_versions()
        earlier = PROJECTION_NOW
        later = datetime(2025, 3, 2, 8, 0, 0, tzinfo=timezone.utc)
        versions.register(version_record("pending-old", "target-1", submitted_at=earlier))
        versions.register(version_record("pending-new", "target-1", submitted_at=later))
        versions.register(version_record("pending-other", "target-2", submitted_at=later))
        versions.register(version_record("pending-confirmed", "target-1", submitted_at=earlier))
        versions.confirm("pending-confirmed", "a" * 64, later)
        self.assertEqual(
            versions.list_pending_job_ids("target-1"),
            ["pending-new", "pending-old"],
        )
        self.assertEqual(versions.list_pending_job_ids("target-2"), ["pending-other"])
        self.assertEqual(versions.list_pending_job_ids("unknown-target"), [])

    def test_active_retention_pinned_payload_is_the_only_reference_blocked(self):
        jobs = self.make_jobs()
        target_id = "manual-target-1"
        jobs.save(
            JobRecord(
                id="retention-active-1",
                worker_id="worker-a",
                command="manual_backup.retention",
                payload={"manual_target_id": target_id, "forget_args": ["--keep-daily", "7"]},
                requested_by="manual_backups",
                target_id=None,
                trigger="manual_backups",
                status=JobStatus.IN_PROGRESS,
            )
        )
        self.assertTrue(jobs.has_active_manual_retention_for_target(target_id))
        # Terminal outcomes and other targets never block.
        terminal = jobs.get("retention-active-1")
        terminal.status = JobStatus.FAILED
        jobs.save(terminal)
        self.assertFalse(jobs.has_active_manual_retention_for_target(target_id))
        jobs.save(
            JobRecord(
                id="retention-active-2",
                worker_id="worker-a",
                command="manual_backup.retention",
                payload={"manual_target_id": "another-target", "forget_args": []},
                requested_by="manual_backups",
                target_id=None,
                trigger="manual_backups",
                status=JobStatus.PENDING,
            )
        )
        self.assertFalse(jobs.has_active_manual_retention_for_target(target_id))
        self.assertTrue(jobs.has_active_manual_retention_for_target("another-target"))
        # A manual retention job is never mistaken for a legacy target-bound
        # job, and a dump job pinned to a confirmed version is never read as
        # a manual-target reference.
        jobs.save(
            JobRecord(
                id="legacy-active-1",
                worker_id="worker-a",
                command="backup.run",
                payload={"manual_target_id": target_id},
                requested_by="system",
                target_id=target_id,
                trigger="scheduled",
                status=JobStatus.PENDING,
            )
        )
        jobs.save(
            JobRecord(
                id="dump-active-1",
                worker_id="worker-a",
                command="manual_backup.version_dump",
                payload={"version_job_id": "confirmed-job-1"},
                requested_by="manual_backups",
                target_id=None,
                trigger="manual_backups",
                status=JobStatus.PENDING,
            )
        )
        self.assertFalse(jobs.has_active_manual_retention_for_target(target_id))


class InMemoryManualBackupDeletionGuardProjectionTests(
    ManualBackupDeletionGuardProjectionContract, unittest.TestCase
):
    def make_targets(self):
        return InMemoryManualBackupTargetRepository()

    def make_versions(self):
        return InMemoryManualBackupVersionRepository()

    def make_jobs(self):
        return InMemoryJobRepository()


class SQLiteManualBackupDeletionGuardProjectionTests(
    ManualBackupDeletionGuardProjectionContract, unittest.TestCase
):
    def setUp(self):
        self._temp_directory = tempfile.mkdtemp(prefix="manual-deletion-guard-")
        self.addCleanup(shutil.rmtree, self._temp_directory, True)
        self.database_path = f"{self._temp_directory}/manual-deletion.sqlite3"

    def make_targets(self):
        return SQLiteManualBackupTargetRepository(self.database_path)

    def make_versions(self):
        return SQLiteManualBackupVersionRepository(self.database_path)

    def make_jobs(self):
        return SQLiteJobRepository(self.database_path)


if __name__ == "__main__":
    unittest.main()
