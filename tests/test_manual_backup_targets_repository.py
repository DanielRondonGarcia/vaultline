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
import tempfile
import unittest

from src.control_plane.application.ports.manual_backup_targets import (
    ManualBackupTargetRepository,
)
from src.control_plane.domain.manual_backup_targets import ManualBackupTargetRecord
from src.control_plane.domain.models import BackupTargetRecord
from src.control_plane.infrastructure.repositories.in_memory import (
    InMemoryTargetRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_targets import (
    InMemoryManualBackupTargetRepository,
    SQLiteManualBackupTargetRepository,
)
from src.control_plane.infrastructure.repositories.sqlite import (
    SQLiteTargetRepository,
)

MODEL_FIELD_NAMES = {
    "id",
    "name",
    "worker_id",
    "storage_profile_id",
    "retention_policy_id",
    "allowed_usernames",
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


if __name__ == "__main__":
    unittest.main()
