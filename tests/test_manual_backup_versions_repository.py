"""Isolated persistence contract for manual backup version metadata.

A version record is durable metadata keyed by the job ID that produced it:
target, uploader, submission timestamp, export filename, optional change
ticket/note and the trusted coordinator's repository fingerprint. Only an
explicit ``confirm`` stores the full snapshot ID together with its
confirmation timestamp, and a conflicting outcome for an already confirmed
job can never replace it. Export bytes, credentials, statuses, job payloads
and log fields never enter a record, so every check below goes through the
public repositories only. Tests use an isolated OS-temp SQLite file and
never real configuration or internal storage.
"""

import dataclasses
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from src.control_plane.application.ports.manual_backup_versions import (
    ManualBackupVersionConfirmationConflictError,
    ManualBackupVersionJobIdInUseError,
    ManualBackupVersionNotPendingError,
    ManualBackupVersionRepository,
    ManualBackupVersionUnknownJobError,
)
from src.control_plane.domain.manual_backup_versions import (
    ManualBackupVersionRecord,
)
from src.control_plane.domain.models import BackupTargetRecord
from src.control_plane.infrastructure.repositories.manual_backup_versions import (
    InMemoryManualBackupVersionRepository,
    SQLiteManualBackupVersionRepository,
)
from src.control_plane.infrastructure.repositories.sqlite import (
    SQLiteTargetRepository,
)

MODEL_FIELD_NAMES = {
    "job_id",
    "target_id",
    "uploader_username",
    "submitted_at",
    "filename",
    "repository_fingerprint",
    "change_ticket",
    "note",
    "snapshot_id",
    "confirmed_at",
}

FINGERPRINT = "a" * 64
SNAPSHOT_ONE = "b" * 64
SNAPSHOT_TWO = "c" * 64
SUBMITTED_AT = datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
CONFIRMED_AT = datetime(2024, 1, 1, 12, 5, 0, tzinfo=timezone.utc)
LATER_MOMENT = datetime(2024, 1, 2, 9, 30, 0, tzinfo=timezone.utc)


def make_record(**overrides):
    fields = dict(
        job_id="job-1",
        target_id="target-1",
        uploader_username="op-one",
        filename="edge-router.cfg",
        repository_fingerprint=FINGERPRINT,
        submitted_at=SUBMITTED_AT,
    )
    fields.update(overrides)
    return ManualBackupVersionRecord(**fields)


class ManualBackupVersionRecordTests(unittest.TestCase):
    """Value-object rules every persistence mode inherits for free."""

    def test_model_carries_metadata_only(self):
        self.assertEqual(
            {field.name for field in dataclasses.fields(ManualBackupVersionRecord)},
            MODEL_FIELD_NAMES,
            "no bytes, credentials, statuses, log fields or job payload fields",
        )

    def test_records_are_frozen(self):
        record = make_record(snapshot_id=SNAPSHOT_ONE, confirmed_at=CONFIRMED_AT)
        for attribute in MODEL_FIELD_NAMES:
            with self.subTest(attribute=attribute):
                with self.assertRaises(dataclasses.FrozenInstanceError):
                    setattr(record, attribute, "changed")

    def test_pending_record_has_no_snapshot_outcome(self):
        record = make_record()
        self.assertIsNone(record.snapshot_id)
        self.assertIsNone(record.confirmed_at)
        self.assertTrue(record.is_pending)

    def test_string_fields_must_be_nonempty_strings_without_echoing_values(self):
        bad_values = {
            "job_id": 123,
            "target_id": b"target-bytes",
            "uploader_username": "",
            "filename": "   ",
            "change_ticket": 7.5,
            "note": [],
        }
        for attribute, value in bad_values.items():
            with self.subTest(attribute=attribute, type=type(value).__name__):
                kwargs = {attribute: value}
                try:
                    make_record(**kwargs)
                except (TypeError, ValueError) as error:
                    message = str(error)
                    if value:  # empty values cannot meaningfully be echoed
                        self.assertNotIn(str(value), message)
                else:
                    self.fail("malformed metadata must be rejected")

    def test_timestamps_must_be_explicitly_utc_aware(self):
        naive = datetime(2024, 1, 1, 12, 0, 0)
        with self.assertRaises(ValueError):
            make_record(submitted_at=naive)
        with self.assertRaises((TypeError, ValueError)):
            make_record(submitted_at="2024-01-01T12:00:00")
        with self.assertRaises((TypeError, ValueError)):
            make_record(confirmed_at=naive, snapshot_id=SNAPSHOT_ONE)

    def test_fingerprint_and_snapshot_must_be_full_lowercase_hex(self):
        bad_shapes = [SNAPSHOT_ONE.upper(), FINGERPRINT[:-1], "z" * 64, 64]
        for index, value in enumerate(bad_shapes):
            with self.subTest(case=index, type=type(value).__name__):
                with self.assertRaises((TypeError, ValueError)):
                    make_record(repository_fingerprint=value)
        with self.assertRaises((TypeError, ValueError)):
            make_record(snapshot_id="short")
        confirmed = make_record(
            repository_fingerprint=SNAPSHOT_ONE,
            snapshot_id=FINGERPRINT,
            confirmed_at=CONFIRMED_AT,
        )
        self.assertEqual(confirmed.snapshot_id, FINGERPRINT)

    def test_snapshot_and_confirmed_at_travel_as_a_pair(self):
        with self.assertRaises(ValueError):
            make_record(snapshot_id=SNAPSHOT_ONE)
        with self.assertRaises(ValueError):
            make_record(confirmed_at=CONFIRMED_AT)

    def test_timestamps_normalize_to_utc_for_stable_storage(self):
        offset_record = make_record(
            submitted_at=datetime(2024, 1, 1, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))
        )
        self.assertEqual(offset_record.submitted_at.tzinfo, timezone.utc)
        self.assertEqual(offset_record.submitted_at, SUBMITTED_AT)


class ManualBackupVersionRepositoryContract:
    """Shared behavior that every persistence mode must satisfy."""

    def make_repository(self):
        raise NotImplementedError

    def submit(self, repository, **overrides):
        repository.register(make_record(**overrides))

    def test_register_stores_a_submission_gettable_by_job_id(self):
        repository = self.make_repository()
        registered = repository.register(make_record())
        self.assertIsNotNone(registered)
        self.assertEqual(registered, make_record())
        self.assertEqual(repository.get_submission("job-1"), registered)
        self.assertEqual(registered.target_id, "target-1")
        self.assertEqual(registered.repository_fingerprint, FINGERPRINT)
        self.assertIsNone(repository.get_submission("job-unknown"))

    def test_register_accepts_pending_only(self):
        repository = self.make_repository()
        confirmed_input = make_record(
            snapshot_id=SNAPSHOT_ONE, confirmed_at=CONFIRMED_AT
        )
        with self.assertRaises(ManualBackupVersionNotPendingError):
            repository.register(confirmed_input)
        self.assertIsNone(repository.get_submission(confirmed_input.job_id))
        self.assertEqual(repository.list_confirmed("target-1"), [])

    def test_register_rejects_job_id_reuse_without_overwrite(self):
        repository = self.make_repository()
        first = repository.register(make_record())
        replacement = make_record(
            target_id="target-2",
            uploader_username="op-two",
            filename="other.cfg",
        )
        with self.assertRaises(ManualBackupVersionJobIdInUseError):
            repository.register(replacement)
        stored = repository.get_submission("job-1")
        self.assertEqual(stored, first)
        self.assertEqual(stored.target_id, "target-1")
        self.assertEqual(repository.list_confirmed("target-2"), [])

    def test_confirm_requires_a_known_pending_job(self):
        repository = self.make_repository()
        with self.assertRaises(ManualBackupVersionUnknownJobError):
            repository.confirm("job-unknown", SNAPSHOT_ONE, CONFIRMED_AT)

    def test_confirm_sets_the_pair_once_and_keeps_the_initial_timestamp(self):
        repository = self.make_repository()
        repository.register(make_record(job_id="job-a"))
        confirmed = repository.confirm("job-a", SNAPSHOT_ONE, CONFIRMED_AT)
        self.assertEqual(confirmed.snapshot_id, SNAPSHOT_ONE)
        self.assertEqual(confirmed.confirmed_at, CONFIRMED_AT)
        self.assertFalse(confirmed.is_pending)

        retried = repository.confirm("job-a", SNAPSHOT_ONE, LATER_MOMENT)
        self.assertEqual(retried.confirmed_at, CONFIRMED_AT, "retry keeps the initial timestamp")
        self.assertEqual(retried.snapshot_id, SNAPSHOT_ONE)
        self.assertEqual(
            repository.get_submission("job-a"), confirmed,
            "a repeated identical confirmation is idempotent",
        )

    def test_confirm_rejects_a_conflicting_snapshot_without_change(self):
        repository = self.make_repository()
        repository.register(make_record(job_id="job-a"))
        repository.confirm("job-a", SNAPSHOT_ONE, CONFIRMED_AT)
        with self.assertRaises(Exception):
            repository.confirm("job-a", SNAPSHOT_TWO, LATER_MOMENT)
        stored = repository.get_submission("job-a")
        self.assertEqual(stored.snapshot_id, SNAPSHOT_ONE)
        self.assertEqual(stored.confirmed_at, CONFIRMED_AT)

    def test_confirm_rejects_malformed_input_without_change(self):
        repository = self.make_repository()
        repository.register(make_record(job_id="job-a"))
        naive = datetime(2024, 1, 2, 9, 30, 0)
        for snapshot_id, confirmed_at in (
            (SNAPSHOT_ONE.upper(), CONFIRMED_AT),
            ("short", CONFIRMED_AT),
            (SNAPSHOT_ONE, naive),
        ):
            with self.subTest(snapshot=bool(snapshot_id), moment=str(confirmed_at)):
                with self.assertRaises((TypeError, ValueError)):
                    repository.confirm("job-a", snapshot_id, confirmed_at)
        stored = repository.get_submission("job-a")
        self.assertIsNone(stored.snapshot_id)
        self.assertIsNone(stored.confirmed_at)
        self.assertEqual(repository.list_confirmed("target-1"), [])

    def test_pending_jobs_never_appear_in_the_confirmed_projection(self):
        repository = self.make_repository()
        repository.register(make_record(job_id="job-a"))
        repository.register(make_record(job_id="job-b", target_id="target-2"))
        self.assertIsNone(repository.get_confirmed("target-1", "job-a"))
        self.assertEqual(repository.list_confirmed("target-1"), [])
        self.assertEqual(repository.list_confirmed("target-2"), [])
        self.assertIsNone(repository.get_confirmed("target-1", "job-unknown"))

    def test_confirmed_projection_is_scoped_and_newest_first(self):
        repository = self.make_repository()
        older = make_record(
            job_id="job-old", target_id="target-1",
            submitted_at=SUBMITTED_AT,
        )
        newer = make_record(
            job_id="job-new", target_id="target-1",
            submitted_at=SUBMITTED_AT + timedelta(hours=1),
        )
        other = make_record(job_id="job-other", target_id="target-2")
        for record in (older, newer, other):
            repository.register(record)
        repository.confirm("job-old", SNAPSHOT_ONE, CONFIRMED_AT)
        repository.confirm("job-new", SNAPSHOT_TWO, CONFIRMED_AT)

        listing = repository.list_confirmed("target-1")
        self.assertEqual([record.job_id for record in listing], ["job-new", "job-old"])
        self.assertEqual(
            repository.get_confirmed("target-1", "job-old").snapshot_id, SNAPSHOT_ONE
        )
        self.assertIsNone(
            repository.get_confirmed("target-2", "job-old"),
            "both target and job keys must match",
        )
        self.assertIsNone(
            repository.get_confirmed("target-1", "job-other"),
            "a pending submission of another target is never shown",
        )
        repository.confirm("job-other", SNAPSHOT_ONE, CONFIRMED_AT)
        self.assertEqual(
            [record.job_id for record in repository.list_confirmed("target-2")],
            ["job-other"],
        )

    def test_list_confirmed_ordering_uses_a_stable_job_id_tie_breaker(self):
        repository = self.make_repository()
        for job_id in ("job-b", "job-a", "job-c"):
            repository.register(
                make_record(job_id=job_id, submitted_at=SUBMITTED_AT)
            )
            repository.confirm(job_id, SNAPSHOT_ONE, CONFIRMED_AT)
        self.assertEqual(
            [record.job_id for record in repository.list_confirmed("target-1")],
            ["job-c", "job-b", "job-a"],
        )

    def test_discard_pending_never_touches_a_confirmed_job(self):
        repository = self.make_repository()
        repository.register(make_record(job_id="job-roll"))
        self.assertTrue(repository.discard_pending("job-roll"))
        self.assertIsNone(repository.get_submission("job-roll"))
        self.assertEqual(repository.list_confirmed("target-1"), [])
        self.assertFalse(repository.discard_pending("job-roll"))
        self.assertFalse(repository.discard_pending("job-unknown"))

        repository.register(make_record(job_id="job-keep"))
        repository.confirm("job-keep", SNAPSHOT_ONE, CONFIRMED_AT)
        self.assertFalse(
            repository.discard_pending("job-keep"), "confirmation is permanent"
        )
        stored = repository.get_submission("job-keep")
        self.assertEqual(stored.snapshot_id, SNAPSHOT_ONE)
        self.assertEqual(stored.confirmed_at, CONFIRMED_AT)
        self.assertEqual(
            [record.job_id for record in repository.list_confirmed("target-1")],
            ["job-keep"],
        )

    def test_successful_and_failed_jobs_project_differently(self):
        repository = self.make_repository()
        repository.register(make_record(job_id="job-succeeded"))
        repository.register(make_record(job_id="job-failed"))
        repository.discard_pending("job-failed")
        confirmed = repository.confirm("job-succeeded", SNAPSHOT_ONE, CONFIRMED_AT)
        self.assertEqual(
            [record.job_id for record in repository.list_confirmed("target-1")],
            ["job-succeeded"],
        )
        self.assertIsNone(repository.get_submission("job-failed"))
        self.assertEqual(
            repository.get_submission("job-succeeded"), confirmed,
            "a rollback must not disturb an unrelated attempt",
        )


class InMemoryManualBackupVersionRepositoryTests(
    ManualBackupVersionRepositoryContract, unittest.TestCase
):
    def make_repository(self):
        return InMemoryManualBackupVersionRepository()


class SQLiteManualBackupVersionRepositoryTests(
    ManualBackupVersionRepositoryContract, unittest.TestCase
):
    def setUp(self):
        self._temp_directory = tempfile.mkdtemp(prefix="manual-backup-versions-")
        self.addCleanup(shutil.rmtree, self._temp_directory, True)
        self.database_path = f"{self._temp_directory}/manual-backup-versions.sqlite3"

    def make_repository(self):
        return SQLiteManualBackupVersionRepository(self.database_path)

    def test_two_independent_instances_observe_only_the_stored_outcome(self):
        writer_a = self.make_repository()
        writer_b = self.make_repository()
        writer_a.register(make_record(job_id="job-two-instances"))
        confirmed = writer_a.confirm("job-two-instances", SNAPSHOT_ONE, CONFIRMED_AT)
        with self.assertRaises(ManualBackupVersionConfirmationConflictError):
            writer_b.confirm("job-two-instances", SNAPSHOT_TWO, LATER_MOMENT)
        retried = writer_b.confirm("job-two-instances", SNAPSHOT_ONE, LATER_MOMENT)
        self.assertEqual(retried.confirmed_at, CONFIRMED_AT)
        self.assertEqual(retried, confirmed)
        self.assertEqual(
            writer_b.get_submission("job-two-instances"), confirmed,
            "a reader on another connection sees only the stored instant",
        )

    def test_cross_process_confirmation_produces_exactly_one_winner(self):
        seed = self.make_repository()
        seed.register(make_record(job_id="job-race", target_id="target-1"))
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        child_script = """\
import sys
from datetime import datetime, timezone
sys.path.insert(0, sys.argv[1])
from src.control_plane.infrastructure.repositories.manual_backup_versions import (
    SQLiteManualBackupVersionRepository,
    ManualBackupVersionConfirmationConflictError,
)
repository = SQLiteManualBackupVersionRepository(sys.argv[2])
try:
    record = repository.confirm(
        "job-race", sys.argv[3],
        datetime(2024, 1, 1, 12, 5, 0, tzinfo=timezone.utc),
    )
    print("confirmed", record.snapshot_id)
except ManualBackupVersionConfirmationConflictError:
    print("conflict")
"""
        snapshots = (SNAPSHOT_ONE, SNAPSHOT_TWO)
        processes = [
            subprocess.Popen(
                [
                    sys.executable, "-c", child_script,
                    repo_root, self.database_path, snapshot,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=tempfile.gettempdir(),
            )
            for snapshot in snapshots
        ]
        outcomes = []
        for process in processes:
            stdout, stderr = process.communicate(timeout=300)
            outcomes.append(stdout.strip())
            self.assertEqual(process.returncode, 0, stderr)
        confirmed_lines = [line for line in outcomes if line.startswith("confirmed")]
        self.assertEqual(len(confirmed_lines), 1, outcomes)
        self.assertEqual(
            outcomes.count("conflict"), 1,
            f"the racing writer with a conflicting ID must lose: {outcomes}",
        )
        winning_snapshot = confirmed_lines[0].split(" ", 1)[1]
        stored = seed.get_submission("job-race")
        self.assertEqual(stored.snapshot_id, winning_snapshot)
        self.assertEqual(stored.confirmed_at, CONFIRMED_AT)

    def test_reopening_preserves_submissions_and_confirmations(self):
        first = self.make_repository()
        first.register(make_record(job_id="job-keep-pending", change_ticket="CHG-7"))
        first.register(make_record(job_id="job-keep-confirmed"))
        confirmed = first.confirm("job-keep-confirmed", SNAPSHOT_ONE, CONFIRMED_AT)

        reopened = self.make_repository()
        kept_pending = reopened.get_submission("job-keep-pending")
        self.assertEqual(kept_pending, first.get_submission("job-keep-pending"))
        self.assertEqual(kept_pending.change_ticket, "CHG-7")
        self.assertEqual(reopened.get_submission("job-keep-confirmed"), confirmed)
        self.assertEqual(
            reopened.confirm("job-keep-confirmed", SNAPSHOT_ONE, LATER_MOMENT),
            confirmed,
            "a reopened database keeps the idempotence guarantee",
        )
        self.assertEqual(
            [record.job_id for record in reopened.list_confirmed("target-1")],
            ["job-keep-confirmed"],
        )

    def test_two_repository_instances_share_one_dedicated_table(self):
        first = self.make_repository()
        second = self.make_repository()
        first.register(make_record(job_id="job-one"))
        second.register(make_record(job_id="job-two", target_id="target-2"))
        first.confirm("job-two", SNAPSHOT_ONE, CONFIRMED_AT)
        self.assertEqual(
            [record.job_id for record in second.list_confirmed("target-2")],
            ["job-two"],
        )
        self.assertEqual(second.get_submission("job-one").target_id, "target-1")

    def test_legacy_target_table_stays_unaffected_on_the_same_database(self):
        versions = self.make_repository()
        legacy = SQLiteTargetRepository(self.database_path)
        versions.register(make_record(job_id="job-one"))
        self.assertIsNone(legacy.get("job-one"))
        self.assertEqual(legacy.list(), [])
        self.assertEqual(versions.get_submission("job-one").job_id, "job-one")

    def test_confirmation_survives_a_shared_database_with_legacy_rows(self):
        versions = self.make_repository()
        legacy = SQLiteTargetRepository(self.database_path)
        versions.register(make_record(job_id="job-one"))
        legacy.save(
            dataclasses.replace(
                BackupTargetRecord(name="legacy", worker_id="w"),
                id="same-database-target",
            )
        )
        versions.confirm("job-one", SNAPSHOT_ONE, CONFIRMED_AT)
        self.assertEqual(
            versions.get_confirmed("target-1", "job-one").snapshot_id, SNAPSHOT_ONE
        )
        self.assertEqual(legacy.get("same-database-target").name, "legacy")


if __name__ == "__main__":
    unittest.main()
