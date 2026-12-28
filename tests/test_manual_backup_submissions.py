"""Public contract for the manual backup submission coordinator (T9, S1/S2/S6).

The coordinator is application-only: it is independent of HTTP and mutates no
existing service. It authorizes through the T7 target service, validates
bounded safe upload metadata, then stages the exact immutable export bytes,
registers a metadata-only pending submission and saves a durable
``manual_backup.write`` job last. A worker reads staged bytes only through
``read_for_worker`` (called after the future HTTP layer authenticates it) when
it owns the exact live lease for the (job, target, worker) triple.

Every check goes through the public service plus real in-memory repositories.
No durable write happens for unauthorized, unsafe, oversized, ineligible or
quota-rejected submissions, denied reads are uniformly ``None``, rollback
deletes only metadata this service registered, and export bytes never enter a
stored job field.
"""

import dataclasses
import json
import sqlite3
import threading
import unittest
from datetime import datetime, timedelta, timezone

from src.control_plane.application.ports.manual_backup_targets import (
    ManualBackupTargetRepository,
)
from src.control_plane.application.ports.manual_backup_versions import (
    ManualBackupVersionJobIdInUseError,
)
from src.control_plane.application.services.manual_backup_staging import (
    ManualBackupStaging,
)
from src.control_plane.application.services.manual_backup_submissions import (
    MANUAL_BACKUP_JOB_REQUESTED_BY,
    MANUAL_BACKUP_JOB_TRIGGER,
    ManualBackupSubmissionAccessDeniedError,
    ManualBackupSubmissionCapacityError,
    ManualBackupSubmissionConflictError,
    ManualBackupSubmissionError,
    ManualBackupSubmissionService,
    ManualBackupSubmissionUnavailableError,
    ManualBackupSubmissionValidationError,
)
from src.control_plane.application.services.manual_backup_targets import (
    MANUAL_TARGET_LIFECYCLE_LOCK,
    ManualBackupTargetAccessDenied,
    ManualBackupTargetUnavailable,
)
from src.control_plane.auth import ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER
from src.control_plane.domain.manual_backup_targets import ManualBackupTargetRecord
from src.control_plane.domain.manual_backup_versions import ManualBackupVersionRecord
from src.control_plane.domain.models import JobRecord, JobStatus
from src.control_plane.infrastructure.repositories.in_memory import (
    InMemoryJobRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_versions import (
    InMemoryManualBackupVersionRepository,
)
from src.manual_backup_limits import (
    MANUAL_BACKUP_WRITE_COMMAND,
    MAX_MANUAL_BACKUP_BYTES,
)

TARGET_ID = "target-1"
WORKER_ID = "worker-1"
CONTENT_IDENTITY = "VAULTMARKER9z8"
CONTENTS = b"export-bytes-\x00\xff-" + CONTENT_IDENTITY.encode("ascii") + b"\r\n"
PADDED_CONTENTS = b"\n  padded bytes  \n"
NOW = datetime(2025, 3, 1, 12, 30, 0, tzinfo=timezone.utc)
FINGERPRINT = "a" * 64
FINGERPRINT_OTHER = "b" * 64


def target_record(**overrides):
    fields = dict(
        name="edge",
        worker_id=WORKER_ID,
        storage_profile_id="profile-1",
        allowed_usernames=("op-1",),
        enabled=True,
        id=TARGET_ID,
    )
    fields.update(overrides)
    return ManualBackupTargetRecord(**fields)


def submit_kwargs(**overrides):
    fields = dict(
        filename="edge-router.cfg", change_ticket="CHG-7", note="before migration"
    )
    fields.update(overrides)
    return fields


def pending_record(job_id):
    return ManualBackupVersionRecord(
        job_id=job_id,
        target_id=TARGET_ID,
        uploader_username="op-1",
        filename="edge-router.cfg",
        repository_fingerprint=FINGERPRINT,
        submitted_at=NOW,
    )


class FixedClock:
    def __init__(self, value=NOW):
        self.value = value

    def __call__(self):
        return self.value


class ResolverStub:
    def __init__(self):
        self.value = FINGERPRINT
        self.error = None
        self.calls = []
        #: Optional ``side_effect()`` hook run before resolution; used by the
        #: revalidation regression tests to mutate state mid-read.
        self.side_effect = None

    def __call__(self, target):
        self.calls.append(target)
        if self.side_effect is not None:
            self.side_effect()
        if self.error is not None:
            raise self.error
        return self.value


class EligibilityStub:
    def __init__(self, result=True, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def __call__(self, worker_id):
        self.calls.append(worker_id)
        if self.error is not None:
            raise self.error
        return self.result


class StubTargetAuthService:
    """Mirrors the T7 ``authorize_submission`` surface the coordinator uses."""

    def __init__(self, *records):
        self._records = {record.id: record for record in records}

    def authorize_submission(self, username, role, target_id):
        if (
            not isinstance(username, str)
            or not username
            or username != username.strip()
            or role not in (ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER)
        ):
            raise ManualBackupTargetAccessDenied(
                "manual backup targets require an authenticated identity"
            )
        record = self._records.get(target_id)
        if record is None:
            return None
        if role == ROLE_ADMIN or (
            role == ROLE_OPERATOR and username in record.allowed_usernames
        ):
            pass
        else:
            return None
        if not record.enabled:
            raise ManualBackupTargetUnavailable(
                "manual backup submissions are disabled for this target"
            )
        return record

    def drop(self, target_id):
        """Simulate the guarded delete for the post-deletion miss test."""
        self._records.pop(target_id, None)


class StubManualTargetRepository(ManualBackupTargetRepository):
    """Minimal trusted record store for the coordinator's read gate."""

    def __init__(self, *records):
        self._records = {record.id: record for record in records}

    def save(self, target):
        self._records[target.id] = target
        return target

    def get(self, target_id):
        return self._records.get(target_id)

    def list(self):
        return [self._records[key] for key in sorted(self._records)]

    def delete(self, target_id):
        """Only the guarded service calls this; the test uses ``drop`` directly."""
        return self._records.pop(target_id, None) is not None

    def drop(self, target_id):
        self._records.pop(target_id, None)


class RecordingVersionRepository(InMemoryManualBackupVersionRepository):
    def __init__(self, journal, fail_register_with=None, fail_discard_pending_with=None):
        super().__init__()
        self.journal = journal
        self.fail_register_with = fail_register_with
        self.fail_discard_pending_with = fail_discard_pending_with

    def register(self, record):
        self.journal.append(("register", record.job_id))
        if self.fail_register_with is not None:
            raise self.fail_register_with
        return super().register(record)

    def discard_pending(self, job_id):
        self.journal.append(("discard_pending", job_id))
        if self.fail_discard_pending_with is not None:
            raise self.fail_discard_pending_with
        return super().discard_pending(job_id)


class RecordingStaging(ManualBackupStaging):
    def __init__(self, journal, fail_discard_with=None, **kwargs):
        super().__init__(**kwargs)
        self.journal = journal
        self.fail_discard_with = fail_discard_with

    def register(self, job_id, target_id, worker_id, contents):
        self.journal.append(("stage", job_id))
        return super().register(job_id, target_id, worker_id, contents)

    def read(self, job_id, target_id, worker_id):
        self.journal.append(("read", job_id))
        return super().read(job_id, target_id, worker_id)

    def discard(self, job_id, target_id, worker_id):
        self.journal.append(("discard", job_id))
        if self.fail_discard_with is not None:
            raise self.fail_discard_with
        return super().discard(job_id, target_id, worker_id)


class FlakyVersionRepository(RecordingVersionRepository):
    """Raises on a chosen one-shot ``get_submission`` call order for the
    read fail-closed regression."""

    def __init__(self, journal, fail_on_call=None, error=None, fail_register_with=None, fail_discard_pending_with=None):
        super().__init__(journal, fail_register_with=fail_register_with, fail_discard_pending_with=fail_discard_pending_with)
        self.fail_on_call = fail_on_call
        self.error = error
        self.get_calls = 0

    def get_submission(self, job_id):
        self.get_calls += 1
        if self.get_calls == self.fail_on_call:
            raise self.error
        return super().get_submission(job_id)


class RecordingJobRepository(InMemoryJobRepository):
    def __init__(self, journal, fail_save_with=None):
        super().__init__()
        self.journal = journal
        self.fail_save_with = fail_save_with

    def save(self, job):
        self.journal.append(("save", job.id))
        if self.fail_save_with is not None:
            raise self.fail_save_with
        return super().save(job)


class CoordinatorFixture:
    def __init__(self, *, target=None, staging=None, staging_kwargs=None, versions_factory=None, extra_failures=None, **overrides):
        self.journal = []
        self.target = target_record(**(target or {}))
        extras = dict(extra_failures or {})
        self.target_repo = StubManualTargetRepository(self.target)
        self.targets = StubTargetAuthService(self.target)
        self.versions = (
            versions_factory(self.journal)
            if versions_factory is not None
            else FlakyVersionRepository(
                self.journal,
                fail_on_call=extras.get("get_submission_failure_call"),
                error=extras.get("get_submission_failure"),
                fail_register_with=extras.get("register_failure"),
                fail_discard_pending_with=extras.get("discard_pending_failure"),
            )
        )
        self.jobs = RecordingJobRepository(
            self.journal, fail_save_with=extras.get("save_failure")
        )
        self.staging = (
            staging
            if staging is not None
            else RecordingStaging(self.journal, **(staging_kwargs or {}))
        )
        self.resolver = ResolverStub()
        self.eligibility = EligibilityStub(**(extras.get("eligibility", {})))
        self.clock = FixedClock(overrides.pop("clock_value", NOW))
        self.service = ManualBackupSubmissionService(
            targets=self.targets,
            manual_targets=self.target_repo,
            versions=self.versions,
            jobs=self.jobs,
            staging=self.staging,
            repository_fingerprint=self.resolver,
            eligible_worker=self.eligibility,
            clock=self.clock,
        )
        self._call_overrides = dict(overrides)

    def submit(self, contents=CONTENTS, **call_overrides):
        kwargs = submit_kwargs(**self._call_overrides)
        kwargs.update(call_overrides)
        return self.service.submit("op-1", ROLE_OPERATOR, TARGET_ID, contents, **kwargs)

    def submitted(self, **call_overrides):
        return self.submit(**call_overrides)

    def claim(self, job_id, worker_id=WORKER_ID):
        claimed = self.jobs.claim_pending_for_worker(worker_id)
        for job in claimed:
            if job.id == job_id:
                return job
        raise AssertionError("expected the submitted durable job to be claimable")

    def claimed_job_id(self, **call_overrides):
        job_id = self.submitted(**call_overrides)
        self.claim(job_id)
        return job_id

    def claimed(self, **call_overrides):
        job_id = self.claimed_job_id(**call_overrides)
        return self.jobs.get(job_id)

    def live_now(self):
        self.clock.value = datetime.now(timezone.utc)

    def ops(self):
        return [(name, value) for name, value, *_ in self.journal]


def job_blob(job):
    return json.dumps(dataclasses.asdict(job), default=str)


def assert_no_durable_writes(test, fixture):
    """No saved job, no stage occupation, no submission registration."""
    test.assertEqual(len(fixture.jobs.list()), 0)
    test.assertEqual(fixture.staging.purge(), 0)
    test.assertNotIn("save", [name for name, _ in fixture.ops()])


class SubmitContractTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CoordinatorFixture()

    def test_submit_returns_job_identifier_and_stores_safe_durable_state(self):
        job_id = self.fixture.submit()
        self.assertIsInstance(job_id, str)
        job = self.fixture.jobs.get(job_id)
        self.assertIsNotNone(job)
        self.assertEqual(job.id, job_id)
        self.assertEqual(job.worker_id, WORKER_ID)
        self.assertEqual(job.command, MANUAL_BACKUP_WRITE_COMMAND)
        self.assertEqual(MANUAL_BACKUP_WRITE_COMMAND, "manual_backup.write")
        self.assertEqual(job.payload, {})
        self.assertIsNone(job.target_id)
        self.assertEqual(job.requested_by, MANUAL_BACKUP_JOB_REQUESTED_BY)
        self.assertEqual(MANUAL_BACKUP_JOB_REQUESTED_BY, "manual_backups")
        self.assertEqual(job.trigger, MANUAL_BACKUP_JOB_TRIGGER)
        self.assertEqual(MANUAL_BACKUP_JOB_TRIGGER, "manual_backups")
        self.assertEqual(job.status, JobStatus.PENDING)
        record = self.fixture.versions.get_submission(job_id)
        self.assertIsNotNone(record)
        self.assertTrue(record.is_pending)
        self.assertEqual(record.target_id, TARGET_ID)
        self.assertEqual(record.uploader_username, "op-1")
        self.assertEqual(record.filename, "edge-router.cfg")
        self.assertEqual(record.repository_fingerprint, FINGERPRINT)
        self.assertEqual(record.submitted_at, NOW)
        self.assertEqual(record.change_ticket, "CHG-7")
        self.assertEqual(record.note, "before migration")

    def test_submit_stages_before_registration_and_saves_job_last(self):
        job_id = self.fixture.submit()
        self.assertEqual(
            self.fixture.ops(),
            [("stage", job_id), ("register", job_id), ("save", job_id)],
        )
        staged = self.fixture.staging.read(job_id, TARGET_ID, WORKER_ID)
        self.assertEqual(staged, CONTENTS)
        self.assertIs(staged, CONTENTS)

    def test_submit_uses_injected_utc_clock_for_submission_timestamp(self):
        shifted = datetime(2025, 6, 15, 8, 0, 0, tzinfo=timezone.utc)
        fixture = CoordinatorFixture(clock_value=shifted)
        job_id = fixture.submitted()
        self.assertEqual(
            fixture.versions.get_submission(job_id).submitted_at, shifted
        )

    def test_submit_trims_metadata_only_never_content(self):
        job_id = self.fixture.submitted(
            contents=PADDED_CONTENTS,
            filename="  edge-router.cfg  ",
            change_ticket=" CHG-7 ",
            note="  line one\nline two  ",
        )
        self.assertEqual(
            self.fixture.staging.read(job_id, TARGET_ID, WORKER_ID), PADDED_CONTENTS
        )
        record = self.fixture.versions.get_submission(job_id)
        self.assertEqual(record.filename, "edge-router.cfg")
        self.assertEqual(record.change_ticket, "CHG-7")
        self.assertEqual(record.note, "line one\nline two")

    def test_submit_allows_unicode_basename_and_line_broken_note(self):
        job_id = self.fixture.submitted(
            filename="résumé ✓.txt", note="first line\nsecond\rthird"
        )
        self.assertEqual(
            self.fixture.versions.get_submission(job_id).filename, "résumé ✓.txt"
        )

    def test_submit_filename_byte_boundary(self):
        exact = "é" * 127 + "a"
        self.assertEqual(len(exact.encode("utf-8")), 255)
        job_id = self.fixture.submitted(filename=exact)
        self.assertIsNotNone(job_id)
        self.fixture.journal.clear()
        too_long = "é" * 127 + "ab"
        self.assertRaises(
            ManualBackupSubmissionValidationError, self.fixture.submit, filename=too_long
        )
        self.assertEqual(self.fixture.ops(), [])

    def test_submit_metadata_byte_limits(self):
        self.assertEqual(len(("é" * 64).encode("utf-8")), 128)
        self.assertEqual(len(("n" * 1024).encode("utf-8")), 1024)
        self.assertRaises(
            ManualBackupSubmissionValidationError,
            self.fixture.submit,
            change_ticket="é" * 64 + "?",
        )
        self.assertRaises(
            ManualBackupSubmissionValidationError,
            self.fixture.submit,
            note="n" * 1025,
        )
        self.assertEqual(self.fixture.ops(), [])
        job_id = self.fixture.submitted(change_ticket="é" * 64, note="n" * 1024)
        self.assertIsNotNone(job_id)

    def test_submit_rejects_unsafe_filenames_without_writes(self):
        unsafe_names = [
            "",
            "   ",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a<",
            "a>b",
            "a:b",
            'a"b',
            "a|b",
            "a?b",
            "a*b",
            "CON",
            "con.txt",
            "COM1",
            "aux.cfg",
            "nul.txt",
            "a\x00b",
            "a\nb",
            "a\rb",
            "a\r\nb",
            "a\x07b",
            "a\x1fb",
            "a\x7fb",
            "a\x85b",
            "a\x9fb",
            "a\tb",
            "\udcffbad.cfg",
        ]
        for name in unsafe_names:
            with self.subTest(filename=name):
                self.assertRaises(
                    ManualBackupSubmissionValidationError,
                    self.fixture.submit,
                    filename=name,
                )
                assert_no_durable_writes(self, self.fixture)
                self.assertEqual(
                    [name for name, _ in self.fixture.ops()], []
                )

    def test_submit_rejects_windows_reserved_names_without_extension_match(self):
        for safe in ("constant.txt", "auxiliary.cfg", "COM10.txt", "console.log"):
            job_id = self.fixture.submitted(filename=safe)
            self.assertIsNotNone(job_id)
            self.fixture.journal.clear()

    def test_submit_rejects_unsafe_optional_metadata(self):
        for note in ("a\x00b", "a\x07b", "a\tb", "a\ud800b"):
            self.assertRaises(
                ManualBackupSubmissionValidationError, self.fixture.submit, note=note
            )
        for ticket in ("a\nb", "a\r\nb", "a\x00b", "   ", "a\udfffticket"):
            self.assertRaises(
                ManualBackupSubmissionValidationError,
                self.fixture.submit,
                change_ticket=ticket,
            )
        assert_no_durable_writes(self, self.fixture)
        self.assertEqual(
            [name for name, _ in self.fixture.ops()], []
        )

    def test_submit_requires_nonblank_note(self):
        """S3: a new submission without a trimmed nonblank note fails closed."""
        for note in (None, "", "   ", " \n\t "):
            with self.subTest(note=note):
                with self.assertRaises(ManualBackupSubmissionValidationError) as raised:
                    self.fixture.submit(note=note)
                self.assertEqual(str(raised.exception), "note is required")
                assert_no_durable_writes(self, self.fixture)
                self.assertEqual(self.fixture.ops(), [])

    def test_submit_requires_an_explicit_note_keyword(self):
        with self.assertRaises(ManualBackupSubmissionValidationError) as raised:
            self.fixture.service.submit(
                "op-1",
                ROLE_OPERATOR,
                TARGET_ID,
                CONTENTS,
                filename="edge-router.cfg",
                change_ticket="CHG-7",
            )
        self.assertEqual(str(raised.exception), "note is required")
        assert_no_durable_writes(self, self.fixture)
        self.assertEqual(self.fixture.ops(), [])

    def test_note_requirement_never_precedes_target_authorization(self):
        """Authorization stays step 1: a uniform miss or disabled target is
        reported before the note is ever looked at."""
        for username, role in (("op-9", ROLE_OPERATOR), ("op-1", ROLE_VIEWER)):
            self.assertIsNone(
                self.fixture.service.submit(
                    username, role, TARGET_ID, CONTENTS, **submit_kwargs(note="")
                )
            )
        disabled = CoordinatorFixture(target={"enabled": False})
        self.assertRaises(ManualBackupSubmissionUnavailableError, disabled.submit, note="")
        self.assertEqual(disabled.ops(), [])

    def test_submit_rejects_non_string_metadata(self):
        for bad_filename in (7, b"name.cfg", None):
            self.assertRaises(
                ManualBackupSubmissionValidationError,
                self.fixture.submit,
                filename=bad_filename,
            )
        self.assertRaises(
            ManualBackupSubmissionValidationError,
            self.fixture.submit,
            change_ticket=b"CHG-7",
        )
        self.assertRaises(
            ManualBackupSubmissionValidationError, self.fixture.submit, note=42
        )
        assert_no_durable_writes(self, self.fixture)

    def test_submit_enforces_shared_size_limit(self):
        self.assertRaises(
            ManualBackupSubmissionValidationError,
            self.fixture.submit,
            contents=b"x" * (MAX_MANUAL_BACKUP_BYTES + 1),
        )
        self.assertEqual(self.fixture.ops(), [])
        self.assertEqual(self.fixture.jobs.list(), [])
        self.assertEqual(self.fixture.staging.purge(), 0)

    def test_submit_accepts_maximum_size_export(self):
        job_id = self.fixture.submitted(contents=b"x" * MAX_MANUAL_BACKUP_BYTES)
        self.assertEqual(
            self.fixture.staging.read(job_id, TARGET_ID, WORKER_ID),
            b"x" * MAX_MANUAL_BACKUP_BYTES,
        )

    def test_submit_requires_immutable_bytes(self):
        for bad in (bytearray(b"export"), memoryview(b"export"), "text", None, 7):
            self.assertRaises(
                ManualBackupSubmissionValidationError, self.fixture.submit, contents=bad
            )
            assert_no_durable_writes(self, self.fixture)

    def test_submit_reports_typed_validation_error(self):
        with self.assertRaises(ManualBackupSubmissionError) as raised:
            self.fixture.submit(filename="../secret")
        self.assertIsInstance(raised.exception, ManualBackupSubmissionValidationError)

    def test_submit_requires_authorized_target(self):
        for username, role in (
            (None, ROLE_OPERATOR),
            ("", ROLE_OPERATOR),
            ("  ", ROLE_OPERATOR),
            ("op-1", "guest"),
        ):
            with self.subTest(username=username, role=role):
                self.assertRaises(
                    ManualBackupSubmissionAccessDeniedError,
                    self.fixture.service.submit,
                    username,
                    role,
                    TARGET_ID,
                    CONTENTS,
                    **submit_kwargs(),
                )
        for username, role, target_id in (
            ("op-9", ROLE_OPERATOR, TARGET_ID),
            ("op-1", ROLE_VIEWER, TARGET_ID),
            ("op-1", ROLE_OPERATOR, "target-2"),
        ):
            self.assertEqual(
                self.fixture.service.submit(
                    username, role, target_id, CONTENTS, **submit_kwargs()
                ),
                None,
            )
        self.assertEqual(self.fixture.ops(), [])
        self.assertEqual(self.fixture.jobs.list(), [])
        self.assertEqual(self.fixture.staging.purge(), 0)

    def test_submit_admin_bypass_enqueues(self):
        self.assertNotEqual(
            self.fixture.service.submit(
                "root", ROLE_ADMIN, TARGET_ID, CONTENTS, **submit_kwargs()
            ),
            None,
        )

    def test_submit_rejects_disabled_target(self):
        fixture = CoordinatorFixture(target={"enabled": False})
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        self.assertEqual(fixture.ops(), [])
        self.assertEqual(fixture.staging.purge(), 0)

    def test_submit_requires_eligible_assigned_worker(self):
        fixture = CoordinatorFixture(
            extra_failures={"eligibility": {"result": False}}
        )
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        self.assertEqual(fixture.eligibility.calls, [WORKER_ID])
        self.assertEqual(fixture.ops(), [])
        self.assertEqual(fixture.staging.purge(), 0)

        raising = CoordinatorFixture(
            extra_failures={"eligibility": {"error": ValueError("worker is not eligible")}}
        )
        self.assertRaises(ManualBackupSubmissionUnavailableError, raising.submit)
        self.assertEqual(raising.eligibility.calls, [WORKER_ID])
        self.assertEqual(raising.ops(), [])
        self.assertEqual(raising.staging.purge(), 0)

    def test_submit_resolves_fingerprint_with_target_record(self):
        self.fixture.submit()
        self.assertEqual(self.fixture.resolver.calls, [self.fixture.target])

    def test_submit_fails_closed_when_fingerprint_validation_fails(self):
        fixture = CoordinatorFixture()
        fixture.resolver.error = ManualBackupTargetUnavailable(
            "storage configuration no longer validates"
        )
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        self.assertEqual(fixture.ops(), [])
        self.assertEqual(fixture.jobs.list(), [])
        self.assertEqual(fixture.staging.purge(), 0)

        fixture = CoordinatorFixture()
        fixture.resolver.value = "not-a-fingerprint"
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        self.assertEqual(fixture.ops(), [])
        self.assertEqual(fixture.jobs.list(), [])
        self.assertEqual(fixture.staging.purge(), 0)

    def test_submit_staging_quota_rejection_writes_nothing(self):
        small = ManualBackupStaging(
            max_total_bytes=len(CONTENTS) - 1, max_entries=1, ttl_seconds=900
        )
        fixture = CoordinatorFixture(staging=small)
        self.assertRaises(ManualBackupSubmissionCapacityError, fixture.submit)
        self.assertEqual(len(fixture.jobs.list()), 0)
        self.assertEqual(fixture.staging.purge(), 0)

        recording = CoordinatorFixture(
            staging_kwargs={
                "max_total_bytes": len(CONTENTS) - 1,
                "max_entries": 1,
                "ttl_seconds": 900,
            }
        )
        self.assertRaises(ManualBackupSubmissionCapacityError, recording.submit)
        self.assertEqual([name for name, _ in recording.ops()], ["stage"])
        self.assertEqual(len(recording.jobs.list()), 0)
        self.assertEqual(recording.staging.purge(), 0)

    def test_submit_rolls_back_stage_when_submission_registration_conflicts(self):
        fixture = CoordinatorFixture(
            extra_failures={
                "register_failure": ManualBackupVersionJobIdInUseError(
                    "a submission already exists under this job ID"
                )
            }
        )
        self.assertRaises(ManualBackupSubmissionConflictError, fixture.submit)
        staged_job_id = [value for name, value in fixture.ops() if name == "stage"][0]
        self.assertEqual(
            fixture.ops(),
            [
                ("stage", staged_job_id),
                ("register", staged_job_id),
                ("discard", staged_job_id),
            ],
        )
        self.assertEqual(len(fixture.jobs.list()), 0)
        self.assertIsNone(fixture.versions.get_submission(staged_job_id))
        self.assertEqual(fixture.staging.purge(), 0)

    def test_submit_rolls_back_and_fails_closed_when_enqueue_fails(self):
        fixture = CoordinatorFixture(extra_failures={"save_failure": OSError("disk")})
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        staged_job_id = [value for name, value in fixture.ops() if name == "stage"][0]
        self.assertEqual(
            fixture.ops(),
            [
                ("stage", staged_job_id),
                ("register", staged_job_id),
                ("save", staged_job_id),
                ("discard", staged_job_id),
                ("discard_pending", staged_job_id),
            ],
        )
        self.assertEqual(len(fixture.jobs.list()), 0)
        self.assertIsNone(fixture.staging.read(staged_job_id, TARGET_ID, WORKER_ID))
        self.assertIsNone(fixture.versions.get_submission(staged_job_id))

    def test_submit_enqueue_rollback_deletes_only_its_own_metadata(self):
        keeper = "job-keep"
        fixture = CoordinatorFixture(extra_failures={"save_failure": OSError("disk")})
        # Pre-registered pending submission under a different job ID must survive.
        InMemoryManualBackupVersionRepository.register(
            fixture.versions, pending_record(keeper)
        )
        self.assertIsNone(fixture.versions.get_submission("unused"))
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        self.assertIsNotNone(fixture.versions.get_submission(keeper))
        self.assertTrue(fixture.versions.get_submission(keeper).is_pending)

    def test_submit_allocates_distinct_job_identifiers(self):
        first = self.fixture.submitted(contents=b"one")
        second = self.fixture.submitted(contents=b"two")
        self.assertNotEqual(first, second)
        self.assertIsNotNone(self.fixture.versions.get_submission(first))
        self.assertIsNotNone(self.fixture.versions.get_submission(second))

    def test_submit_never_places_export_bytes_in_stored_job_fields(self):
        job_id = self.fixture.submitted()
        job = self.fixture.jobs.get(job_id)
        self.assertEqual(job.payload, {})
        self.assertEqual(job.log_lines, [])
        self.assertIsNone(job.result_summary)
        self.assertNotIn(CONTENT_IDENTITY, job_blob(job))
        claimed_job = self.fixture.claim(job_id)
        self.assertNotIn(CONTENT_IDENTITY, job_blob(claimed_job))
        summary = claimed_job.result_summary or {}
        self.assertNotIn(CONTENT_IDENTITY, json.dumps(summary, default=str))


class SubmitRollbackRobustnessTests(unittest.TestCase):
    """Rollback ownership and error-suppression regressions.

    The staged bytes must be released on every post-stage error, pending
    metadata may be deleted only for a known-successful registration, and
    rollback repository errors must never mask the typed failure.
    """

    def test_unexpected_registration_error_releases_stage_and_fails_closed(self):
        """Ambiguous register outcome: stage released, pending metadata kept
        (ownership unproven) but inert, typed failure, no exception leak."""

        class PersistingThenRaisingVersions(FlakyVersionRepository):
            def register(self, record):
                super().register(record)
                raise sqlite3.OperationalError("disk")

        fixture = CoordinatorFixture(
            versions_factory=lambda journal: PersistingThenRaisingVersions(journal)
        )
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        staged_job_id = [value for name, value in fixture.ops() if name == "stage"][0]
        self.assertIsNone(fixture.staging.read(staged_job_id, TARGET_ID, WORKER_ID))
        # No manual_backup.write job exists, so any dangling pending record is
        # inert and unpublished; and it was never deleted (ownership unproven).
        self.assertEqual(len(fixture.jobs.list()), 0)
        self.assertIsNotNone(fixture.versions.get_submission(staged_job_id))
        self.assertEqual(
            fixture.ops(),
            [
                ("stage", staged_job_id),
                ("register", staged_job_id),
                ("discard", staged_job_id),
                ("read", staged_job_id),
            ],
        )

    def test_rollback_metadata_delete_error_is_suppressed_after_stage_release(self):
        """A failing pending-metadata rollback must not mask the typed failure."""
        fixture = CoordinatorFixture(
            extra_failures={
                "save_failure": OSError("disk"),
                "discard_pending_failure": sqlite3.OperationalError("disk"),
            }
        )
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        staged_job_id = [value for name, value in fixture.ops() if name == "stage"][0]
        self.assertIsNone(fixture.staging.read(staged_job_id, TARGET_ID, WORKER_ID))
        self.assertEqual(len(fixture.jobs.list()), 0)

    def test_stage_release_error_is_suppressed_and_typed_failure_surfaces(self):
        fail_discard = sqlite3.OperationalError("disk")
        fixture = CoordinatorFixture(
            staging_kwargs={"fail_discard_with": fail_discard},
            extra_failures={"save_failure": OSError("disk")},
        )
        self.assertRaises(ManualBackupSubmissionUnavailableError, fixture.submit)
        self.assertEqual(len(fixture.jobs.list()), 0)
        self.assertEqual(
            [name for name, _ in fixture.ops()],
            ["stage", "register", "save", "discard", "discard_pending"],
        )


class ReadRevalidationTests(unittest.TestCase):
    """Fresh-state re-checks immediately before the staged bytes are read.

    Fingerprint revalidation can take time; an initially live lease may
    expire, be reassigned or lose its submission or validated target during
    the resolver call, and every such mid-read change must fail closed.
    """

    def setUp(self):
        self.fixture = CoordinatorFixture()
        self.job = self.fixture.claimed()
        self.job_id = self.job.id
        self.token = self.job.lease_token
        self.fixture.live_now()

    def read(self):
        return self.fixture.service.read_for_worker(WORKER_ID, self.job_id, self.token)

    def run_mid_resolution(self, side_effect, *, undo=None):
        self.assertEqual(self.read(), CONTENTS)
        self.fixture.resolver.side_effect = side_effect
        self.assertIsNone(self.read())
        if undo is None:
            return
        undo()
        self.fixture.resolver.side_effect = None
        self.assertEqual(self.read(), CONTENTS)

    def test_read_stays_live_when_revalidation_interval_changes_nothing(self):
        self.fixture.resolver.side_effect = lambda: self.fixture.live_now()
        self.assertEqual(self.read(), CONTENTS)

    def test_read_fails_closed_when_lease_expires_during_revalidation(self):
        shifted = self.job.lease_expires_at + timedelta(seconds=1)

        def expire_lease_during_resolution():
            self.fixture.clock.value = shifted

        # The wall-time lease deadline is intact, so a live clock revives the
        # read; the expired-deadline gate is what failed mid-resolution.
        self.run_mid_resolution(
            expire_lease_during_resolution, undo=self.fixture.live_now
        )

    def test_read_fails_closed_when_job_is_replaced_during_revalidation(self):
        replacement = dataclasses.replace(
            self.fixture.jobs.get(self.job_id), owner_worker_id="worker-2"
        )
        self.run_mid_resolution(
            lambda: self.fixture.jobs.save(replacement),
            undo=lambda: self.fixture.jobs.save(
                dataclasses.replace(replacement, owner_worker_id=WORKER_ID)
            ),
        )

    def test_read_fails_closed_when_submission_confirmed_during_revalidation(self):
        self.run_mid_resolution(
            lambda: self.fixture.versions.confirm(
                self.job_id, "c" * 64, datetime.now(timezone.utc)
            )
        )

    def test_read_fails_closed_when_target_changes_during_revalidation(self):
        self.run_mid_resolution(
            lambda: self.fixture.target_repo.save(target_record(worker_id="worker-2")),
            undo=lambda: self.fixture.target_repo.save(target_record()),
        )

    def test_read_fails_closed_when_dependency_errors_mid_read(self):
        fixture = CoordinatorFixture(
            extra_failures={
                "get_submission_failure_call": 2,
                "get_submission_failure": sqlite3.OperationalError("disk"),
            }
        )
        fixture.claimed()
        fixture.live_now()
        job = fixture.jobs.get(
            [value for name, value in fixture.ops() if name == "register"][0]
        )
        self.assertIsNone(
            fixture.service.read_for_worker(WORKER_ID, job.id, job.lease_token)
        )


class ReadContractTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CoordinatorFixture()

    def claim_and_read(self):
        job = self.fixture.claimed()
        self.fixture.live_now()
        return (
            self.fixture.service.read_for_worker(WORKER_ID, job.id, job.lease_token),
            job,
        )

    def test_read_returns_exact_bytes_for_owner_with_live_lease(self):
        payload, job = self.claim_and_read()
        self.assertEqual(payload, CONTENTS)
        self.assertEqual(job.status, JobStatus.IN_PROGRESS)

    def test_read_retry_under_same_live_lease_is_stable(self):
        payload, job = self.claim_and_read()
        self.assertEqual(payload, CONTENTS)
        self.assertEqual(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, job.lease_token),
            CONTENTS,
        )

    def test_read_denied_paths_return_uniform_none(self):
        job = self.fixture.claimed()
        self.fixture.live_now()
        token = job.lease_token
        read = self.fixture.service.read_for_worker
        self.assertIsNone(read(WORKER_ID, "job-missing", token))
        self.assertIsNone(read("worker-2", job.id, token))
        self.assertIsNone(read(WORKER_ID, job.id, "wrong-token"))
        self.assertIsNone(read(WORKER_ID, "", token))
        self.assertIsNone(read("", job.id, token))
        self.assertIsNone(read(WORKER_ID, job.id, ""))
        self.assertIsNone(read(WORKER_ID, job.id, None))
        # Non-ASCII attacker-supplied tokens fail closed without raising.
        self.assertIsNone(read(WORKER_ID, job.id, "tökén"))

    def test_read_rejects_pending_job_before_claim(self):
        pending_job_id = self.fixture.submitted()
        self.fixture.live_now()
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, pending_job_id, "token")
        )

    def test_read_rejects_deadline_not_strictly_in_future(self):
        job = self.fixture.claimed()
        token = job.lease_token
        self.fixture.clock.value = job.lease_expires_at
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, token)
        )
        self.fixture.clock.value = job.lease_expires_at + timedelta(seconds=1)
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, token)
        )
        self.fixture.live_now()
        self.assertEqual(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, token), CONTENTS
        )

    def test_read_rejects_missing_lease_deadline(self):
        job = self.fixture.claimed()
        self.fixture.jobs.save(dataclasses.replace(job, lease_expires_at=None))
        self.fixture.live_now()
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, job.lease_token)
        )

    def test_read_rejects_owner_mismatch(self):
        job = self.fixture.claimed()
        self.fixture.jobs.save(dataclasses.replace(job, owner_worker_id="worker-2"))
        self.fixture.live_now()
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, job.lease_token)
        )

    def test_read_rejects_terminal_status(self):
        job = self.fixture.claimed()
        self.fixture.jobs.save(
            dataclasses.replace(
                job,
                status=JobStatus.SUCCEEDED,
                lease_token=None,
                lease_expires_at=None,
                owner_worker_id=None,
            )
        )
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, "x" * 20)
        )

    def test_read_rejects_non_manual_command_job(self):
        self.fixture.versions.register(pending_record("job-other-command"))
        self.assertTrue(
            self.fixture.staging.register(
                "job-other-command", TARGET_ID, WORKER_ID, b"manual-other"
            )
        )
        job = self.fixture.claimed()
        lease_now = datetime.now(timezone.utc).replace(tzinfo=None)
        leased = dataclasses.replace(
            job,
            id="job-other-command",
            command="backup.run",
            status=JobStatus.IN_PROGRESS,
            owner_worker_id=WORKER_ID,
            lease_token="lease-token-x",
            lease_issued_at=lease_now,
            lease_expires_at=lease_now + timedelta(seconds=300),
        )
        self.fixture.jobs.save(leased)
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, "job-other-command", "lease-token-x")
        )
        # Control: identical conditions with the manual command return bytes.
        manual = dataclasses.replace(
            leased, id=job.id, command=MANUAL_BACKUP_WRITE_COMMAND
        )
        self.fixture.jobs.save(manual)
        self.fixture.live_now()
        self.assertEqual(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, "lease-token-x"),
            CONTENTS,
        )

    def test_read_rejects_when_submission_missing(self):
        job = self.fixture.claimed()
        self.fixture.live_now()
        token = job.lease_token
        self.assertTrue(self.fixture.versions.discard_pending(job.id))
        self.assertIsNone(self.fixture.service.read_for_worker(WORKER_ID, job.id, token))

    def test_read_rejects_when_submission_not_pending(self):
        fixture = CoordinatorFixture()
        job_id = fixture.claimed_job_id()
        fixture.versions.confirm(
            job_id, "c" * 64, datetime(2025, 3, 1, 13, 0, 0, tzinfo=timezone.utc)
        )
        fixture.live_now()
        confirmed_job = fixture.jobs.get(job_id)
        self.assertIsNone(
            fixture.service.read_for_worker(
                WORKER_ID, job_id, confirmed_job.lease_token
            )
        )

    def test_read_fails_closed_when_staged_bytes_missing(self):
        job = self.fixture.claimed()
        self.fixture.staging.discard(job.id, TARGET_ID, WORKER_ID)
        self.fixture.live_now()
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, job.lease_token)
        )

    def test_read_fails_closed_when_target_missing(self):
        job = self.fixture.claimed()
        self.fixture.target_repo.drop(TARGET_ID)
        self.fixture.live_now()
        self.assertIsNone(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, job.lease_token)
        )

    def test_read_fails_closed_when_target_disabled_and_recovers(self):
        job = self.fixture.claimed()
        self.fixture.live_now()
        token = job.lease_token
        self.assertEqual(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, token), CONTENTS
        )
        self.fixture.target_repo.save(target_record(enabled=False))
        self.assertIsNone(self.fixture.service.read_for_worker(WORKER_ID, job.id, token))
        self.fixture.target_repo.save(target_record())
        self.assertEqual(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, token), CONTENTS
        )

    def test_read_fails_closed_when_target_worker_changes(self):
        job = self.fixture.claimed()
        self.fixture.live_now()
        token = job.lease_token
        self.fixture.target_repo.save(target_record(worker_id="worker-2"))
        self.assertIsNone(self.fixture.service.read_for_worker(WORKER_ID, job.id, token))
        self.assertIsNone(self.fixture.service.read_for_worker("worker-2", job.id, token))

    def test_read_fails_closed_when_repository_fingerprint_changes_or_breaks(self):
        job = self.fixture.claimed()
        self.fixture.live_now()
        token = job.lease_token
        self.fixture.resolver.value = FINGERPRINT_OTHER
        self.assertIsNone(self.fixture.service.read_for_worker(WORKER_ID, job.id, token))
        self.fixture.resolver.value = "not-hex"
        self.assertIsNone(self.fixture.service.read_for_worker(WORKER_ID, job.id, token))
        self.fixture.resolver.error = RuntimeError("configuration vanished")
        self.assertIsNone(self.fixture.service.read_for_worker(WORKER_ID, job.id, token))
        self.fixture.resolver.error = None
        self.fixture.resolver.value = FINGERPRINT
        self.assertEqual(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, token), CONTENTS
        )

    def test_read_does_not_touch_staging_before_gates_pass(self):
        job = self.fixture.claimed()
        self.fixture.live_now()
        self.fixture.journal.clear()
        self.fixture.service.read_for_worker(WORKER_ID, job.id, "wrong-token")
        self.assertEqual([name for name, _ in self.fixture.ops()], [])

    def test_read_uses_exact_stage_triple(self):
        job = self.fixture.claimed()
        self.fixture.live_now()
        self.assertEqual(
            self.fixture.staging.read(job.id, TARGET_ID, "worker-2"), None
        )
        self.assertEqual(
            self.fixture.service.read_for_worker(WORKER_ID, job.id, job.lease_token),
            CONTENTS,
        )


class MaintenanceContractTests(unittest.TestCase):
    def test_purge_delegates_to_staging_only(self):
        staging_clock = FixedClock(0.0)
        fixture = CoordinatorFixture(
            staging=ManualBackupStaging(ttl_seconds=1, clock=staging_clock)
        )
        job_id = fixture.submitted()
        staging_clock.value = 2.0
        self.assertEqual(fixture.service.purge(), 1)
        self.assertIsNone(fixture.staging.read(job_id, TARGET_ID, WORKER_ID))

    def test_write_command_constant_shape(self):
        self.assertEqual(MANUAL_BACKUP_WRITE_COMMAND, "manual_backup.write")


def _probe_held():
    """True only when another thread currently holds the shared lock.

    The RLock is reentrant for the enqueue thread itself, so the probe tries
    the acquire from a helper thread and only a failed acquire (a held lock)
    counts as held.
    """

    observed = {}

    def probe():
        acquired = MANUAL_TARGET_LIFECYCLE_LOCK.acquire(blocking=False)
        observed["free"] = acquired
        if acquired:
            MANUAL_TARGET_LIFECYCLE_LOCK.release()

    probe_thread = threading.Thread(target=probe)
    probe_thread.start()
    probe_thread.join(5)
    return not observed.get("free", True)


class ManualSubmissionLifecycleLockTests(unittest.TestCase):
    """The manual submission enqueue runs inside the shared target lifecycle
    lock: from target revalidation through the durable job write, so a
    concurrent guarded delete can never split the check and the enqueue."""

    def test_enqueue_holds_the_shared_lifecycle_lock_until_the_durable_write(self):
        fixture = CoordinatorFixture()
        observed = {}

        class LockProbeVersions(FlakyVersionRepository):
            def register(self, record):
                observed["held_at_register"] = _probe_held()
                return super().register(record)

            def discard_pending(self, job_id):
                observed["held_at_rollback"] = _probe_held()
                return super().discard_pending(job_id)

        class LockProbeJobs(RecordingJobRepository):
            def save(self, job):
                observed["held_at_save"] = _probe_held()
                return super().save(job)

        fixture.versions = LockProbeVersions(fixture.journal)
        fixture.service.versions = fixture.versions
        fixture.jobs = LockProbeJobs(fixture.journal)
        fixture.service.jobs = fixture.jobs
        job_id = fixture.submit()
        self.assertIsInstance(job_id, str)
        self.assertTrue(observed.get("held_at_register"))
        self.assertTrue(observed.get("held_at_save"))

    def test_the_lock_is_free_again_immediately_after_the_enqueue_returns(self):
        fixture = CoordinatorFixture()
        fixture.submit()
        self.assertTrue(
            MANUAL_TARGET_LIFECYCLE_LOCK.acquire(blocking=False),
            "nothing outside the enqueue span holds the shared lock",
        )
        MANUAL_TARGET_LIFECYCLE_LOCK.release()

    def test_a_deleted_target_gives_a_uniform_miss_with_no_durable_writes(self):
        fixture = CoordinatorFixture()
        fixture.targets.drop(TARGET_ID)
        fixture.target_repo.drop(TARGET_ID)
        result = fixture.submit()
        self.assertIsNone(result)
        assert_no_durable_writes(self, fixture)
        self.assertEqual(fixture.jobs.list(), [])
        self.assertEqual(fixture.versions.list_confirmed(TARGET_ID), [])


if __name__ == "__main__":
    unittest.main()
