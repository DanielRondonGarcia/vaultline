"""Terminal confirmation and publication contract for manual backup versions (T10, S2/S4/S6).

A manual version is published exactly once: only a succeeded
``manual_backup.write`` job reporting an exact full snapshot ID confirms its
still-pending submission, and only while the same, still-enabled target keeps
its current validated repository identity. Unknown jobs, failed or reconciled
jobs, malformed snapshot reports, changed repository identities and
reassigned or disabled targets are silent no-ops, and a confirmed version is
never rewritten. The confirmation hook follows the existing
``update_job_status`` flow without changing any generic update behavior, and
the manual worker environment is resolved at dispatch through the Control
Plane's existing runtime-dependency path. No export bytes, credentials or
snapshot IDs are exposed in confirmation logs.
"""

import base64
import email
import io
import json
import threading
import unittest

from unittest.mock import patch
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from cryptography.fernet import Fernet

from src.control_plane.application.services.control_plane_service import (
    ControlPlaneService,
)
from src.control_plane.application.ports.manual_backup_versions import (
    ManualBackupVersionConfirmationConflictError,
)
from src.control_plane.application.services.manual_backup_confirmation import (
    ManualBackupConfirmationService,
    install_manual_backup_confirmation_hook,
    resolve_manual_backup_worker_environment,
)
from src.control_plane.application.services.manual_backup_submissions import (
    ManualBackupSubmissionService,
    ManualBackupSubmissionUnavailableError,
)
from src.control_plane.application.services.manual_backup_staging import (
    ManualBackupStaging,
)
from src.control_plane.application.services.manual_backup_targets import (
    ManualBackupTargetDeleteBlocked,
    ManualBackupTargetService,
)
from src.control_plane.application.services import manual_backup_transfer_runtime as transfer_runtime
from src.control_plane.application.services.manual_backup_transfer_runtime import (
    MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY,
    MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE,
    build_manual_backup_transfer_runtime,
    resolve_manual_backup_repository_identity,
)
from src.control_plane.auth import ROLE_ADMIN
from src.control_plane.domain.manual_backup_versions import ManualBackupVersionRecord
from src.control_plane.domain.models import (
    JobRecord,
    JobStatus,
    SecretRecord,
    SettingsRecord,
)
from src.control_plane.infrastructure.repositories.in_memory import (
    InMemoryInventoryRepository,
    InMemoryJobRepository,
    InMemoryRetentionPolicyRepository,
    InMemorySecretRepository,
    InMemorySettingsRepository,
    InMemorySnapshotRepository,
    InMemoryStorageProfileRepository,
    InMemoryTargetRepository,
    InMemoryTargetStatsRepository,
    InMemoryWorkerRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_targets import (
    InMemoryManualBackupTargetRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_versions import (
    InMemoryManualBackupVersionRepository,
)
from src.control_plane.infrastructure.security.secret_codec import SecretCodec
from src.control_plane.manual_backup_transfer_http import (
    MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES,
    ManualBackupTransferHTTPMixin,
    _encode_manual_environment_header,
)
from src.manual_backup_limits import MANUAL_BACKUP_WRITE_COMMAND

WORKER_ID = "worker-a"
LEASE_TOKEN = "lease-token-1"
TARGET_ID = "manual-target-1"
JOB_ID = "manual-job-1"
SNAPSHOT_ID = "a" * 64
OTHER_SNAPSHOT_ID = "b" * 64
PASSWORD = "manual-password-1"
REPOSITORY = "rclone:manual-remote:manual-repo"
CONF_CONTENT = "[remote]\ntype = local\n"
DERIVED_REMOTE_ALIAS = "remote"
DERIVED_SETTINGS_BASE = "/vaultline/manual-testing"
CONTENTS = b"export-data-\x00\x80\xff\r\n"
NOW = datetime(2025, 3, 1, 12, 30, 0, tzinfo=timezone.utc)
CONFIRMED_AT = datetime(2025, 3, 1, 13, 45, 0, tzinfo=timezone.utc)
CONFIRMATION_LOGGER = "src.control_plane.application.services.manual_backup_confirmation"


class FixedClock:
    def __init__(self, value=CONFIRMED_AT):
        self.value = value

    def __call__(self):
        return self.value


class ConflictingConfirmVersions(InMemoryManualBackupVersionRepository):
    """A version store whose confirm always refuses (a conflicting racing outcome)."""

    def __init__(self, inner):
        self.inner = inner

    def register(self, record):
        return self.inner.register(record)

    def get_submission(self, job_id):
        return self.inner.get_submission(job_id)

    def confirm(self, job_id, snapshot_id, confirmed_at):
        raise ManualBackupVersionConfirmationConflictError(
            "an already confirmed job keeps its initial outcome"
        )

    def discard_pending(self, job_id):
        return self.inner.discard_pending(job_id)

    def list_confirmed(self, target_id):
        return self.inner.list_confirmed(target_id)

    def get_confirmed(self, target_id, job_id):
        return self.inner.get_confirmed(target_id, job_id)


class ManualBackupFixture:
    """Real in-memory Control Plane collaborators for the confirmation flow."""

    def __init__(self, confirmed_at=CONFIRMED_AT, with_rclone_conf=True, derived=False):
        self.cp = ControlPlaneService(
            worker_repository=InMemoryWorkerRepository(),
            inventory_repository=InMemoryInventoryRepository(),
            target_repository=InMemoryTargetRepository(),
            job_repository=InMemoryJobRepository(),
            storage_profile_repository=InMemoryStorageProfileRepository(),
            secret_repository=InMemorySecretRepository(),
            snapshot_repository=InMemorySnapshotRepository(),
            retention_policy_repository=InMemoryRetentionPolicyRepository(),
            target_stats_repository=InMemoryTargetStatsRepository(),
            secret_codec=SecretCodec(Fernet.generate_key()),
            settings_repository=InMemorySettingsRepository(),
        )
        self.cp.register_worker(WORKER_ID, "host", worker_id=WORKER_ID)
        self.cp.heartbeat(WORKER_ID)
        self.password_secret = self.cp.secret_repository.save(
            SecretRecord(name="manual-restic-password", scope="storage_profiles", secret_type="generic",
                         ciphertext=self.cp.secret_codec.encrypt(PASSWORD))
        )
        if derived:
            # S1: an rclone storage profile without any direct RESTIC_REPOSITORY
            # declaration: the repository is derived from the profile's own
            # rclone.conf remote alias, the Settings base path and the target id.
            profile_conf_secret = self.cp.secret_repository.save(
                SecretRecord(name="profile-rclone-conf", scope="storage_profiles", secret_type="file",
                             ciphertext=self.cp.secret_codec.encrypt(CONF_CONTENT))
            )
            self.profile = self.cp.create_storage_profile(
                name="manual-profile",
                backend_type="rclone",
                environment={},
                secret_refs={},
                file_secret_refs={"/run/secrets/rclone.conf": profile_conf_secret.id},
            )
            # Settings supply the repository base and the default password
            # reference (profile precedence leaves the profile ref absent here).
            self.cp.settings_repository.save(
                SettingsRecord(
                    restic_repository_base="/vaultline/manual-testing",
                    restic_password_secret_id=self.password_secret.id,
                )
            )
        else:
            self.profile = self.cp.create_storage_profile(
                name="manual-profile",
                backend_type="rclone",
                environment={"RESTIC_REPOSITORY": REPOSITORY},
                secret_refs={"RESTIC_PASSWORD": self.password_secret.id},
            )
            if with_rclone_conf:
                self.conf_secret = self.cp.secret_repository.save(
                    SecretRecord(name="rclone-conf", scope="global_settings", secret_type="generic",
                                 ciphertext=self.cp.secret_codec.encrypt(CONF_CONTENT))
                )
                self.cp.settings_repository.save(SettingsRecord(rclone_conf_secret_id=self.conf_secret.id))
        self.settings_base = DERIVED_SETTINGS_BASE
        self.target_service = ManualBackupTargetService(
            manual_targets=InMemoryManualBackupTargetRepository(),
            workers=self.cp.worker_repository,
            storage_profiles=self.cp.storage_profile_repository,
            retention_policies=self.cp.retention_policy_repository,
            secrets=self.cp.secret_repository,
            legacy_targets=self.cp.target_repository,
            profile_rclone_remote_resolver=self._profile_remote_alias,
            settings_provider=self.cp.get_settings,
            legacy_effective_repository_resolver=self._legacy_effective_repository,
        )
        self.target = self.target_service.create_target(
            "admin", ROLE_ADMIN, name="edge", worker_id=WORKER_ID, storage_profile_id=self.profile.id
        )
        self.versions = InMemoryManualBackupVersionRepository()
        self.clock = FixedClock(confirmed_at)
        self.fingerprint = lambda target: resolve_manual_backup_repository_identity(
            self.target_service, target
        )
        self.confirmation = ManualBackupConfirmationService(
            jobs=self.cp.job_repository,
            versions=self.versions,
            targets=self.target_service,
            repository_fingerprint=self.fingerprint,
            clock=self.clock,
        )

    def register_pending(self, job_id=JOB_ID, fingerprint=None):
        self.versions.register(
            ManualBackupVersionRecord(
                job_id=job_id,
                target_id=self.target.id,
                uploader_username="op-1",
                filename="edge.cfg",
                repository_fingerprint=fingerprint or self.fingerprint(self.target),
                submitted_at=NOW,
            )
        )

    def derived_repository(self, target=None):
        """The exact derived repository for this fixture's derived target."""
        target = target or self.target
        return f"rclone:{DERIVED_REMOTE_ALIAS}:{self.settings_base}/manual-targets/{target.id}"

    def _profile_remote_alias(self, profile):
        """The shared Control Plane resolution, reduced to the alias only."""
        resolved = self.cp._profile_rclone_remote(profile)
        return resolved["remote_name"] if resolved else None

    def _legacy_effective_repository(self, legacy_target):
        """The shared Control Plane resolution over a legacy target record."""
        repository, _ = self.cp._resolve_effective_repository(legacy_target)
        return repository if isinstance(repository, str) and repository.strip() else None

    def create_manual_job(self, job_id=JOB_ID, status=JobStatus.IN_PROGRESS, **overrides):
        fields = dict(
            id=job_id,
            worker_id=WORKER_ID,
            command=MANUAL_BACKUP_WRITE_COMMAND,
            payload={},
            requested_by="manual_backups",
            target_id=None,
            trigger="manual_backups",
            status=status,
            owner_worker_id=WORKER_ID,
            lease_token="lease-token-1",
        )
        fields.update(overrides)
        return self.cp.job_repository.save(JobRecord(**fields))

    def mark_succeeded(self, job, snapshot_id=SNAPSHOT_ID):
        summary = {"state": "succeeded"}
        if snapshot_id is not None:
            summary = {"snapshot_id": snapshot_id, "state": "succeeded"}
        job.status = JobStatus.SUCCEEDED
        job.result_summary = summary
        return job

    def observe(self, job=None):
        return self.confirmation.observe_terminal(job or self.cp.job_repository.get(JOB_ID))


class ConfirmSucceededManualJobTests(unittest.TestCase):
    def test_confirmed_terminal_report_publishes_the_version_once(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        job = fixture.mark_succeeded(fixture.cp.job_repository.get(JOB_ID))

        with self.assertNoLogs(CONFIRMATION_LOGGER):
            fixture.observe()
        record = fixture.versions.get_submission(JOB_ID)
        self.assertFalse(record.is_pending)
        self.assertEqual(record.snapshot_id, SNAPSHOT_ID)
        self.assertEqual(record.confirmed_at, CONFIRMED_AT)

        # A repeated terminal observation is an idempotent safe no-op.
        fixture.observe(job)
        after = fixture.versions.get_submission(JOB_ID)
        self.assertEqual((after.snapshot_id, after.confirmed_at), (SNAPSHOT_ID, CONFIRMED_AT))

    def test_non_manual_commands_never_confirm_anything(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        legacy = fixture.create_manual_job(job_id="legacy-job-1", command="backup.run", target_id="target-b")
        fixture.mark_succeeded(legacy)

        fixture.observe(legacy)
        fixture.observe()
        self.assertTrue(fixture.versions.get_submission(JOB_ID).is_pending)

    def test_missing_malformed_or_failed_snapshot_reports_are_ignored(self):
        reports = (
            {"snapshot_id": "aabbccdd", "state": "succeeded"},
            {"state": "failed"},
            {"snap_id": SNAPSHOT_ID},
            None,
        )
        for report in reports:
            with self.subTest(summary=report):
                fixture = ManualBackupFixture()
                fixture.create_manual_job()
                fixture.register_pending()
                job = fixture.mark_succeeded(fixture.cp.job_repository.get(JOB_ID), snapshot_id=None)
                job.result_summary = report
                fixture.observe(job)
                self.assertTrue(fixture.versions.get_submission(JOB_ID).is_pending)

    def test_a_failed_job_is_never_confirmed(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        job = fixture.cp.job_repository.get(JOB_ID)
        job.status = JobStatus.FAILED
        job.result_summary = {"state": "failed"}
        fixture.observe(job)
        self.assertTrue(fixture.versions.get_submission(JOB_ID).is_pending)

    def test_confirmation_mutation_cannot_cross_a_running_delete_guard(self):
        """The terminal publish participates in the same single-deployment
        lifecycle lock as the guarded delete: while the delete guard is
        reading its (pending-first, then confirmed) snapshot, no version can
        be published mid-guard, so the guard answers for the exact state it
        observed and a confirmed version always takes its own 409 code."""
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        fixture.mark_succeeded(fixture.cp.job_repository.get(JOB_ID))
        delete_service = ManualBackupTargetService(
            manual_targets=fixture.target_service.manual_targets,
            workers=fixture.cp.worker_repository,
            storage_profiles=fixture.cp.storage_profile_repository,
            retention_policies=fixture.cp.retention_policy_repository,
            secrets=fixture.cp.secret_repository,
            legacy_targets=fixture.cp.target_repository,
            manual_versions=fixture.versions,
            manual_jobs=fixture.cp.job_repository,
        )
        guard_started = threading.Event()
        publish_started = threading.Event()
        probe = {"publish_crossed_guard": False}
        original_pending = fixture.versions.list_pending_job_ids
        original_confirmed = fixture.versions.list_confirmed
        original_confirm = fixture.versions.confirm

        def list_pending_job_ids(target_id):
            guard_started.set()
            return original_pending(target_id)

        def list_confirmed(target_id):
            # Either read order must work: the publish attempt is given one
            # bounded chance to slip in between the guard's version reads.
            guard_started.set()
            probe["publish_crossed_guard"] = publish_started.wait(timeout=1.0)
            return original_confirmed(target_id)

        def confirm(job_id, snapshot_id, confirmed_at):
            publish_started.set()
            return original_confirm(job_id, snapshot_id, confirmed_at)

        fixture.versions.list_pending_job_ids = list_pending_job_ids
        fixture.versions.list_confirmed = list_confirmed
        fixture.versions.confirm = confirm

        confirmed = threading.Event()

        def confirm_late():
            guard_started.wait(5)
            fixture.observe()
            confirmed.set()

        confirmer = threading.Thread(target=confirm_late)
        confirmer.start()
        delete_outcome = {}
        try:
            delete_service.delete_target("admin", ROLE_ADMIN, fixture.target.id)
            delete_outcome["result"] = "deleted"
        except ManualBackupTargetDeleteBlocked as blocked:
            delete_outcome["result"] = blocked.code
        self.assertEqual(
            delete_outcome["result"], "manual_backup_target_has_active_jobs"
        )
        self.assertFalse(
            probe["publish_crossed_guard"],
            "a version publication crossed the delete guard's version reads",
        )
        # Both deletes are refusals; the registry record always remains.
        self.assertIsNotNone(
            fixture.target_service.manual_targets.get(fixture.target.id)
        )
        confirmer.join(5)
        self.assertFalse(confirmer.is_alive())
        self.assertTrue(confirmed.is_set())
        published = fixture.versions.get_submission(JOB_ID)
        self.assertFalse(published.is_pending)
        self.assertEqual(published.snapshot_id, SNAPSHOT_ID)
        # Once published, only the confirmed-version code applies.
        with self.assertRaises(ManualBackupTargetDeleteBlocked) as second:
            delete_service.delete_target("admin", ROLE_ADMIN, fixture.target.id)
        self.assertEqual(second.exception.code, "manual_backup_target_has_versions")

    def test_target_deletion_keeps_failed_metadata_inert_and_confirms_nothing(self):
        """Deleting an unused target never erases attempts, never touches the
        profile, and leaves no path to an orphan confirmation: even a success
        that appears only after the deletion can never publish a version."""
        fixture = ManualBackupFixture()
        fixture.create_manual_job(status=JobStatus.FAILED)
        fixture.register_pending()
        delete_service = ManualBackupTargetService(
            manual_targets=fixture.target_service.manual_targets,
            workers=fixture.cp.worker_repository,
            storage_profiles=fixture.cp.storage_profile_repository,
            retention_policies=fixture.cp.retention_policy_repository,
            secrets=fixture.cp.secret_repository,
            legacy_targets=fixture.cp.target_repository,
            manual_versions=fixture.versions,
            manual_jobs=fixture.cp.job_repository,
        )
        delete_service.delete_target("admin", ROLE_ADMIN, fixture.target.id)
        self.assertIsNone(fixture.target_service.manual_targets.get(fixture.target.id))
        # The audit/version metadata stays exactly as it was, and no remote
        # data or profile record was touched.
        record = fixture.versions.get_submission(JOB_ID)
        self.assertIsNotNone(record)
        self.assertTrue(record.is_pending)
        self.assertEqual(record.target_id, fixture.target.id)
        self.assertEqual(fixture.versions.list_confirmed(fixture.target.id), [])
        self.assertEqual(fixture.cp.job_repository.get(JOB_ID).status, JobStatus.FAILED)
        self.assertIsNotNone(fixture.cp.storage_profile_repository.get(fixture.profile.id))
        self.assertIsNotNone(fixture.cp.secret_repository.get(fixture.password_secret.id))
        # A success recorded only after the deletion cannot create an orphan
        # confirmation: the gone target closes the confirmation gate.
        job = fixture.cp.job_repository.get(JOB_ID)
        fixture.mark_succeeded(job)
        fixture.observe(job)
        record = fixture.versions.get_submission(JOB_ID)
        self.assertTrue(record.is_pending)
        self.assertEqual(record.snapshot_id, None)

    def test_unknown_jobs_and_unregistered_outcomes_are_inert(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        stray = fixture.mark_succeeded(fixture.cp.job_repository.get(JOB_ID))
        # A succeeded manual job without a registered pending submission is inert.
        fixture.observe(stray)
        self.assertIsNone(fixture.versions.get_submission(JOB_ID))
        unknown = JobRecord(id="unknown-job-1", worker_id=WORKER_ID, command=MANUAL_BACKUP_WRITE_COMMAND)
        unknown.status = JobStatus.SUCCEEDED
        unknown.result_summary = {"snapshot_id": SNAPSHOT_ID, "state": "succeeded"}
        fixture.observe(unknown)
        self.assertIsNone(fixture.versions.get_submission("unknown-job-1"))

    def test_changed_repository_identity_never_confirms(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        profile = fixture.cp.storage_profile_repository.get(fixture.profile.id)
        fixture.cp.storage_profile_repository.save(
            replace(profile, environment={"RESTIC_REPOSITORY": "rclone:manual-remote:changed-repo"})
        )
        fixture.mark_succeeded(fixture.cp.job_repository.get(JOB_ID))
        fixture.observe()
        self.assertTrue(fixture.versions.get_submission(JOB_ID).is_pending)

    def test_disabled_or_reassigned_targets_never_confirm(self):
        for mutation in ("disable", "reassign"):
            with self.subTest(mutation=mutation):
                fixture = ManualBackupFixture()
                fixture.create_manual_job()
                fixture.register_pending()
                stored = fixture.target
                changed = (
                    replace(stored, enabled=False)
                    if mutation == "disable"
                    else replace(stored, worker_id="worker-b")
                )
                fixture.target_service.manual_targets.save(changed)
                fixture.mark_succeeded(fixture.cp.job_repository.get(JOB_ID))
                fixture.observe()
                self.assertTrue(fixture.versions.get_submission(JOB_ID).is_pending)

    def test_a_reconciled_expired_manual_job_is_never_confirmed(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job(lease_expires_at=NOW - timedelta(seconds=1))
        fixture.register_pending()
        self.assertGreaterEqual(fixture.cp.job_repository.reconcile_expired_leases(), 1)
        job = fixture.cp.job_repository.get(JOB_ID)
        self.assertNotEqual(job.status, JobStatus.SUCCEEDED)
        fixture.observe(job)
        self.assertTrue(fixture.versions.get_submission(JOB_ID).is_pending)

    def test_a_confirmed_version_is_never_rewritten(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        fixture.mark_succeeded(fixture.cp.job_repository.get(JOB_ID), snapshot_id=OTHER_SNAPSHOT_ID)
        fixture.observe()
        confirmed = fixture.versions.get_submission(JOB_ID)
        self.assertEqual(confirmed.snapshot_id, OTHER_SNAPSHOT_ID)

        # A later conflicting terminal outcome stays a safe no-op: the stored
        # version keeps its initial outcome.
        fixture.cp.job_repository.get(JOB_ID).result_summary = {"state": "succeeded"}
        fixture.observe()
        after = fixture.versions.get_submission(JOB_ID)
        self.assertEqual((after.snapshot_id, after.confirmed_at), (OTHER_SNAPSHOT_ID, CONFIRMED_AT))

    def test_a_conflicting_confirm_outcome_is_one_safe_static_error(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        service = ManualBackupConfirmationService(
            jobs=fixture.cp.job_repository,
            versions=ConflictingConfirmVersions(fixture.versions),
            targets=fixture.target_service,
            repository_fingerprint=fixture.fingerprint,
            clock=fixture.clock,
        )
        fixture.mark_succeeded(fixture.cp.job_repository.get(JOB_ID))
        with self.assertLogs(CONFIRMATION_LOGGER, level="ERROR") as logs:
            service.observe_terminal(fixture.cp.job_repository.get(JOB_ID))
        joined = "\n".join(entry.getMessage() for entry in logs.records)
        self.assertEqual(joined.strip(), "manual backup version confirmation failed (ManualBackupVersionConfirmationConflictError)")
        self.assertNotIn(PASSWORD, joined)
        self.assertNotIn(REPOSITORY, joined)
        self.assertTrue(fixture.versions.get_submission(JOB_ID).is_pending)

    def test_an_uppercase_snapshot_report_is_never_published(self):
        uppercase = "A" * 64
        fixture = ManualBackupFixture()

        # Through the confirmation gate directly...
        fixture.create_manual_job(job_id="uppercase-direct")
        fixture.register_pending(job_id="uppercase-direct")
        job = fixture.mark_succeeded(fixture.cp.job_repository.get("uppercase-direct"), snapshot_id=uppercase)
        fixture.observe(job)
        self.assertTrue(fixture.versions.get_submission("uppercase-direct").is_pending)
        self.assertIsNone(fixture.versions.get_confirmed(fixture.target.id, "uppercase-direct"))

        # ...and through the terminal update hook.
        fixture.create_manual_job(job_id="uppercase-hook")
        fixture.register_pending(job_id="uppercase-hook")
        install_manual_backup_confirmation_hook(fixture.cp, fixture.confirmation)
        saved = fixture.cp.update_job_status(
            WORKER_ID, "uppercase-hook", JobStatus.SUCCEEDED,
            result_summary={"snapshot_id": uppercase, "state": "succeeded"},
            log_lines=["manual backup snapshot written"],
            lease_token=fixture.cp.job_repository.get("uppercase-hook").lease_token,
        )
        self.assertEqual(saved.status, JobStatus.SUCCEEDED)
        self.assertTrue(fixture.versions.get_submission("uppercase-hook").is_pending)
        self.assertIsNone(fixture.versions.get_confirmed(fixture.target.id, "uppercase-hook"))


class UpdateJobStatusHookTests(unittest.TestCase):
    def test_installed_hook_confirms_after_the_existing_update_flow(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        install_manual_backup_confirmation_hook(fixture.cp, fixture.confirmation)

        saved = fixture.cp.update_job_status(
            WORKER_ID, JOB_ID, JobStatus.SUCCEEDED,
            result_summary={"snapshot_id": SNAPSHOT_ID, "state": "succeeded"},
            log_lines=["manual backup snapshot written"],
            lease_token=fixture.cp.job_repository.get(JOB_ID).lease_token,
        )
        self.assertEqual(saved.status, JobStatus.SUCCEEDED)
        self.assertIn("manual backup snapshot written", saved.log_lines)
        record = fixture.versions.get_submission(JOB_ID)
        self.assertFalse(record.is_pending)
        self.assertEqual(record.snapshot_id, SNAPSHOT_ID)
        self.assertEqual(record.confirmed_at, CONFIRMED_AT)

    def test_the_hook_keeps_generic_update_behavior_and_installs_at_most_once(self):
        fixture = ManualBackupFixture()
        fixture.create_manual_job()
        fixture.register_pending()
        self.assertTrue(install_manual_backup_confirmation_hook(fixture.cp, fixture.confirmation))
        self.assertFalse(install_manual_backup_confirmation_hook(fixture.cp, fixture.confirmation))

        saved = fixture.cp.update_job_status(
            WORKER_ID, JOB_ID, JobStatus.SUCCEEDED,
            result_summary={"snapshot_id": SNAPSHOT_ID, "state": "succeeded"},
            log_lines=["manual backup snapshot written"],
            lease_token=fixture.cp.job_repository.get(JOB_ID).lease_token,
        )
        self.assertEqual(saved.status, JobStatus.SUCCEEDED)
        self.assertFalse(fixture.versions.get_submission(JOB_ID).is_pending)


class ManualWorkerEnvironmentTests(unittest.TestCase):
    def test_resolver_returns_repo_password_and_rclone_content_from_the_profile(self):
        fixture = ManualBackupFixture(with_rclone_conf=True)
        resolved = resolve_manual_backup_worker_environment(fixture.cp, fixture.target_service, fixture.target)
        self.assertEqual(resolved.get("RESTIC_REPOSITORY"), REPOSITORY)
        self.assertEqual(resolved.get("RESTIC_PASSWORD"), PASSWORD)
        self.assertEqual(resolved.get("RCLONE_CONF_CONTENT"), CONF_CONTENT)

    def test_resolver_fails_closed_when_credentials_cannot_be_resolved(self):
        fixture = ManualBackupFixture()
        fixture.cp.secret_codec = object()  # broken codec: no credential material can be resolved
        resolved = resolve_manual_backup_worker_environment(fixture.cp, fixture.target_service, fixture.target)
        self.assertIsNone(resolved)


class ManualDerivedEnvironmentTests(unittest.TestCase):
    """Derived repositories flow through the same trusted worker environment."""

    def test_worker_environment_uses_revalidated_repo_profile_conf_and_settings_password(self):
        fixture = ManualBackupFixture(derived=True)
        resolved = resolve_manual_backup_worker_environment(
            fixture.cp, fixture.target_service, fixture.target
        )
        self.assertEqual(resolved.get("RESTIC_REPOSITORY"), fixture.derived_repository())
        self.assertEqual(resolved.get("RESTIC_PASSWORD"), PASSWORD)
        # The profile's own rclone.conf content, never the global settings one.
        self.assertEqual(resolved.get("RCLONE_CONF_CONTENT"), CONF_CONTENT)
        self.assertEqual(set(resolved), {"RESTIC_REPOSITORY", "RESTIC_PASSWORD", "RCLONE_CONF_CONTENT"})
        # The repository never carries the durable job state.
        blob = "".join(
            str(value)
            for record in fixture.cp.job_repository.list()
            for value in (record.payload, record.result_summary, record.log_lines)
        )
        self.assertNotIn(fixture.derived_repository(), blob)

    def test_derived_fingerprint_uses_the_effective_ref_and_canonical_repository(self):
        fixture = ManualBackupFixture(derived=True)
        first = fixture.fingerprint(fixture.target)
        self.assertEqual(first, fixture.fingerprint(fixture.target))
        # An identical revalidation keeps the fingerprint stable.
        self.assertEqual(
            first,
            resolve_manual_backup_repository_identity(fixture.target_service, fixture.target),
        )
        # A Settings base change moves the canonical repository identity.
        settings = fixture.cp.settings_repository.get()
        fixture.cp.settings_repository.save(
            replace(settings, restic_repository_base="/vaultline/moved-base")
        )
        changed_base = fixture.fingerprint(fixture.target)
        self.assertNotEqual(changed_base, first)
        # A changed effective (default) password reference also changes it.
        other_password = fixture.cp.secret_repository.save(
            SecretRecord(name="other-password", scope="storage_profiles", secret_type="generic",
                         ciphertext=fixture.cp.secret_codec.encrypt("another-not-a-secret"))
        )
        fixture.cp.settings_repository.save(
            replace(fixture.cp.settings_repository.get(), restic_password_secret_id=other_password.id)
        )
        self.assertNotEqual(fixture.fingerprint(fixture.target), changed_base)

    def test_write_responder_environment_adds_the_strict_init_marker_only_for_derived(self):
        """T2: the manager-init marker travels only in the write/export
        responder environment, only for a Vaultline-derived repository, and
        the shared (dump/retention) resolver never gains it."""
        derived_fixture = ManualBackupFixture(derived=True)
        runtime = build_manual_backup_transfer_runtime(
            derived_fixture.cp, targets=derived_fixture.target_service,
            versions=derived_fixture.versions, clock=derived_fixture.clock,
        )
        job_id = runtime.submissions.submit(
            "admin", ROLE_ADMIN, derived_fixture.target.id, CONTENTS, filename="edge.cfg", note="manual version snapshot"
        )
        resolved = runtime.resolve_worker_environment(job_id)

        self.assertEqual(
            resolved[MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY],
            MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE,
        )
        self.assertEqual(MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE, "1")
        self.assertEqual(
            resolved["RESTIC_REPOSITORY"], derived_fixture.derived_repository()
        )
        # The shared per-lease resolver keeps the exact three trusted keys.
        shared = resolve_manual_backup_worker_environment(
            derived_fixture.cp, derived_fixture.target_service, derived_fixture.target
        )
        self.assertEqual(
            set(shared), {"RESTIC_REPOSITORY", "RESTIC_PASSWORD", "RCLONE_CONF_CONTENT"}
        )

        explicit_fixture = ManualBackupFixture(with_rclone_conf=True)
        runtime = build_manual_backup_transfer_runtime(
            explicit_fixture.cp, targets=explicit_fixture.target_service,
            versions=explicit_fixture.versions, clock=explicit_fixture.clock,
        )
        job_id = runtime.submissions.submit(
            "admin", ROLE_ADMIN, explicit_fixture.target.id, CONTENTS, filename="edge.cfg", note="manual version snapshot"
        )
        resolved = runtime.resolve_worker_environment(job_id)
        self.assertNotIn(MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY, resolved)
        self.assertEqual(
            set(resolved), {"RESTIC_REPOSITORY", "RESTIC_PASSWORD", "RCLONE_CONF_CONTENT"}
        )

    def test_resolution_fails_closed_when_the_storage_changes_during_credential_resolution(self):
        """The last access check runs after the slow credential derivation: a
        storage change between staging and resolution serves nothing."""
        fixture = ManualBackupFixture(derived=True)
        runtime = build_manual_backup_transfer_runtime(
            fixture.cp, targets=fixture.target_service, versions=fixture.versions, clock=fixture.clock,
        )
        job_id = runtime.submissions.submit(
            "admin", ROLE_ADMIN, fixture.target.id, CONTENTS, filename="edge.cfg", note="manual version snapshot"
        )
        original = transfer_runtime.resolve_manual_backup_worker_environment

        def mutating_derivation(control_plane_service, targets, target):
            moved = replace(fixture.cp.settings_repository.get(), restic_repository_base="/vaultline/moved-after-staging")
            fixture.cp.settings_repository.save(moved)
            return original(control_plane_service, targets, target)

        with patch.object(
            transfer_runtime, "resolve_manual_backup_worker_environment", mutating_derivation
        ):
            self.assertIsNone(runtime.resolve_worker_environment(job_id))
        # Nothing was consumed: the staged submission stays pending.
        self.assertTrue(fixture.versions.get_submission(job_id).is_pending)

    def test_the_init_marker_matches_the_worker_transport_contract(self):
        from src.worker_agent.infrastructure.api_client.control_plane_client import (
            MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY as WORKER_KEY,
            MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE as WORKER_VALUE,
        )

        self.assertEqual(WORKER_KEY, MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY)
        self.assertEqual(WORKER_VALUE, MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE)

    def test_derived_submission_and_confirmation_publish_exactly_once(self):
        fixture = ManualBackupFixture(derived=True)
        runtime = build_manual_backup_transfer_runtime(
            fixture.cp, targets=fixture.target_service, versions=fixture.versions, clock=fixture.clock,
        )
        content = b"derived-export\x00\xff"
        job_id = runtime.submissions.submit(
            "admin", ROLE_ADMIN, fixture.target.id, content, filename="edge.cfg", note="manual version snapshot"
        )
        job = fixture.cp.job_repository.get(job_id)
        self.assertEqual(job.payload, {})
        # The assigned worker claims the payload-free submission, then reports
        # the succeeded manual write over the existing status flow.
        claimed = fixture.cp.job_repository.claim_pending_for_worker(
            WORKER_ID, priority_commands=(MANUAL_BACKUP_WRITE_COMMAND,)
        )
        self.assertEqual([item.id for item in claimed], [job_id])
        fixture.cp.update_job_status(
            WORKER_ID, job_id, JobStatus.SUCCEEDED,
            result_summary={"snapshot_id": SNAPSHOT_ID, "state": "succeeded"},
            log_lines=["manual backup snapshot written"],
            lease_token=claimed[0].lease_token,
        )
        record = fixture.versions.get_submission(job_id)
        self.assertFalse(record.is_pending)
        self.assertEqual(record.snapshot_id, SNAPSHOT_ID)
        blob = json.dumps(record.__dict__, default=str)
        self.assertNotIn(fixture.derived_repository(), blob)
        self.assertNotIn(PASSWORD, blob)


class SubmissionPayloadPurityTests(unittest.TestCase):
    """The durable manual job keeps its payload-free submission contract."""

    def _runtime_services(self, fixture, *, with_rclone_conf=False):
        runtime = build_manual_backup_transfer_runtime(
            fixture.cp,
            targets=fixture.target_service,
            versions=fixture.versions,
            clock=fixture.clock,
        )
        return runtime, fixture.cp.job_repository

    def test_submitted_manual_job_stays_payload_free(self):
        fixture = ManualBackupFixture(with_rclone_conf=False)
        runtime, jobs = self._runtime_services(fixture)
        job_id = runtime.submissions.submit(
            "admin", ROLE_ADMIN, fixture.target.id, CONTENTS, filename="edge.cfg", note="manual version snapshot"
        )

        job = jobs.get(job_id)
        self.assertEqual(job.payload, {})
        self.assertEqual(job.command, MANUAL_BACKUP_WRITE_COMMAND)
        self.assertIsNone(job.target_id)
        blob = json.dumps(job.__dict__, default=str)
        self.assertNotIn("export-data", blob)
        self.assertNotIn("edge.cfg", blob)
        self.assertNotIn(PASSWORD, blob)
        self.assertNotIn(REPOSITORY, blob)

    def test_the_environment_is_resolved_only_per_lease_and_never_persisted(self):
        fixture = ManualBackupFixture(with_rclone_conf=True)
        runtime, jobs = self._runtime_services(fixture)
        self.assertIsNone(runtime.resolve_worker_environment(JOB_ID))

        job_id = runtime.submissions.submit(
            "admin", ROLE_ADMIN, fixture.target.id, CONTENTS, filename="edge.cfg", note="manual version snapshot"
        )
        self.assertEqual(jobs.get(job_id).payload, {})
        resolved = runtime.resolve_worker_environment(job_id)
        self.assertEqual(resolved.get("RESTIC_REPOSITORY"), REPOSITORY)
        self.assertEqual(resolved.get("RESTIC_PASSWORD"), PASSWORD)
        self.assertEqual(resolved.get("RCLONE_CONF_CONTENT"), CONF_CONTENT)

        # Unknown job: fail closed. Confirmed submission: no transient env anymore.
        self.assertIsNone(runtime.resolve_worker_environment("unknown-job-1"))
        self.versions = fixture.versions
        store = fixture.cp.job_repository.get(job_id)
        store.status = JobStatus.FAILED
        self.assertTrue(fixture.versions.get_submission(job_id).is_pending)
        target = fixture.target
        disabled = type(target)(**{**target.__dict__, "enabled": False})
        fixture.target_service.manual_targets.save(disabled)
        self.assertIsNone(runtime.resolve_worker_environment(job_id))


class BuildRuntimeWiringTests(unittest.TestCase):
    def test_build_wires_the_confirmation_hook_and_a_payload_free_coordinator(self):
        fixture = ManualBackupFixture()
        runtime = build_manual_backup_transfer_runtime(
            fixture.cp,
            targets=fixture.target_service,
            versions=fixture.versions,
            clock=fixture.clock,
        )
        self.assertIsNotNone(runtime.submissions)
        self.assertTrue(callable(runtime.resolve_worker_environment))
        self.assertIsNone(runtime.resolve_worker_environment("unknown-job-1"))
        fixture.create_manual_job()
        fixture.register_pending()
        fixture.cp.update_job_status(
            WORKER_ID, JOB_ID, JobStatus.SUCCEEDED,
            result_summary={"snapshot_id": SNAPSHOT_ID, "state": "succeeded"},
            log_lines=["manual backup snapshot written"],
            lease_token=fixture.cp.job_repository.get(JOB_ID).lease_token,
        )
        record = fixture.versions.get_submission(JOB_ID)
        self.assertFalse(record.is_pending)
        self.assertEqual(record.snapshot_id, SNAPSHOT_ID)


class StubManualExportHandler(ManualBackupTransferHTTPMixin):
    """Bounded HTTP-IO stub standing in for the real request handler."""

    request_version = "HTTP/1.1"

    def __init__(self, raw_body):
        self.close_connection = False
        self._raw_input = raw_body
        message = email.message.Message()
        message["Content-Length"] = str(len(raw_body))
        self.headers = message
        self.wfile = io.BytesIO()
        self.status = None
        self.sent_headers = []
        self.json_body = None

    def log_message(self, *args, **kwargs):
        pass

    def send_response(self, status):
        self.status = status
        self.sent_headers.append(("Status", str(status)))

    def send_header(self, name, value):
        self.sent_headers.append((name, str(value)))

    def end_headers(self):
        pass

    def flush(self):
        pass

    def _require_worker_identity(self, worker_id):
        return worker_id == WORKER_ID

    def _read_bounded_manual_stream(self, length, *, deadline_seconds=None, chunk_bytes=None):
        return self._raw_input

    def _write_json(self, status, body, extra_headers=None, **kwargs):
        self.status = status
        self.json_body = body
        for name, value in (extra_headers or {}).items():
            self.sent_headers.append((name, str(value)))
        return body


    def test_changed_repository_identity_serves_the_uniform_404_without_the_header(self):
        fixture, runtime, job_id = self._prepared()
        self.current_job_id = job_id
        profile = fixture.cp.storage_profile_repository.get(fixture.profile.id)
        fixture.cp.storage_profile_repository.save(
            replace(profile, environment={"RESTIC_REPOSITORY": "rclone:manual-remote:changed-repo"})
        )
        self.assertIsNone(runtime.resolve_worker_environment(job_id))

        handler = self._handler(runtime)
        self.assertEqual(handler.status, 404)
        self.assertEqual(handler.json_body, {"error": "manual backup export not available"})
        self.assertFalse(
            any(name == "X-Manual-Backup-Environment" for name, _ in handler.sent_headers)
        )
        self.assertTrue(fixture.versions.get_submission(job_id).is_pending)

        # The staged bytes stayed intact: once the configuration is restored to
        # the validated identity the same live lease serves the exact bytes.
        fixture.cp.storage_profile_repository.save(profile)
        restored = self._handler(runtime)
        self.assertEqual(restored.status, 200)
        self.assertEqual(restored.wfile.getvalue(), CONTENTS)


class ManualExportRouteEnvironmentTests(unittest.TestCase):
    """The existing export route carries the transient per-lease environment."""

    ENVIRONMENT_BODY = b'{"lease_token": "' + LEASE_TOKEN.encode() + b'"}'

    def _prepared(self, runtime_builder=None):
        fixture = ManualBackupFixture(with_rclone_conf=True)
        runtime = build_manual_backup_transfer_runtime(
            fixture.cp,
            targets=fixture.target_service,
            versions=fixture.versions,
            clock=fixture.clock,
        )
        job_id = runtime.submissions.submit(
            "admin", ROLE_ADMIN, fixture.target.id, CONTENTS, filename="edge.cfg", note="manual version snapshot"
        )
        job = fixture.cp.job_repository.get(job_id)
        job.status = JobStatus.IN_PROGRESS
        job.owner_worker_id = WORKER_ID
        job.lease_token = LEASE_TOKEN
        job.lease_expires_at = CONFIRMED_AT + timedelta(hours=1)
        fixture.cp.job_repository.save(job)
        return fixture, runtime, job_id

    def _handler(self, runtime_or_wrapper, body=None):
        handler = StubManualExportHandler(
            self.ENVIRONMENT_BODY if body is None else body
        )
        handler._manual_backup_transfer_runtime = lambda: runtime_or_wrapper
        handler._handle_manual_backup_worker_export(WORKER_ID, self.current_job_id)
        return handler

    def test_export_200_response_carries_the_bounded_environment_header(self):
        fixture, runtime, job_id = self._prepared()
        self.current_job_id = job_id
        handler = self._handler(runtime)

        self.assertEqual(handler.status, 200)
        headers = dict(handler.sent_headers)
        self.assertEqual(headers.get("Content-Type"), "application/octet-stream")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        expected = _encode_manual_environment_header(
            runtime.resolve_worker_environment(job_id)
        )
        self.assertIsNotNone(expected)
        self.assertLessEqual(len(headers["X-Manual-Backup-Environment"]), MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES)
        self.assertEqual(headers["X-Manual-Backup-Environment"], expected)
        # The worker-side strict decoder accepts the CP encoding verbatim
        # (canonical, exactly the three trusted keys, bounded).
        from src.worker_agent.infrastructure.api_client.control_plane_client import (
            _decode_manual_environment_header,
        )
        decoded = _decode_manual_environment_header(headers["X-Manual-Backup-Environment"])
        self.assertEqual(decoded, runtime.resolve_worker_environment(job_id))
        self.assertEqual(decoded["RESTIC_REPOSITORY"], REPOSITORY)
        self.assertEqual(decoded["RESTIC_PASSWORD"], PASSWORD)
        self.assertEqual(handler.wfile.getvalue(), CONTENTS)

    def test_unresolvable_environment_answers_the_static_fail_closed_503(self):
        fixture, runtime, job_id = self._prepared()
        self.current_job_id = job_id
        resolved = runtime.resolve_worker_environment(job_id)
        self.assertIsNotNone(resolved)
        # Resolution fails closed only after the live-lease read gate passes:
        # break credential resolution after the submission exists.
        fixture.cp.secret_codec = object()
        self.assertIsNone(runtime.resolve_worker_environment(job_id))

        handler = self._handler(runtime)
        self.assertEqual(handler.status, 503)
        self.assertEqual(
            handler.json_body,
            {"error": "manual backup environment is unavailable"},
        )
        self.assertEqual(handler.wfile.getvalue(), b"")
        # Nothing consumed, nothing durable, never logged.
        self.assertTrue(fixture.versions.get_submission(job_id).is_pending)

    def test_an_oversized_environment_is_the_same_static_503(self):
        fixture, runtime, job_id = self._prepared()
        self.current_job_id = job_id
        wrapper = SimpleNamespace(
            submissions=runtime.submissions,
            resolve_worker_environment=lambda _job_id: {
                "RESTIC_REPOSITORY": "rclone:remote:" + "x" * (MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES + 16),
                "RESTIC_PASSWORD": PASSWORD,
            },
        )
        handler = self._handler(wrapper)
        self.assertEqual(handler.status, 503)
        self.assertEqual(
            handler.json_body,
            {"error": "manual backup environment is unavailable"},
        )


if __name__ == "__main__":
    unittest.main()
