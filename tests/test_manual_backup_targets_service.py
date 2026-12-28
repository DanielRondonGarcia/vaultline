"""Unit tests for the manual backup target authorization service (T7, S1-S3/S6).

The service owns actor authorization (existing ROLE_* identities), admin-only
target management with validated references, and explicit rclone storage
profile selection for manual targets. Every access check goes through the
public service surface only: unauthorized and absent targets must stay
indistinguishable (same miss, no writes), rejections must not leak ACLs,
other targets, repository values, or credential material, and the service
never deletes, enqueues, dispatches, decrypts, or touches the network.
"""

import dataclasses
import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timezone

from src.control_plane.application.services.manual_backup_targets import (
    ManualBackupTargetAccessDenied,
    ManualBackupTargetConflict,
    ManualBackupTargetDeleteBlocked,
    ManualBackupTargetError,
    ManualBackupTargetService,
    ManualBackupTargetUnavailable,
)
from src.control_plane.application.services.manual_backup_staging import (
    ManualBackupStaging,
)
from src.control_plane.application.services.manual_backup_submissions import (
    ManualBackupSubmissionService,
)
from src.control_plane.auth import ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER
from src.control_plane.domain.manual_backup_targets import ManualBackupTargetRecord
from src.control_plane.domain.manual_backup_versions import (
    ManualBackupVersionRecord,
)
from src.control_plane.domain.models import (
    BackupTargetRecord,
    JobRecord,
    JobStatus,
    RetentionPolicyRecord,
    SecretRecord,
    SettingsRecord,
    StorageProfileRecord,
    WorkerRecord,
)
from src.control_plane.infrastructure.repositories.in_memory import (
    InMemoryJobRepository,
    InMemoryRetentionPolicyRepository,
    InMemorySecretRepository,
    InMemoryStorageProfileRepository,
    InMemoryTargetRepository,
    InMemoryWorkerRepository,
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
)

MANUAL_REPOSITORY = "rclone:daniel.actsis:manual-backups"
OTHER_REPOSITORY = "rclone:other-remote:manual-backups"
REPOSITORY_SECRET_MARKER = "credential-marker-not-a-secret"
SETTINGS_BASE = "/srv/Backups/Base"
PROFILE_ALIAS = "TeamRemote"
SETTINGS_ALIAS = "GlobalRemote"
DEFAULT_PASSWORD_REF = "default-secret"
SECOND_PASSWORD_REF = "secret-2"

ADMIN = "admin-user"
OPERATOR = "operator-user"
VIEWER = "viewer-user"
STRANGER = "stranger-user"

RACE_FINGERPRINT = "e" * 64
SNAPSHOT_ID = "a" * 64
SEED_NOW = datetime(2025, 3, 1, 12, 30, 0, tzinfo=timezone.utc)


def make_worker(worker_id="worker-a"):
    return WorkerRecord(id=worker_id, name=worker_id, host_name=f"{worker_id}-host")


def make_profile(profile_id="profile-1", environment=None, secret_refs=None, file_secret_refs=None):
    return StorageProfileRecord(
        id=profile_id,
        name=profile_id,
        backend_type="rclone",
        environment=environment
        if environment is not None
        else {"RESTIC_REPOSITORY": MANUAL_REPOSITORY},
        secret_refs=secret_refs if secret_refs is not None else {"RESTIC_PASSWORD": "secret-1"},
        file_secret_refs=file_secret_refs if file_secret_refs is not None else {},
    )


def make_secret(secret_id="secret-1"):
    return SecretRecord(
        id=secret_id,
        name=f"{secret_id}-name",
        scope="storage_profiles",
        secret_type="restic_password",
        # Content is a non-secret placeholder; the service must never read it.
        ciphertext="stub",
    )


def make_policy(policy_id="policy-1"):
    return RetentionPolicyRecord(id=policy_id, name=policy_id, keep_daily=7)


def make_manual_target(**overrides):
    fields = dict(
        name="edge-router",
        worker_id="worker-a",
        storage_profile_id="profile-1",
        retention_policy_id="policy-1",
        allowed_usernames=(OPERATOR, VIEWER),
        enabled=True,
    )
    fields.update(overrides)
    return ManualBackupTargetRecord(**fields)


class ManualBackupTargetServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.manual_targets = InMemoryManualBackupTargetRepository()
        self.legacy_targets = InMemoryTargetRepository()
        self.workers = InMemoryWorkerRepository()
        self.storage_profiles = InMemoryStorageProfileRepository()
        self.retention_policies = InMemoryRetentionPolicyRepository()
        self.secrets = InMemorySecretRepository()
        self.workers.save(make_worker())
        self.storage_profiles.save(make_profile())
        self.retention_policies.save(make_policy())
        self.secrets.save(make_secret())
        self.service = ManualBackupTargetService(
            manual_targets=self.manual_targets,
            workers=self.workers,
            storage_profiles=self.storage_profiles,
            retention_policies=self.retention_policies,
            secrets=self.secrets,
            legacy_targets=self.legacy_targets,
        )

    # --- seeding helpers -------------------------------------------------

    def seed_target(self, profile_id="profile-1", repository=MANUAL_REPOSITORY, **overrides):
        self.storage_profiles.save(make_profile(profile_id=profile_id, environment={"RESTIC_REPOSITORY": repository}))
        return self.service.create_target(
            ADMIN,
            ROLE_ADMIN,
            name=overrides.pop("name", "edge-router"),
            worker_id=overrides.pop("worker_id", "worker-a"),
            storage_profile_id=profile_id,
            retention_policy_id=overrides.pop("retention_policy_id", "policy-1"),
            allowed_usernames=overrides.pop("allowed_usernames", (OPERATOR, VIEWER)),
            enabled=overrides.pop("enabled", True),
        )

    # --- identity -----------------------------------------------------------

    def test_empty_or_unknown_identity_fails_closed_everywhere_and_writes_nothing(self):
        saved = self.seed_target()
        before_manual = list(self.manual_targets.list())
        before_legacy = list(self.legacy_targets.list())
        for username, role in (
            ("", ROLE_ADMIN),
            (None, ROLE_ADMIN),
            ("   ", ROLE_ADMIN),
            (ADMIN, ""),
            (ADMIN, None),
            (ADMIN, "root"),
            (ADMIN, "superadmin"),
        ):
            with self.subTest(username=username, role=role):
                for call in (
                    lambda: self.service.create_target(
                        username, role, name="x", worker_id="worker-a", storage_profile_id="profile-1"
                    ),
                    lambda: self.service.update_target(username, role, saved.id, name="renamed"),
                    lambda: self.service.view_target(username, role, saved.id),
                    lambda: self.service.authorize_submission(username, role, saved.id),
                    lambda: self.service.list_targets(username, role),
                ):
                    with self.assertRaises(ManualBackupTargetAccessDenied):
                        call()
        self.assertEqual(self.manual_targets.list(), before_manual)
        self.assertEqual(self.legacy_targets.list(), before_legacy)

    def test_malformed_role_types_and_padded_session_usernames_fail_closed(self):
        saved = self.seed_target()
        for username, role in (
            (ADMIN, [ROLE_ADMIN]),
            (ADMIN, {"role": ROLE_ADMIN}),
            (ADMIN, 30),
            ("  " + OPERATOR + "  ", ROLE_OPERATOR),
        ):
            with self.subTest(username=username, role=role):
                with self.assertRaises(ManualBackupTargetAccessDenied):
                    self.service.view_target(username, role, saved.id)
                with self.assertRaises(ManualBackupTargetAccessDenied):
                    self.service.create_target(
                        username, role, name="x", worker_id="worker-a", storage_profile_id="profile-1"
                    )
        # The stored membership is matched by exact identity only; a padded
        # session username must never be aliased onto the stored member.
        self.assertEqual(self.manual_targets.get(saved.id).allowed_usernames, (OPERATOR, VIEWER))

    def test_deny_error_is_the_shared_base_and_carries_no_context(self):
        self.assertTrue(issubclass(ManualBackupTargetAccessDenied, ManualBackupTargetError))
        self.assertTrue(issubclass(ManualBackupTargetConflict, ManualBackupTargetError))
        self.assertTrue(issubclass(ManualBackupTargetUnavailable, ManualBackupTargetError))

    # --- admin management ---------------------------------------------------

    def test_admin_create_normalizes_metadata_and_returns_a_record(self):
        saved = self.service.create_target(
            ADMIN,
            ROLE_ADMIN,
            name="  edge router  ",
            worker_id="worker-a",
            storage_profile_id="profile-1",
            allowed_usernames=[f"  {OPERATOR} ", OPERATOR, " operator-two "],
        )
        self.assertEqual(saved.name, "edge router")
        self.assertEqual(saved.allowed_usernames, (OPERATOR, "operator-two"))
        self.assertTrue(saved.enabled)
        self.assertEqual(saved.retention_policy_id, None)
        self.assertEqual(self.manual_targets.get(saved.id), saved)

    def test_non_admin_cannot_create_or_update(self):
        self.seed_target()
        before = list(self.manual_targets.list())
        for username, role in ((OPERATOR, ROLE_OPERATOR), (VIEWER, ROLE_VIEWER), (STRANGER, ROLE_OPERATOR)):
            with self.subTest(role=role):
                with self.assertRaises(ManualBackupTargetAccessDenied):
                    self.service.create_target(
                        username, role, name="x", worker_id="worker-a", storage_profile_id="profile-1"
                    )
                with self.assertRaises(ManualBackupTargetAccessDenied):
                    self.service.update_target(username, role, "any-id", name="renamed")
        self.assertEqual(self.manual_targets.list(), before)

    def test_admin_update_replaces_only_listed_fields_and_keeps_identity(self):
        saved = self.seed_target()
        updated = self.service.update_target(
            ADMIN, ROLE_ADMIN, saved.id, name="renamed", enabled=False, allowed_usernames=[VIEWER]
        )
        self.assertEqual(updated.id, saved.id)
        self.assertEqual(updated.name, "renamed")
        self.assertFalse(updated.enabled)
        self.assertEqual(updated.allowed_usernames, (VIEWER,))
        self.assertEqual(updated.worker_id, "worker-a")
        self.assertEqual(updated.storage_profile_id, "profile-1")
        self.assertEqual(updated.retention_policy_id, "policy-1")
        self.assertEqual(self.manual_targets.get(saved.id), updated)

    def test_admin_update_can_reassign_worker_policy_and_clear_retention(self):
        self.workers.save(make_worker("worker-b"))
        self.retention_policies.save(make_policy("policy-2"))
        saved = self.seed_target()
        updated = self.service.update_target(
            ADMIN, ROLE_ADMIN, saved.id, worker_id="worker-b", retention_policy_id=None
        )
        self.assertEqual(updated.worker_id, "worker-b")
        self.assertIsNone(updated.retention_policy_id)

    def test_admin_update_of_unknown_target_rejected_without_writes(self):
        saved = self.seed_target()
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(ADMIN, ROLE_ADMIN, "missing-id", name="renamed")
        self.assertEqual(self.manual_targets.get(saved.id), saved)

    def test_storage_profile_id_is_immutable_on_update(self):
        self.storage_profiles.save(make_profile(profile_id="profile-2"))
        saved = self.seed_target()
        before = list(self.manual_targets.list())
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(ADMIN, ROLE_ADMIN, saved.id, storage_profile_id="profile-2")
        self.assertEqual(self.manual_targets.list(), before)
        # Re-stating the same profile stays a valid no-op.
        updated = self.service.update_target(ADMIN, ROLE_ADMIN, saved.id, storage_profile_id="profile-1")
        self.assertEqual(updated.storage_profile_id, "profile-1")

    def test_update_requires_every_field_to_be_explicit_metadata(self):
        saved = self.seed_target()
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(ADMIN, ROLE_ADMIN, saved.id, name=None)
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(ADMIN, ROLE_ADMIN, saved.id, enabled="yes")
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(
                ADMIN, ROLE_ADMIN, saved.id, allowed_usernames="operator-user"
            )
        self.assertEqual(self.manual_targets.get(saved.id), saved)

    def test_create_and_update_reject_invalid_member_list_shape(self):
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.create_target(
                ADMIN,
                ROLE_ADMIN,
                name="x",
                worker_id="worker-a",
                storage_profile_id="profile-1",
                allowed_usernames=[OPERATOR, ""],
            )
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.create_target(
                ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a", storage_profile_id="profile-1",
                allowed_usernames=[123],
            )
        saved = self.seed_target()
        before = list(self.manual_targets.list())
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(ADMIN, ROLE_ADMIN, saved.id, allowed_usernames=["  "])
        self.assertEqual(self.manual_targets.list(), before)

    def test_validated_references_reject_unknown_worker_profile_and_policy(self):
        cases = [
            {"worker_id": "missing-worker"},
            {"storage_profile_id": "missing-profile"},
            {"retention_policy_id": "missing-policy"},
        ]
        for overrides in cases:
            with self.subTest(**overrides):
                before = list(self.manual_targets.list())
                call = dict(
                    name="x", worker_id="worker-a", storage_profile_id="profile-1",
                    retention_policy_id=None,
                )
                call.update(overrides)
                with self.assertRaises(ManualBackupTargetConflict):
                    self.service.create_target(ADMIN, ROLE_ADMIN, **call)
                self.assertEqual(self.manual_targets.list(), before)
        saved = self.seed_target()
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(ADMIN, ROLE_ADMIN, saved.id, retention_policy_id="missing-policy")
        self.assertEqual(self.manual_targets.get(saved.id), saved)

    def test_admin_sees_full_record_and_members_see_a_redacted_view(self):
        saved = self.seed_target()
        admin_view = self.service.view_target(ADMIN, ROLE_ADMIN, saved.id)
        self.assertEqual(admin_view, saved)
        self.assertEqual(admin_view.allowed_usernames, (OPERATOR, VIEWER))
        member_view = self.service.view_target(OPERATOR, ROLE_OPERATOR, saved.id)
        self.assertIsNot(member_view, saved)
        self.assertEqual(member_view.id, saved.id)
        self.assertEqual(member_view.name, saved.name)
        self.assertEqual(member_view.worker_id, saved.worker_id)
        self.assertEqual(member_view.storage_profile_id, saved.storage_profile_id)
        self.assertEqual(member_view.enabled, saved.enabled)
        self.assertFalse(hasattr(member_view, "allowed_usernames"), "member views never carry the ACL")
        self.assertEqual(member_view.retention_policy_id, "policy-1")

    def test_list_targets_scopes_by_role_without_acl_leaks(self):
        target = self.seed_target()
        self.storage_profiles.save(
            make_profile("profile-2", environment={"RESTIC_REPOSITORY": OTHER_REPOSITORY})
        )
        other = self.service.create_target(
            ADMIN, ROLE_ADMIN, name="second", worker_id="worker-a",
            storage_profile_id="profile-2", allowed_usernames=("someone-else",),
        )
        admin_ids = [record.id for record in self.service.list_targets(ADMIN, ROLE_ADMIN)]
        self.assertEqual(sorted(admin_ids), sorted([target.id, other.id]))
        for record in self.service.list_targets(ADMIN, ROLE_ADMIN):
            self.assertIsInstance(record, ManualBackupTargetRecord)
        operator_views = self.service.list_targets(OPERATOR, ROLE_OPERATOR)
        self.assertEqual([view.id for view in operator_views], [target.id])
        for view in operator_views:
            self.assertFalse(hasattr(view, "allowed_usernames"))
        viewer_views = self.service.list_targets(VIEWER, ROLE_VIEWER)
        self.assertEqual([view.id for view in viewer_views], [target.id])
        self.assertEqual(self.service.list_targets(STRANGER, ROLE_OPERATOR), [])

    def test_target_management_delete_is_a_single_admin_guarded_surface(self):
        # T1 (S1/S2): the boundary now has exactly one intentional delete
        # surface, and it is the guarded, admin-only ``delete_target``.
        self.assertTrue(hasattr(self.service, "delete_target"))
        for method in ("remove_target", "destroy_target", "drop_target"):
            self.assertFalse(hasattr(self.service, method))
        target = self.seed_target()
        for username, role in ((OPERATOR, ROLE_OPERATOR), (VIEWER, ROLE_VIEWER)):
            with self.subTest(identity=(username, role)):
                with self.assertRaises(ManualBackupTargetAccessDenied):
                    self.service.delete_target(username, role, target.id)
                self.assertIsNotNone(self.manual_targets.get(target.id))

    # --- reads ---------------------------------------------------------------

    def test_member_read_lists_disabled_targets_and_never_enqueues(self):
        saved = self.seed_target(enabled=False)
        for username, role in ((OPERATOR, ROLE_OPERATOR), (VIEWER, ROLE_VIEWER), (ADMIN, ROLE_ADMIN)):
            with self.subTest(role=role):
                view = self.service.view_target(username, role, saved.id)
                self.assertIsNotNone(view)
                self.assertEqual(view.name, "edge-router")
        before = list(self.manual_targets.list())
        self.assertEqual(
            [view.id for view in self.service.list_targets(VIEWER, ROLE_VIEWER)], [saved.id]
        )
        self.assertEqual(self.manual_targets.list(), before, "reads never write")

    def test_uniform_miss_covers_unauthorized_and_absent_targets_on_read(self):
        target = self.seed_target()
        before_manual = list(self.manual_targets.list())
        before_legacy = list(self.legacy_targets.list())
        for username, role, target_id in (
            (STRANGER, ROLE_OPERATOR, target.id),
            (OPERATOR, ROLE_OPERATOR, "missing-target"),
            (STRANGER, ROLE_OPERATOR, "missing-target"),
        ):
            with self.subTest(username=username, target_id=target_id):
                self.assertIsNone(self.service.view_target(username, role, target_id))
        self.assertEqual(self.manual_targets.list(), before_manual)
        self.assertEqual(self.legacy_targets.list(), before_legacy)

    # --- submissions -----------------------------------------------------------

    def test_member_operator_submit_returns_the_target_for_dispatch(self):
        saved = self.seed_target()
        record = self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id)
        self.assertEqual(record, saved)
        self.assertEqual(record.worker_id, "worker-a")
        self.assertEqual(record.storage_profile_id, "profile-1")

    def test_member_operator_cannot_submit_disabled_target_but_member_reader_can_read(self):
        saved = self.seed_target(enabled=False)
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id)
        self.assertIsNotNone(self.service.view_target(VIEWER, ROLE_VIEWER, saved.id))
        self.assertIsNotNone(self.service.view_target(OPERATOR, ROLE_OPERATOR, saved.id))
        self.assertEqual(self.manual_targets.get(saved.id), saved, "rejections leave state unchanged")

    def test_submit_viewer_nonmember_and_absent_are_the_same_uniform_miss(self):
        saved = self.seed_target()
        before_manual = list(self.manual_targets.list())
        before_legacy = list(self.legacy_targets.list())
        for username, role, target_id in (
            (VIEWER, ROLE_VIEWER, saved.id),
            (STRANGER, ROLE_OPERATOR, saved.id),
            (OPERATOR, ROLE_OPERATOR, "missing-target"),
            (STRANGER, ROLE_OPERATOR, "missing-target"),
        ):
            with self.subTest(username=username, target_id=target_id):
                self.assertIsNone(self.service.authorize_submission(username, role, target_id))
        self.assertEqual(self.manual_targets.list(), before_manual)
        self.assertEqual(self.legacy_targets.list(), before_legacy)

    def test_admin_has_cross_target_submit_and_is_not_blocked_by_membership(self):
        saved = self.service.create_target(
            ADMIN, ROLE_ADMIN, name="no-members", worker_id="worker-a",
            storage_profile_id="profile-1", allowed_usernames=(),
        )
        record = self.service.authorize_submission(ADMIN, ROLE_ADMIN, saved.id)
        self.assertEqual(record, saved)

    def test_admin_submit_on_disabled_target_is_rejected(self):
        saved = self.seed_target(enabled=False)
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.authorize_submission(ADMIN, ROLE_ADMIN, saved.id)

    def test_lost_access_on_membership_update_is_immediate(self):
        saved = self.seed_target(allowed_usernames=(OPERATOR, "second-operator"))
        self.assertIsNotNone(self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id))
        self.service.update_target(
            ADMIN, ROLE_ADMIN, saved.id, allowed_usernames=["second-operator"]
        )
        self.assertIsNone(self.service.view_target(OPERATOR, ROLE_OPERATOR, saved.id))
        self.assertIsNone(self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id))
        self.assertEqual(
            self.service.view_target("second-operator", ROLE_OPERATOR, saved.id).id, saved.id
        )
        self.assertEqual(self.manual_targets.get(saved.id).allowed_usernames, ("second-operator",))

    # --- explicit storage validation ----------------------------------------

    def test_profile_requires_direct_rclone_repository_without_fallbacks(self):
        for environment in ({}, {"RESTIC_REPOSITORY": ""}, {"RESTIC_REPOSITORY": "   "}):
            self.storage_profiles.save(make_profile(profile_id="bad-profile", environment=environment))
            with self.subTest(environment=environment):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.service.create_target(
                        ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a", storage_profile_id="bad-profile"
                    )
        for repository in ("/srv/restic", "s3:bucket/restic", "rclone:"):
            self.storage_profiles.save(
                make_profile(profile_id="bad-profile", environment={"RESTIC_REPOSITORY": repository})
            )
            with self.subTest(repository=repository):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.service.create_target(
                        ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a", storage_profile_id="bad-profile"
                    )
        self.assertEqual(
            [record.name for record in self.manual_targets.list() if record.name == "x"], []
        )

    def test_profile_requires_restic_password_secret_reference_without_decryption(self):
        cases = [
            make_profile("bad-profile", secret_refs={}),
            make_profile("bad-profile", secret_refs={"RESTIC_PASSWORD": ""}),
            make_profile("bad-profile", secret_refs={"OTHER_SECRET": "secret-1"}),
            make_profile("bad-profile", secret_refs={"RESTIC_PASSWORD": "unknown-secret-id"}),
            # The password must come from a secret reference, never from the profile environment.
            make_profile(
                "bad-profile",
                environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY, "RESTIC_PASSWORD": "in-clear"},
            ),
        ]
        for profile in cases:
            self.storage_profiles.save(profile)
            with self.subTest(secret_refs=profile.secret_refs, environment=profile.environment):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.service.create_target(
                        ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a", storage_profile_id="bad-profile"
                    )
        self.assertEqual(
            [record.name for record in self.manual_targets.list() if record.name == "x"], []
        )

    def test_secret_existence_check_never_reads_ciphertext(self):
        recorded = []
        original_get = self.secrets.get

        def recording_get(secret_id):
            recorded.append(secret_id)
            return original_get(secret_id)

        self.secrets.get = recording_get
        self.seed_target()
        self.assertEqual(recorded, ["secret-1"])

    def test_repository_redeclared_in_secret_refs_is_rejected(self):
        self.storage_profiles.save(
            make_profile(
                "bad-profile",
                secret_refs={"RESTIC_PASSWORD": "secret-1", "RESTIC_REPOSITORY": "secret-2"},
            )
        )
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.create_target(
                ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a", storage_profile_id="bad-profile"
            )
        self.assertEqual(
            [record.name for record in self.manual_targets.list() if record.name == "x"], []
        )

    def test_profile_repository_scheme_is_normalized_without_changing_the_remote_or_path(self):
        configured = "RCLONE:TeamRemote:Configs/RouterA"
        self.storage_profiles.save(make_profile("mixed-case", environment={"RESTIC_REPOSITORY": configured}))
        target = self.service.create_target(
            ADMIN, ROLE_ADMIN, name="Router", worker_id="worker-a", storage_profile_id="mixed-case"
        )
        self.assertEqual(self.service.revalidate_target_storage(target.id), "rclone:TeamRemote:Configs/RouterA")
        self.assertEqual(self.storage_profiles.get("mixed-case").environment["RESTIC_REPOSITORY"], configured)

    def test_profile_repository_rejects_surrounding_whitespace(self):
        for repository in (
            " rclone:daniel.actsis:manual-backups",
            "rclone:daniel.actsis:manual-backups ",
            "\trclone:daniel.actsis:manual-backups\n",
        ):
            self.storage_profiles.save(
                make_profile("bad-profile", environment={"RESTIC_REPOSITORY": repository})
            )
            with self.subTest(repository=repository):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.service.create_target(
                        ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a", storage_profile_id="bad-profile"
                    )
        self.assertEqual(
            [record.name for record in self.manual_targets.list() if record.name == "x"], []
        )

    def test_reserved_override_keys_are_rejected_case_insensitively(self):
        valid_environment = {"RESTIC_REPOSITORY": MANUAL_REPOSITORY}
        valid_secret_refs = {"RESTIC_PASSWORD": "secret-1"}
        cases = [
            ("environment", {**valid_environment, "RESTIC_REPOSITORY_FILE": "/run/secrets/repo"}),
            ("environment", {"RESTIC_REPOSITORY": MANUAL_REPOSITORY, "RESTIC_PASSWORD_FILE": "/run/secrets/pass"}),
            ("environment", {"RESTIC_REPOSITORY": MANUAL_REPOSITORY, "RESTIC_PASSWORD_COMMAND": "cat /run/secrets/pass"}),
            ("environment", {"RESTIC_REPOSITORY": MANUAL_REPOSITORY, "restic_repository": OTHER_REPOSITORY}),
            ("environment", {"RESTIC_REPOSITORY": MANUAL_REPOSITORY, "Restic_Repository": OTHER_REPOSITORY}),
            ("secret_refs", {"RESTIC_PASSWORD": "secret-1", "RESTIC_PASSWORD_FILE": "secret-1"}),
            ("secret_refs", {"RESTIC_PASSWORD": "secret-1", "RESTIC_PASSWORD_COMMAND": "secret-1"}),
            ("secret_refs", {"RESTIC_PASSWORD": "secret-1", "restic_password": "secret-1"}),
            ("secret_refs", {"RESTIC_PASSWORD": "secret-1", "Restic_Password_File": "secret-1"}),
        ]
        for where, mapping in cases:
            if where == "environment":
                self.storage_profiles.save(make_profile("bad-profile", environment=mapping))
            else:
                self.storage_profiles.save(make_profile("bad-profile", secret_refs=mapping))
            with self.subTest(where=where, keys=sorted(mapping)):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.service.create_target(
                        ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a", storage_profile_id="bad-profile"
                    )
        self.assertEqual(
            [record.name for record in self.manual_targets.list() if record.name == "x"], []
        )

    def test_filename_based_repository_overrides_are_rejected(self):
        for file_secret_refs in (
            {"/run/secrets/restic.env": "secret-1"},
            {"/etc/environment": "secret-1"},
            {"repo": "secret-1"},
        ):
            self.storage_profiles.save(
                make_profile("bad-profile", file_secret_refs=file_secret_refs)
            )
            with self.subTest(file_secret_refs=file_secret_refs):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.service.create_target(
                        ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a", storage_profile_id="bad-profile"
                    )
        self.assertEqual(
            [record.name for record in self.manual_targets.list() if record.name == "x"], []
        )

    def test_valid_rclone_conf_file_mount_is_accepted(self):
        self.storage_profiles.save(
            make_profile("profile-1", file_secret_refs={"/run/secrets/rclone.conf": "secret-1"})
        )
        saved = self.seed_target()
        self.assertEqual(saved.storage_profile_id, "profile-1")

    # --- storage reuse conflicts ---------------------------------------------

    def test_identical_profile_or_repository_reuse_across_manual_targets_is_rejected(self):
        first = self.seed_target(profile_id="profile-1")
        self.storage_profiles.save(make_profile(profile_id="profile-2", environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY}))
        self.storage_profiles.save(make_profile(profile_id="profile-3", environment={"RESTIC_REPOSITORY": OTHER_REPOSITORY}))
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.create_target(ADMIN, ROLE_ADMIN, name="same-profile", worker_id="worker-a", storage_profile_id="profile-1", retention_policy_id=None)
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.create_target(ADMIN, ROLE_ADMIN, name="same-repo", worker_id="worker-a", storage_profile_id="profile-2", retention_policy_id=None)
        # Existing profiles cannot circumvent exclusivity by changing the scheme's case.
        self.storage_profiles.save(make_profile("profile-1", environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY.replace("rclone:", "Rclone:", 1)}))
        with self.assertRaisesRegex(ManualBackupTargetConflict, "repository is already assigned"):
            self.service.create_target(ADMIN, ROLE_ADMIN, name="case-only", worker_id="worker-a", storage_profile_id="profile-2")
        self.assertEqual(self.manual_targets.list(), [first])
        # No heuristic alias resolution: only the normalized repository string conflicts.
        self.service.create_target(ADMIN, ROLE_ADMIN, name="different-repo", worker_id="worker-a", storage_profile_id="profile-3", retention_policy_id=None)
        # Updating the first target revalidates excluding itself, so it stays valid.
        self.service.update_target(ADMIN, ROLE_ADMIN, first.id, name="renamed")
        self.assertEqual(self.manual_targets.get(first.id).name, "renamed")

    def test_conflict_errors_do_not_identify_other_targets_or_credential_values(self):
        self.storage_profiles.save(make_profile(profile_id="profile-2", environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY}))
        self.service.create_target(
            ADMIN, ROLE_ADMIN, name="private-edge", worker_id="worker-a", storage_profile_id="profile-1",
            allowed_usernames=("private-member",), enabled=True,
        )
        marker_repository = "rclone:daniel.actsis:manual-backups-with-" + REPOSITORY_SECRET_MARKER
        self.storage_profiles.save(make_profile(profile_id="profile-3", environment={"RESTIC_REPOSITORY": marker_repository}))
        # A later legacy runtime override claims the marked repository exactly.
        self.legacy_targets.save(
            BackupTargetRecord(
                name="legacy-marker-override", worker_id="worker-a",
                runtime_environment={"RESTIC_REPOSITORY": marker_repository},
            )
        )
        profile_cases = [
            dict(storage_profile_id="profile-1"),  # manual profile reuse
            dict(storage_profile_id="profile-2"),  # manual repository reuse
            dict(storage_profile_id="profile-3"),  # repository reuse against a legacy override
        ]
        for overrides in profile_cases:
            call = dict(name="probe", worker_id="worker-a", retention_policy_id=None)
            call.update(overrides)
            with self.subTest(**overrides):
                with self.assertRaises(ManualBackupTargetConflict) as context:
                    self.service.create_target(ADMIN, ROLE_ADMIN, **call)
                message = str(context.exception)
                self.assertNotIn("private-edge", message)
                self.assertNotIn(REPOSITORY_SECRET_MARKER, message)
                self.assertNotIn("in-clear", message)

    def test_visible_legacy_targets_block_assigned_profile_and_exact_repository(self):
        saved = self.seed_target(profile_id="profile-1")
        before = list(self.manual_targets.list())
        legacy_same_profile = self.legacy_targets.save(
            BackupTargetRecord(name="legacy-one", worker_id="worker-a", storage_profile_id="profile-1")
        )
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.create_target(
                ADMIN, ROLE_ADMIN, name="conflict", worker_id="worker-a", storage_profile_id="profile-1",
                retention_policy_id=None,
            )
        self.legacy_targets.delete(legacy_same_profile.id)
        legacy_runtime_override = self.legacy_targets.save(
            BackupTargetRecord(
                name="legacy-two", worker_id="worker-a",
                runtime_environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY},
            )
        )
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.create_target(
                ADMIN, ROLE_ADMIN, name="conflict", worker_id="worker-a", storage_profile_id="profile-1",
                retention_policy_id=None,
            )
        self.legacy_targets.delete(legacy_runtime_override.id)
        # A legacy repository the manual target never declares directly is
        # not observed: only runtime overrides and assigned profiles count.
        self.storage_profiles.save(
            make_profile(profile_id="profile-2", environment={"RESTIC_REPOSITORY": OTHER_REPOSITORY})
        )
        other_profile_repo = self.legacy_targets.save(
            BackupTargetRecord(name="legacy-three", worker_id="worker-a", storage_profile_id="legacy-profile")
        )
        self.service.create_target(
            ADMIN, ROLE_ADMIN, name="allowed", worker_id="worker-a", storage_profile_id="profile-2",
            retention_policy_id=None,
        )
        self.legacy_targets.delete(other_profile_repo.id)
        self.assertEqual([record.name for record in self.manual_targets.list()].count("conflict"), 0)

    def test_legacy_assigned_profile_repository_is_also_compared(self):
        self.seed_target(profile_id="profile-1")
        claim_repository = "rclone:daniel.actsis:claim-repo"
        self.storage_profiles.save(make_profile("claim-profile", environment={"RESTIC_REPOSITORY": claim_repository}))
        self.storage_profiles.save(make_profile("same-repo-profile", environment={"RESTIC_REPOSITORY": claim_repository}))
        self.storage_profiles.save(make_profile("padded-repo-profile", environment={"RESTIC_REPOSITORY": f" {claim_repository} "}))
        self.storage_profiles.save(make_profile("mixed-case-profile", environment={"RESTIC_REPOSITORY": "RCLONE:" + claim_repository.removeprefix("rclone:")}))
        self.storage_profiles.save(make_profile("other-repo-profile", environment={"RESTIC_REPOSITORY": OTHER_REPOSITORY}))
        claim = dict(name="probe", worker_id="worker-a", storage_profile_id="claim-profile", retention_policy_id=None)
        for legacy_profile_id, expect_conflict in (
            ("same-repo-profile", True),
            ("padded-repo-profile", True),
            ("mixed-case-profile", True),
            ("other-repo-profile", False),
        ):
            legacy = self.legacy_targets.save(
                BackupTargetRecord(name="legacy", worker_id="worker-a", storage_profile_id=legacy_profile_id)
            )
            with self.subTest(legacy_profile_id=legacy_profile_id):
                if expect_conflict:
                    with self.assertRaises(ManualBackupTargetConflict):
                        self.service.create_target(ADMIN, ROLE_ADMIN, **claim)
                else:
                    self.service.create_target(ADMIN, ROLE_ADMIN, **claim)
            self.legacy_targets.delete(legacy.id)

    def test_storage_validation_fails_closed_after_later_config_edits(self):
        saved = self.seed_target(profile_id="profile-1")
        self.assertIsNotNone(self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id))

        # A later legacy edit claims the same exact repository.
        legacy = self.legacy_targets.save(
            BackupTargetRecord(name="legacy", worker_id="worker-a",
                               runtime_environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY})
        )
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(ADMIN, ROLE_ADMIN, saved.id, name="renamed")
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id)
        self.legacy_targets.save(dataclasses.replace(legacy, runtime_environment={}))
        self.assertIsNotNone(self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id))

        # A later profile edit drops the required password reference.
        broken_profile = dataclasses.replace(
            self.storage_profiles.get("profile-1"), secret_refs={}
        )
        self.storage_profiles.save(broken_profile)
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id)
        self.legacy_targets.delete(legacy.id)
        self.storage_profiles.save(dataclasses.replace(broken_profile, secret_refs={"RESTIC_PASSWORD": "secret-1"}))
        self.assertIsNotNone(self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id))

    def test_submit_revalidation_error_leaks_no_credential_material(self):
        saved = self.seed_target(profile_id="profile-1")
        self.storage_profiles.save(
            dataclasses.replace(
                self.storage_profiles.get("profile-1"),
                environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY}
                | {"RESTIC_PASSWORD": REPOSITORY_SECRET_MARKER},
            )
        )
        with self.assertRaises(ManualBackupTargetUnavailable) as context:
            self.service.authorize_submission(OPERATOR, ROLE_OPERATOR, saved.id)
        self.assertNotIn(REPOSITORY_SECRET_MARKER, str(context.exception))

    def test_trusted_coordinator_revalidation_returns_the_explicit_repository(self):
        enabled = self.seed_target(profile_id="profile-1")
        self.storage_profiles.save(make_profile("profile-2", environment={"RESTIC_REPOSITORY": OTHER_REPOSITORY}))
        disabled = self.seed_target(
            name="disabled-target", profile_id="profile-2", repository=OTHER_REPOSITORY, enabled=False
        )
        # T4 worker claims and T5 reads call this after their own authorization;
        # disabled targets stay revalidable because they remain readable.
        self.assertEqual(self.service.revalidate_target_storage(enabled.id), MANUAL_REPOSITORY)
        self.assertEqual(self.service.revalidate_target_storage(disabled.id), OTHER_REPOSITORY)
        self.legacy_targets.save(
            BackupTargetRecord(
                name="legacy", worker_id="worker-a",
                runtime_environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY},
            )
        )
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.revalidate_target_storage(enabled.id)
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.revalidate_target_storage("missing-target")

    # --- serialization ---------------------------------------------------------

    def test_concurrent_creates_claiming_the_same_profile_serialize(self):
        successes, counters = [], {"conflicts": 0}
        lock = threading.Lock()
        start = threading.Barrier(4)

        def create(index):
            start.wait()
            try:
                record = self.service.create_target(
                    ADMIN, ROLE_ADMIN, name=f"t-{index}", worker_id="worker-a",
                    storage_profile_id="profile-1", retention_policy_id=None,
                )
                with lock:
                    successes.append(record.id)
            except ManualBackupTargetConflict:
                with lock:
                    counters["conflicts"] += 1

        threads = [threading.Thread(target=create, args=(index,)) for index in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(successes), 1)
        self.assertEqual(counters["conflicts"], 3)
        self.assertEqual(len(self.manual_targets.list()), 1)


class StubRemoteAliasResolver:
    """Profile-scoped stub for the injected rclone remote-alias resolver."""

    def __init__(self, aliases):
        self.aliases = dict(aliases)
        self.calls = []

    def __call__(self, profile):
        self.calls.append(profile)
        return self.aliases.get(profile.id)


class StubLegacyRepositoryResolver:
    """Stub for the injected legacy effective-repository resolver."""

    def __init__(self, mapping):
        self.mapping = dict(mapping)
        self.calls = []

    def __call__(self, legacy_target):
        self.calls.append(legacy_target.id)
        return self.mapping.get(legacy_target.id)


class ManualBackupDerivedRepositoryTests(unittest.TestCase):
    """Derived manual repositories: profile remote + Settings base + target id.

    Rclone storage profiles without a direct RESTIC_REPOSITORY declaration
    resolve to ``rclone:<profile remote>:<Settings base>/manual-targets/<id>``
    using the selected profile's own verified remote alias only, the effective
    RESTIC_PASSWORD reference (profile reference first, Settings default only
    as a derived fallback) and the immutable target identifier generated
    before creation. Explicit declarations keep their exact earlier behavior.
    """

    def setUp(self):
        self.manual_targets = InMemoryManualBackupTargetRepository()
        self.legacy_targets = InMemoryTargetRepository()
        self.workers = InMemoryWorkerRepository()
        self.storage_profiles = InMemoryStorageProfileRepository()
        self.retention_policies = InMemoryRetentionPolicyRepository()
        self.secrets = InMemorySecretRepository()
        self.workers.save(make_worker())
        self.secrets.save(make_secret(DEFAULT_PASSWORD_REF))
        self.secrets.save(make_secret(SECOND_PASSWORD_REF))
        self.remote_resolver = StubRemoteAliasResolver(
            {"derived-profile": PROFILE_ALIAS, "derived-profile-b": PROFILE_ALIAS, "other-alias-profile": "OtherRemote"}
        )
        self.legacy_resolver = StubLegacyRepositoryResolver({})
        self.settings = SettingsRecord(
            restic_repository_base=SETTINGS_BASE,
            restic_password_secret_id=DEFAULT_PASSWORD_REF,
        )
        self.service = ManualBackupTargetService(
            manual_targets=self.manual_targets,
            workers=self.workers,
            storage_profiles=self.storage_profiles,
            retention_policies=self.retention_policies,
            secrets=self.secrets,
            legacy_targets=self.legacy_targets,
            profile_rclone_remote_resolver=self.remote_resolver,
            settings_provider=lambda: self.settings,
            legacy_effective_repository_resolver=self.legacy_resolver,
        )

    # --- helpers -----------------------------------------------------------

    def save_derived_profile(self, profile_id="derived-profile", secret_refs=None, environment=None):
        self.storage_profiles.save(
            make_profile(
                profile_id,
                environment={} if environment is None else environment,
                secret_refs=secret_refs if secret_refs is not None else {},
                file_secret_refs={"/run/secrets/rclone.conf": "conf-secret-1"},
            )
        )

    def create_derived(self, profile_id="derived-profile", **overrides):
        self.save_derived_profile(profile_id)
        call = dict(
            name="derived-target", worker_id="worker-a",
            storage_profile_id=profile_id, retention_policy_id=None,
        )
        call.update(overrides)
        return self.service.create_target(ADMIN, ROLE_ADMIN, **call)

    def derived_repository(self, target, *, base=SETTINGS_BASE, alias=PROFILE_ALIAS):
        return f"rclone:{alias}:{base}/manual-targets/{target.id}"

    # --- resolution ----------------------------------------------------------

    def test_derived_repository_uses_profile_alias_settings_base_and_immutable_target_id(self):
        target = self.create_derived()
        expected = self.derived_repository(target)
        self.assertEqual(self.service.revalidate_target_storage(target.id), expected)
        identity = self.service.resolve_storage_identity(target.id)
        self.assertEqual(identity.repository, expected)
        # Derived-only fallback: no profile RESTIC_PASSWORD reference, so the
        # Settings default secret reference is the effective one.
        self.assertEqual(identity.password_ref, DEFAULT_PASSWORD_REF)
        self.assertTrue(identity.derived)
        # The path is name-independent and immutable: a later rename keeps it.
        updated = self.service.update_target(ADMIN, ROLE_ADMIN, target.id, name="renamed")
        self.assertEqual(updated.id, target.id)
        self.assertEqual(self.service.revalidate_target_storage(updated.id), expected)

    def test_derived_composition_fails_at_create_for_unsupported_aliases_or_namespace_bases(self):
        """T2: an alias or Settings base the worker namespace guard cannot
        accept must fail at create time, never create-success/write-fail."""
        from src.manual_backup_limits import is_vaultline_derived_manual_repository
        for alias in ("Team Remote", "x" * 256, "alias\ttab", "alias/2"):
            self.remote_resolver.aliases["derived-profile"] = alias
            with self.subTest(alias=alias[:14]):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.create_derived()
                self.assertFalse(
                    is_vaultline_derived_manual_repository(
                        f"rclone:{alias}:{SETTINGS_BASE}/manual-targets/{str(__import__('uuid').uuid4())}"
                    )
                )
        self.remote_resolver.aliases["derived-profile"] = PROFILE_ALIAS
        for base in ("/srv/Backups/manual-targets", "/srv/manual-targets/Base", "rclone:GlobalRemote:/srv/manual-targets/Base"):
            self.settings = SettingsRecord(
                restic_repository_base=base, restic_password_secret_id=DEFAULT_PASSWORD_REF
            )
            with self.subTest(base=base):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.create_derived()
        self.assertEqual(self.manual_targets.list(), [], "rejected creates never persist")

    def test_derived_composition_and_the_worker_namespace_predicate_agree(self):
        """Every repository the Control Plane composed is exactly one the
        worker accepts for the managed-init opt-in: one shared predicate."""
        from src.manual_backup_limits import is_vaultline_derived_manual_repository
        target = self.create_derived()
        composed = self.service.revalidate_target_storage(target.id)
        self.assertTrue(is_vaultline_derived_manual_repository(composed))
        # Case preservation and an rclone-shaped Settings base stay acceptable.
        self.settings = SettingsRecord(
            restic_repository_base="rclone:GlobalRemote:/Vault/Base", restic_password_secret_id=DEFAULT_PASSWORD_REF
        )
        self.assertEqual(
            self.service.revalidate_target_storage(target.id),
            f"rclone:{PROFILE_ALIAS}:/Vault/Base/manual-targets/{target.id}",
        )
        self.assertTrue(
            is_vaultline_derived_manual_repository(self.service.revalidate_target_storage(target.id))
        )

    def test_derived_repository_selection_prefers_the_profile_remote_and_preserves_case(self):
        self.settings = SettingsRecord(
            restic_repository_base=f"rclone:{SETTINGS_ALIAS}:/Vault/Base",
            restic_password_secret_id=DEFAULT_PASSWORD_REF,
        )
        profile_alias_target = self.create_derived("derived-profile")
        other_alias_target = self.create_derived("other-alias-profile", name="other")
        self.assertEqual(
            self.service.revalidate_target_storage(profile_alias_target.id),
            self.derived_repository(profile_alias_target, base="/Vault/Base"),
        )
        self.assertEqual(
            self.service.revalidate_target_storage(other_alias_target.id),
            f"rclone:OtherRemote:/Vault/Base/manual-targets/{other_alias_target.id}",
        )
        self.assertNotIn(SETTINGS_ALIAS, self.service.revalidate_target_storage(profile_alias_target.id))

    def test_derived_password_prefers_the_profile_reference_over_the_settings_default(self):
        self.save_derived_profile(secret_refs={"RESTIC_PASSWORD": SECOND_PASSWORD_REF})
        target = self.service.create_target(
            ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a",
            storage_profile_id="derived-profile", retention_policy_id=None,
        )
        self.assertEqual(self.service.resolve_storage_identity(target.id).password_ref, SECOND_PASSWORD_REF)

    def test_derived_fails_closed_for_unusable_bases_aliases_and_settings(self):
        for base in (
            "", "   ", f" {SETTINGS_BASE}", SETTINGS_BASE + "\n",
            "/srv/../escape", "backups/..", "a/../../b",
            "s3:bucket/somewhere", "smb://host/share", "rest:http://x",
        ):
            self.settings = SettingsRecord(restic_repository_base=base, restic_password_secret_id=DEFAULT_PASSWORD_REF)
            with self.subTest(base=base):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.create_derived()
        # Missing settings and a missing/unresolvable profile remote alias.
        self.settings = SettingsRecord(restic_repository_base=SETTINGS_BASE, restic_password_secret_id=DEFAULT_PASSWORD_REF)
        self.service.settings_provider = lambda: None
        with self.assertRaises(ManualBackupTargetConflict):
            self.create_derived()
        self.service.settings_provider = lambda: self.settings
        self.remote_resolver.aliases.clear()
        with self.assertRaises(ManualBackupTargetConflict):
            self.create_derived()
        def broken_resolver(profile):
            raise RuntimeError("resolver unavailable")
        self.service.profile_rclone_remote_resolver = broken_resolver
        with self.assertRaises(ManualBackupTargetConflict):
            self.create_derived()
        self.assertEqual(self.manual_targets.list(), [], "rejected creates never persist")

    def test_derived_fails_closed_without_any_restic_password_reference(self):
        self.settings = SettingsRecord(restic_repository_base=SETTINGS_BASE, restic_password_secret_id=None)
        with self.assertRaises(ManualBackupTargetConflict):
            self.create_derived()
        # An unknown Settings default secret fails the existence-only check.
        self.settings = SettingsRecord(restic_repository_base=SETTINGS_BASE, restic_password_secret_id="unknown-default")
        with self.assertRaises(ManualBackupTargetConflict):
            self.create_derived()
        self.assertEqual(self.manual_targets.list(), [])

    def test_explicit_repositories_keep_exact_behavior_with_resolvers_injected(self):
        for repository in ("", "   ", "s3:bucket/restic", "rclone:", f" {MANUAL_REPOSITORY}"):
            self.save_derived_profile(environment={"RESTIC_REPOSITORY": repository})
            with self.subTest(repository=repository):
                with self.assertRaises(ManualBackupTargetConflict):
                    self.service.create_target(
                        ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a",
                        storage_profile_id="derived-profile", retention_policy_id=None,
                    )
        self.assertEqual(self.manual_targets.list(), [])
        self.save_derived_profile(
            environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY},
            secret_refs={"RESTIC_PASSWORD": SECOND_PASSWORD_REF},
        )
        saved = self.service.create_target(
            ADMIN, ROLE_ADMIN, name="x", worker_id="worker-a",
            storage_profile_id="derived-profile", retention_policy_id=None,
        )
        identity = self.service.resolve_storage_identity(saved.id)
        self.assertEqual(identity.repository, MANUAL_REPOSITORY)
        self.assertFalse(identity.derived)
        self.assertEqual(identity.password_ref, SECOND_PASSWORD_REF)

    # --- exclusive storage ---------------------------------------------------

    def test_derived_targets_stay_exclusive_across_profiles_and_repositories(self):
        first = self.create_derived("derived-profile")
        derived_repo = self.derived_repository(first)
        # A different derived profile resolves to a distinct immutable path.
        second = self.create_derived("derived-profile-b", name="second")
        self.assertNotEqual(self.service.revalidate_target_storage(first.id), self.service.revalidate_target_storage(second.id))
        # An explicit manual target claiming the exact derived repository conflicts.
        self.storage_profiles.save(
            make_profile("explicit-copy", environment={"RESTIC_REPOSITORY": derived_repo})
        )
        with self.assertRaises(ManualBackupTargetConflict):
            self.create_derived("explicit-copy", name="explicit", storage_profile_id="explicit-copy")
        self.assertEqual(len(self.manual_targets.list()), 2)

    def test_derived_repository_revalidation_fails_closed_on_legacy_overrides(self):
        target = self.create_derived()
        derived_repo = self.derived_repository(target)
        legacy = self.legacy_targets.save(
            BackupTargetRecord(
                name="legacy", worker_id="worker-a",
                runtime_environment={"RESTIC_REPOSITORY": derived_repo},
            )
        )
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.revalidate_target_storage(target.id)
        with self.assertRaises(ManualBackupTargetConflict):
            self.service.update_target(ADMIN, ROLE_ADMIN, target.id, name="renamed")
        self.assertEqual(self.manual_targets.get(target.id).name, "derived-target")
        self.legacy_targets.save(dataclasses.replace(legacy, runtime_environment={}))
        self.assertEqual(self.service.revalidate_target_storage(target.id), derived_repo)

    def test_derived_repository_conflicts_with_observed_legacy_effective_repositories(self):
        target = self.create_derived()
        derived_repo = self.derived_repository(target)
        legacy = self.legacy_targets.save(
            BackupTargetRecord(name="legacy", worker_id="worker-a", storage_profile_id="legacy-profile")
        )
        # A deterministically observable legacy effective repository equal to
        # the derived repository is a conflict; a distinct one is not.
        self.legacy_resolver.mapping[legacy.id] = derived_repo
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.revalidate_target_storage(target.id)
        self.legacy_resolver.mapping[legacy.id] = OTHER_REPOSITORY
        self.assertEqual(self.service.revalidate_target_storage(target.id), derived_repo)
        self.legacy_resolver.mapping[legacy.id] = " " + derived_repo + " "
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.revalidate_target_storage(target.id)

    def test_resolvers_receive_records_only_and_effective_settings_changes_fail_closed(self):
        target = self.create_derived()
        self.assertTrue(all(getattr(p, "id", None) for p in self.remote_resolver.calls))
        self.assertEqual(getattr(self.remote_resolver.calls[-1], "id", None), "derived-profile")
        # A later Settings edit that drops the base fails closed on revalidation.
        self.settings = SettingsRecord(restic_repository_base="", restic_password_secret_id=DEFAULT_PASSWORD_REF)
        with self.assertRaises(ManualBackupTargetUnavailable):
            self.service.revalidate_target_storage(target.id)


class _RaceClock:
    def __init__(self):
        self.value = datetime(2025, 3, 1, 12, 30, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.value


def _signal_after_register(versions, event):
    """Set ``event`` after every successful registration (mode-agnostic)."""
    original_register = versions.register

    def register(record):
        result = original_register(record)
        event.set()
        return result

    versions.register = register
    return versions


def _seed_write_attempt(targets, target_id, *, job_id, job_status=None, job_command="manual_backup.write"):
    """Seed one pending submission and (optionally) its durable write job."""
    targets.manual_versions.register(
        ManualBackupVersionRecord(
            job_id=job_id,
            target_id=target_id,
            uploader_username="admin-user",
            filename="edge.cfg",
            repository_fingerprint=RACE_FINGERPRINT,
            submitted_at=SEED_NOW,
        )
    )
    if job_status is not None:
        targets.manual_jobs.save(
            JobRecord(
                id=job_id,
                worker_id="worker-a",
                command=job_command,
                payload={},
                requested_by="manual_backups",
                target_id=None,
                trigger="manual_backups",
                status=job_status,
            )
        )


class ManualBackupTargetDeletionTests(unittest.TestCase):
    """The guarded admin-only delete over the T7 target service (S1/S2).

    Version and job metadata are synthetic, bounded, seeded through the same
    public repositories the guard reads. Nothing here touches Restic data,
    storage profiles, credentials or legacy targets, and nothing is enqueued
    by the deletion path itself.
    """

    def setUp(self):
        self.manual_targets = InMemoryManualBackupTargetRepository()
        self.legacy_targets = InMemoryTargetRepository()
        self.workers = InMemoryWorkerRepository()
        self.storage_profiles = InMemoryStorageProfileRepository()
        self.retention_policies = InMemoryRetentionPolicyRepository()
        self.secrets = InMemorySecretRepository()
        self.workers.save(make_worker("worker-a"))
        self.storage_profiles.save(make_profile())
        self.retention_policies.save(make_policy())
        self.secrets.save(make_secret())
        self.versions = InMemoryManualBackupVersionRepository()
        self.jobs = InMemoryJobRepository()
        self.service = self.build_service(with_history=True)

    def build_service(self, *, with_history):
        kwargs = (
            {"manual_versions": self.versions, "manual_jobs": self.jobs}
            if with_history
            else {}
        )
        return ManualBackupTargetService(
            manual_targets=self.manual_targets,
            workers=self.workers,
            storage_profiles=self.storage_profiles,
            retention_policies=self.retention_policies,
            secrets=self.secrets,
            legacy_targets=self.legacy_targets,
            **kwargs,
        )

    def seed_target(self, *, name="edge", enabled=True):
        return self.service.create_target(
            "admin-user",
            ROLE_ADMIN,
            name=name,
            worker_id="worker-a",
            storage_profile_id="profile-1",
            enabled=enabled,
        )

    def delete_blocked(self, target_id):
        with self.assertRaises(ManualBackupTargetDeleteBlocked) as context:
            self.service.delete_target("admin-user", ROLE_ADMIN, target_id)
        self.assertIsNotNone(self.manual_targets.get(target_id))
        return context.exception

    def write_job(self, target_id, *, job_id="write-1", status=JobStatus.PENDING):
        return self.jobs.save(
            JobRecord(
                id=job_id,
                worker_id="worker-a",
                command="manual_backup.write",
                payload={},
                requested_by="manual_backups",
                target_id=None,
                trigger="manual_backups",
                status=status,
            )
        )

    def retention_job(self, target_id, *, job_id="retention-1", status=JobStatus.PENDING):
        return self.jobs.save(
            JobRecord(
                id=job_id,
                worker_id="worker-a",
                command="manual_backup.retention",
                payload={"manual_target_id": target_id, "forget_args": ["--keep-daily", "7"]},
                requested_by="manual_backups",
                target_id=None,
                trigger="manual_backups",
                status=status,
            )
        )

    def submission(self, job_id="write-1"):
        self.versions.register(
            ManualBackupVersionRecord(
                job_id=job_id,
                target_id=self.target_id,
                uploader_username="admin-user",
                filename="edge.cfg",
                repository_fingerprint=RACE_FINGERPRINT,
                submitted_at=SEED_NOW,
            )
        )

    # --- authorization ---------------------------------------------------------

    def test_delete_requires_admin_and_gives_a_uniform_miss_on_absence(self):
        self.target_id = self.seed_target().id
        for username, role in (
            ("viewer-user", ROLE_VIEWER),
            ("operator-user", ROLE_OPERATOR),
            ("admin-user", ROLE_OPERATOR),
            ("", ROLE_ADMIN),
        ):
            with self.subTest(identity=(username, role)):
                with self.assertRaises(ManualBackupTargetAccessDenied):
                    self.service.delete_target(username, role, self.target_id)
                self.assertIsNotNone(self.manual_targets.get(self.target_id))
        with self.assertRaises(ManualBackupTargetConflict) as absent:
            self.service.delete_target("admin-user", ROLE_ADMIN, "no-such-target")
        self.assertEqual(str(absent.exception), "unknown manual backup target")
        self.assertEqual([item.id for item in self.manual_targets.list()], [self.target_id])

    # --- guards ------------------------------------------------------------------

    def test_delete_is_blocked_by_a_confirmed_version_with_the_versions_code(self):
        target = self.seed_target()
        _seed_write_attempt(self.service, target.id, job_id="write-1")
        self.versions.confirm("write-1", SNAPSHOT_ID, SEED_NOW)
        blocked = self.delete_blocked(target.id)
        self.assertEqual(blocked.code, "manual_backup_target_has_versions")
        # The confirmed record stays exactly as it was after the refusal.
        confirmed = self.versions.get_submission("write-1")
        self.assertFalse(confirmed.is_pending)
        self.assertIsNotNone(confirmed.snapshot_id)

    def test_delete_is_blocked_by_reconcilable_write_attempts_with_the_active_code(self):
        for attempt, status, command in (
            ("missing-job", None, "manual_backup.write"),
            ("nonmatching-command", JobStatus.SUCCEEDED, "backup.run"),
            ("queued", JobStatus.PENDING, "manual_backup.write"),
            ("running", JobStatus.IN_PROGRESS, "manual_backup.write"),
            ("unconfirmed-status", JobStatus.UNCONFIRMED, "manual_backup.write"),
            ("succeeded-unconfirmed", JobStatus.SUCCEEDED, "manual_backup.write"),
        ):
            with self.subTest(attempt=attempt):
                self.setUp()
                target = self.seed_target(name=attempt)
                _seed_write_attempt(
                    self.service,
                    target.id,
                    job_id="write-1",
                    job_status=status,
                    job_command=command,
                )
                blocked = self.delete_blocked(target.id)
                self.assertEqual(blocked.code, "manual_backup_target_has_active_jobs")
                self.assertTrue(self.versions.get_submission("write-1").is_pending)
                if status is not None:
                    self.assertEqual(self.jobs.get("write-1").status, status)
                    self.assertEqual(self.jobs.get("write-1").command, command)

    def test_delete_is_blocked_by_inflight_retention_even_without_versions(self):
        for attempt, status in (
            ("queued", JobStatus.PENDING),
            ("running", JobStatus.IN_PROGRESS),
            ("unconfirmed", JobStatus.UNCONFIRMED),
        ):
            with self.subTest(attempt=attempt):
                self.setUp()
                target = self.seed_target(name=f"retention-{attempt}")
                self.retention_job(target.id, status=status)
                self.assertEqual(self.versions.list_confirmed(target.id), [])
                blocked = self.delete_blocked(target.id)
                self.assertEqual(blocked.code, "manual_backup_target_has_active_jobs")
                self.assertEqual(self.jobs.get("retention-1").status, status)

    # --- allowed deletions ------------------------------------------------------

    def test_delete_succeeds_with_terminal_failed_attempts_and_keeps_metadata_inert(self):
        for attempt, status in (("failed", JobStatus.FAILED), ("canceled", JobStatus.CANCELED)):
            with self.subTest(attempt=attempt):
                self.setUp()
                target = self.seed_target(name=attempt, enabled=False)
                _seed_write_attempt(
                    self.service,
                    target.id,
                    job_id="write-1",
                    job_status=status,
                )
                self.service.delete_target("admin-user", ROLE_ADMIN, target.id)
                self.assertIsNone(self.manual_targets.get(target.id))
                # No attempts, remote data or audit metadata are erased.
                record = self.versions.get_submission("write-1")
                self.assertIsNotNone(record)
                self.assertTrue(record.is_pending)
                self.assertEqual(record.target_id, target.id)
                self.assertEqual(self.versions.list_confirmed(target.id), [])
                self.assertEqual(self.jobs.get("write-1").status, status)
                self.assertEqual(
                    [job.command for job in self.jobs.list()],
                    ["manual_backup.write"],
                )

    def test_delete_after_terminal_retention_succeeds(self):
        target = self.seed_target(name="retention-done")
        self.retention_job(target.id, status=JobStatus.FAILED)
        self.service.delete_target("admin-user", ROLE_ADMIN, target.id)
        self.assertIsNone(self.manual_targets.get(target.id))
        self.assertEqual(self.jobs.get("retention-1").status, JobStatus.FAILED)

    # --- limits ------------------------------------------------------------------

    def test_delete_without_history_collaborators_fails_closed(self):
        target = self.seed_target()
        bare = self.build_service(with_history=False)
        with self.assertRaises(ManualBackupTargetDeleteBlocked) as context:
            bare.delete_target("admin-user", ROLE_ADMIN, target.id)
        self.assertEqual(context.exception.code, "manual_backup_target_has_active_jobs")
        self.assertIsNotNone(self.manual_targets.get(target.id))

    def test_delete_fails_closed_on_unknown_or_missing_write_job_status(self):
        # Allow-by-exclusion is fail-open: any status that is not provably a
        # terminal FAILED/CANCELED attempt (including unknown legacy values
        # and a missing status) must fail closed on the active-jobs code.
        for attempt, status in (
            ("legacy-unknown", "reconciling"),
            ("missing-status", None),
        ):
            with self.subTest(attempt=attempt):
                self.setUp()
                target = self.seed_target(name=attempt)
                _seed_write_attempt(self.service, target.id, job_id="write-1")
                self.write_job(target.id, job_id="write-1", status=status)
                blocked = self.delete_blocked(target.id)
                self.assertEqual(blocked.code, "manual_backup_target_has_active_jobs")
                self.assertIsNotNone(self.manual_targets.get(target.id))

    def test_a_concurrent_patch_cannot_resurrect_a_deleted_target(self):
        target = self.seed_target(name="resurrect")
        patch_read_the_record = threading.Event()
        delete_finished = threading.Event()
        original_get = self.manual_targets.get

        def get(target_id):
            result = original_get(target_id)
            # Hold the PATCH exactly between its metadata read and its write
            # until the delete has finished. Under one shared serialization
            # the delete simply cannot start while the PATCH holds the span,
            # so this wait expires and the bounded timeout keeps the test
            # deadlock-free; without it, the delete removes the record and
            # the stale write below resurrects it.
            patch_read_the_record.set()
            delete_finished.wait(timeout=1.0)
            return result

        self.manual_targets.get = get
        patch_outcome = {}

        def patch_late():
            try:
                patch_outcome["result"] = self.service.update_target(
                    "admin-user", ROLE_ADMIN, target.id, name="resurrected"
                )
            except Exception as error:
                patch_outcome["error"] = error

        patcher = threading.Thread(target=patch_late)
        patcher.start()
        self.assertTrue(patch_read_the_record.wait(5))
        self.service.delete_target("admin-user", ROLE_ADMIN, target.id)
        delete_finished.set()
        patcher.join(5)
        self.assertFalse(patcher.is_alive())
        self.assertIsNone(
            self.manual_targets.get(target.id),
            "a metadata write serialized after (or during) a successful delete "
            "must never resurrect the deleted registry record",
        )

    def test_a_delete_that_wins_makes_the_concurrent_patch_a_uniform_miss(self):
        target = self.seed_target(name="delete-first")
        delete_removed_the_record = threading.Event()
        original_delete = self.manual_targets.delete

        def delete(target_id):
            result = original_delete(target_id)
            delete_removed_the_record.set()
            return result

        self.manual_targets.delete = delete
        patch_outcome = {}

        def patch_after_delete():
            delete_removed_the_record.wait(5)
            try:
                patch_outcome["result"] = self.service.update_target(
                    "admin-user", ROLE_ADMIN, target.id, name="too-late"
                )
            except Exception as error:
                patch_outcome["error"] = error

        patcher = threading.Thread(target=patch_after_delete)
        patcher.start()
        self.service.delete_target("admin-user", ROLE_ADMIN, target.id)
        patcher.join(5)
        self.assertFalse(patcher.is_alive())
        self.assertIsInstance(patch_outcome.get("error"), ManualBackupTargetConflict)
        self.assertEqual(
            str(patch_outcome["error"]), "unknown manual backup target"
        )
        self.assertIsNone(self.manual_targets.get(target.id))

    def test_deletion_never_touches_shared_profile_state_or_enqueues_anything(self):
        target = self.seed_target(name="spared-storage")
        _seed_write_attempt(
            self.service, target.id, job_id="write-1", job_status=JobStatus.FAILED
        )
        self.service.delete_target("admin-user", ROLE_ADMIN, target.id)
        self.assertIsNotNone(self.storage_profiles.get("profile-1"))
        self.assertIsNotNone(self.secrets.get("secret-1"))
        self.assertIsNotNone(self.retention_policies.get("policy-1"))
        self.assertEqual(self.legacy_targets.list(), [])
        self.assertEqual(
            [job.command for job in self.jobs.list()],
            ["manual_backup.write"],
            "only the pre-seeded synthetic write job exists; deletion enqueued nothing",
        )
        recreated = self.seed_target(name="spared-storage-again")
        self.assertIsNotNone(self.manual_targets.get(recreated.id))


class _LifetimeRaceWorld:
    """Both repository modes for the delete-vs-enqueue lifecycle race tests."""

    sqlite = False

    def make_manual_targets(self):
        if self.sqlite:
            self.database_path = f"{self._temp_directory}/race-manual-targets.sqlite3"
            return SQLiteManualBackupTargetRepository(self.database_path)
        return InMemoryManualBackupTargetRepository()

    def make_versions(self):
        if self.sqlite:
            return SQLiteManualBackupVersionRepository(self.database_path)
        return InMemoryManualBackupVersionRepository()

    def make_jobs(self):
        if self.sqlite:
            return SQLiteJobRepository(self.database_path)
        return InMemoryJobRepository()

    def make_world(self):
        manual_targets = self.make_manual_targets()
        versions = self.make_versions()
        jobs = self.make_jobs()
        workers = InMemoryWorkerRepository()
        storage_profiles = InMemoryStorageProfileRepository()
        retention_policies = InMemoryRetentionPolicyRepository()
        secrets = InMemorySecretRepository()
        legacy_targets = InMemoryTargetRepository()
        workers.save(make_worker("worker-a"))
        storage_profiles.save(make_profile())
        retention_policies.save(make_policy())
        secrets.save(make_secret())
        targets = ManualBackupTargetService(
            manual_targets=manual_targets,
            workers=workers,
            storage_profiles=storage_profiles,
            retention_policies=retention_policies,
            secrets=secrets,
            legacy_targets=legacy_targets,
            manual_versions=versions,
            manual_jobs=jobs,
        )
        submission = ManualBackupSubmissionService(
            targets=targets,
            manual_targets=manual_targets,
            versions=versions,
            jobs=jobs,
            staging=ManualBackupStaging(),
            repository_fingerprint=lambda target: RACE_FINGERPRINT,
            eligible_worker=lambda worker_id: True,
            clock=_RaceClock(),
        )
        target = targets.create_target(
            "admin-user", ROLE_ADMIN, name="edge", worker_id="worker-a", storage_profile_id="profile-1"
        )
        return targets, submission, target


class ManualTargetLifecycleRaceContract:
    """Delete vs manual submission enqueue under one shared lifecycle lock.

    The single-Control-Plane lock makes both interleavings safe: either the
    enqueue succeeds while the target still exists (so the guarded delete is
    refused on the now-active attempt) or the delete wins (so the submission
    revalidates against the removed target and misses without a durable
    write). No other interleaving is acceptable.
    """

    def test_delete_loses_to_a_concurrent_submission_enqueue(self):
        targets, submission, target = self.make_world()
        registered = threading.Event()
        _signal_after_register(targets.manual_versions, registered)
        outcome = {}

        def delete_once():
            registered.wait(5)
            try:
                targets.delete_target("admin-user", ROLE_ADMIN, target.id)
                outcome["result"] = "deleted"
            except ManualBackupTargetDeleteBlocked as blocked:
                outcome["result"] = blocked.code

        deleter = threading.Thread(target=delete_once)
        deleter.start()
        job_id = submission.submit(
            "admin-user", ROLE_ADMIN, target.id, b"race-bytes",
            filename="race.cfg", note="Update DNS settings",
        )
        deleter.join(5)
        self.assertFalse(deleter.is_alive())
        self.assertIsInstance(job_id, str)
        self.assertEqual(outcome["result"], "manual_backup_target_has_active_jobs")
        record = targets.manual_versions.get_submission(job_id)
        self.assertIsNotNone(record)
        self.assertTrue(record.is_pending)
        self.assertIsNotNone(targets.manual_jobs.get(job_id))
        # A later terminal outcome frees the target for deletion.
        job = targets.manual_jobs.get(job_id)
        job.status = JobStatus.FAILED
        targets.manual_jobs.save(job)
        targets.delete_target("admin-user", ROLE_ADMIN, target.id)
        self.assertIsNone(targets.manual_targets.get(target.id))

    def test_delete_wins_and_a_concurrent_submission_is_a_uniform_miss(self):
        targets, submission, target = self.make_world()
        inside_delete = threading.Event()
        state = {"seen": False}
        original_get = targets.manual_targets.get

        def get(target_id):
            result = original_get(target_id)
            if not state["seen"]:
                state["seen"] = True
                inside_delete.set()
            return result

        targets.manual_targets.get = get
        outcome = {}

        def submit_late():
            inside_delete.wait(5)
            outcome["result"] = submission.submit(
                "admin-user", ROLE_ADMIN, target.id, b"race-bytes", filename="race.cfg"
            )

        submitter = threading.Thread(target=submit_late)
        submitter.start()
        targets.delete_target("admin-user", ROLE_ADMIN, target.id)
        submitter.join(5)
        self.assertFalse(submitter.is_alive())
        self.assertIsNone(targets.manual_targets.get(target.id))
        self.assertIsNone(outcome.get("result"))
        self.assertEqual(
            [record.target_id for record in targets.manual_versions.list_confirmed(target.id)],
            [],
        )


class MemoryRepositoryLifecycleRaceTests(
    ManualTargetLifecycleRaceContract, _LifetimeRaceWorld, unittest.TestCase
):
    sqlite = False


class SQLiteRepositoryLifecycleRaceTests(
    ManualTargetLifecycleRaceContract, _LifetimeRaceWorld, unittest.TestCase
):
    sqlite = True

    def setUp(self):
        self._temp_directory = tempfile.mkdtemp(prefix="manual-target-race-")
        self.addCleanup(shutil.rmtree, self._temp_directory, True)


class _RetentionGuardWorld:
    """Both job-repository modes for the retention status gate guard."""

    sqlite = False
    #: Only the in-memory job rows can carry a NULL status (the SQLite jobs
    #: status column is NOT NULL); the SQL gate blocks NULL defensively anyway.
    supports_null_status = False

    def make_job_repository(self):
        if self.sqlite:
            self.database_path = f"{self._temp_directory}/retention-guard.sqlite3"
            return SQLiteJobRepository(self.database_path)
        return InMemoryJobRepository()

    def make_world(self):
        manual_targets = InMemoryManualBackupTargetRepository()
        versions = InMemoryManualBackupVersionRepository()
        jobs = self.make_job_repository()
        workers = InMemoryWorkerRepository()
        storage_profiles = InMemoryStorageProfileRepository()
        retention_policies = InMemoryRetentionPolicyRepository()
        secrets = InMemorySecretRepository()
        workers.save(make_worker("worker-a"))
        storage_profiles.save(make_profile())
        retention_policies.save(make_policy())
        secrets.save(make_secret())
        targets = ManualBackupTargetService(
            manual_targets=manual_targets,
            workers=workers,
            storage_profiles=storage_profiles,
            retention_policies=retention_policies,
            secrets=secrets,
            legacy_targets=InMemoryTargetRepository(),
            manual_versions=versions,
            manual_jobs=jobs,
        )
        target = targets.create_target(
            "admin-user", ROLE_ADMIN, name="retention-guard", worker_id="worker-a", storage_profile_id="profile-1"
        )
        return targets, versions, jobs, target

    @staticmethod
    def retention_job(jobs, target, *, job_id, status):
        return jobs.save(
            JobRecord(
                id=job_id,
                worker_id=target.worker_id,
                command="manual_backup.retention",
                payload={"manual_target_id": target.id, "forget_args": ["--keep-daily", "7"]},
                requested_by="manual_backups",
                target_id=None,
                trigger="manual_backups",
                status=status,
            )
        )


class RetentionStatusGuardContract:
    """One guard, both backing modes: the retention status gate fails closed.

    The bounded retention-reference query matches the exact command and the
    exact payload reference exactly as before, but every matching job status
    is treated as active except the known terminal outcomes — the exact
    ``succeeded``/``failed``/``canceled`` values (the documented ``cancelled``
    alias normalizes to ``canceled``). An unknown status such as ``paused``
    cannot prove active state is over, so the delete is refused with the
    exact ``manual_backup_target_has_active_jobs`` code and no stored state
    changes; a terminal retention job alone leaves the target deletable.
    """

    def test_retention_status_gate_is_fail_closed_for_unknown_states(self):
        cases = [
            ("unknown-paused", "paused", True),
            ("terminal-succeeded", JobStatus.SUCCEEDED, False),
            ("terminal-failed", JobStatus.FAILED, False),
            ("terminal-canceled", JobStatus.CANCELED, False),
            ("documented-cancelled-alias", "cancelled", False),
        ]
        if self.supports_null_status:
            cases.append(("missing-status", None, True))
        for attempt, status, should_block in cases:
            with self.subTest(attempt=attempt):
                targets, versions, jobs, target = self.make_world()
                job_id = f"retention-{attempt}"
                self.retention_job(jobs, target, job_id=job_id, status=status)
                self.assertEqual(versions.list_confirmed(target.id), [])
                if should_block:
                    with self.assertRaises(ManualBackupTargetDeleteBlocked) as blocked:
                        targets.delete_target("admin-user", ROLE_ADMIN, target.id)
                    self.assertEqual(
                        blocked.exception.code, "manual_backup_target_has_active_jobs"
                    )
                    self.assertIsNotNone(targets.manual_targets.get(target.id))
                    stored = jobs.get(job_id)
                    self.assertEqual(JobStatus.normalize(stored.status), JobStatus.normalize(status))
                    self.assertEqual(stored.command, "manual_backup.retention")
                    self.assertEqual(stored.payload["manual_target_id"], target.id)
                else:
                    targets.delete_target("admin-user", ROLE_ADMIN, target.id)
                    self.assertIsNone(targets.manual_targets.get(target.id))
                    stored = jobs.get(job_id)
                    self.assertIsNotNone(stored)
                    self.assertEqual(JobStatus.normalize(stored.status), JobStatus.normalize(status))


class MemoryJobRepositoryRetentionStatusGuardTests(
    RetentionStatusGuardContract, _RetentionGuardWorld, unittest.TestCase
):
    sqlite = False
    supports_null_status = True


class SQLiteJobRepositoryRetentionStatusGuardTests(
    RetentionStatusGuardContract, _RetentionGuardWorld, unittest.TestCase
):
    sqlite = True

    def setUp(self):
        self._temp_directory = tempfile.mkdtemp(prefix="retention-status-guard-")
        self.addCleanup(shutil.rmtree, self._temp_directory, True)


if __name__ == "__main__":
    unittest.main()
