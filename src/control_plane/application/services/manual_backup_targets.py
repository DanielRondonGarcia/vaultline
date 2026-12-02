"""Manual backup target authorization and explicit storage selection (T7).

This service is the single authorization and validation boundary over manual
backup targets. Administrative target management is admin-only; explicit
member viewers and operators can read/list their assigned targets (including
disabled ones); only explicit member operators and administrators may submit,
and submissions are rejected for disabled targets or when the configured
storage can no longer be validated.

Design limits the caller must keep in mind:

- Only target metadata is accepted. Export bytes, credentials, schedules and
  runtime paths are never stored here; submissions are only *authorized* —
  enqueue, dispatch, staged byte transfer and version publication belong to
  other slices (T4).
- The storage profile must declare its repository explicitly and directly: an
  exact lowercase ``rclone:`` value without surrounding whitespace, passed
  through verbatim to the worker runtime adapter (T1). The global settings,
  host configuration and heuristic remote-alias resolution are never
  consulted, reserved credential-override keys are rejected case-insensitively
  in both profile maps, and different rclone aliases can never prove actual
  storage separation — only exact, directly observable configuration values
  are compared for reuse.
- Secrets are referenced by identifier only ``secret_refs['RESTIC_PASSWORD']``
  and existence is checked without ever decrypting or reading secret
  material. Raw secret or credential data never enters error messages.
- Unauthorized and absent targets are the same miss on read/submit
  (``None``, no writes, no diagnostics) so no other tenant can be probed.
- Identities are the caller-supplied session username and existing ``ROLE_*``
  value. They fail closed when malformed (empty, whitespace-padded, or
  unknown/non-string role) and are matched exactly: a supplied session
  username is never aliased via implicit stripping.
- ``create_target``/``update_target`` serialize validation and write per
  service instance, so a concurrent conflicting create cannot slip between
  validation and persistence.
- There is deliberately no delete operation on this boundary.
"""

import threading
from dataclasses import dataclass
from typing import List, Optional, Tuple, Union

from src.control_plane.application.ports.manual_backup_targets import (
    ManualBackupTargetRepository,
)
from src.control_plane.application.ports.ports import (
    RetentionPolicyRepository,
    SecretRepository,
    StorageProfileRepository,
    TargetRepository,
    WorkerRepository,
)
from src.control_plane.auth import ROLE_ADMIN, ROLE_OPERATOR, ROLE_ORDER, ROLE_VIEWER
from src.control_plane.domain.manual_backup_targets import ManualBackupTargetRecord

RESTIC_REPOSITORY_ENVIRONMENT_KEY = "RESTIC_REPOSITORY"
RESTIC_PASSWORD_SECRET_REF = "RESTIC_PASSWORD"
#: The exact lowercase prefix the T1 worker runtime adapter expects; the
#: repository value is passed through verbatim, so nothing else is normalized.
RCLONE_REPOSITORY_PREFIX = "rclone:"
RCLONE_CONF_FILENAME = "rclone.conf"
#: Reserved RESTIC credential override destinations, matched
#: case-insensitively (environment keys collide case-insensitively on some
#: platforms): the repository must never be redefinable through secret
#: references or files, and the password must never be materialized in the
#: profile environment or defined outside its secret reference.
RESERVED_CREDENTIAL_KEYS = frozenset(
    {
        "restic_repository",
        "restic_password",
        "restic_repository_file",
        "restic_password_file",
        "restic_password_command",
    }
)

#: Sentinel for ``update_target`` fields the caller did not pass.
UNSPECIFIED = object()


class ManualBackupTargetError(Exception):
    """Base type for manual backup target authorization outcomes."""


class ManualBackupTargetAccessDenied(ManualBackupTargetError):
    """The caller identity is empty, unknown, or not authorized here."""


class ManualBackupTargetConflict(ManualBackupTargetError):
    """Target metadata or its referenced storage configuration is invalid."""


class ManualBackupTargetUnavailable(ManualBackupTargetError):
    """An authorized submission is rejected: disabled or stale storage."""


@dataclass(frozen=True)
class ManualBackupTargetView:
    """Redacted target shape for member viewers and operators.

    Carries safe target metadata only; the member access list is never
    exposed beyond the documented admin record return type.
    """

    id: str
    name: str
    worker_id: str
    storage_profile_id: str
    retention_policy_id: Optional[str]
    enabled: bool


class ManualBackupTargetService:
    """Authorization and explicit repository selection for manual targets."""

    def __init__(
        self,
        *,
        manual_targets: ManualBackupTargetRepository,
        workers: WorkerRepository,
        storage_profiles: StorageProfileRepository,
        retention_policies: RetentionPolicyRepository,
        secrets: SecretRepository,
        legacy_targets: TargetRepository,
    ):
        self.manual_targets = manual_targets
        self.workers = workers
        self.storage_profiles = storage_profiles
        self.retention_policies = retention_policies
        self.secrets = secrets
        self.legacy_targets = legacy_targets
        self._write_lock = threading.Lock()

    # ---- admin management (ROLE_ADMIN only) ---------------------------------

    def create_target(
        self,
        username: str,
        role: str,
        *,
        name: str,
        worker_id: str,
        storage_profile_id: str,
        retention_policy_id: Optional[str] = None,
        allowed_usernames: Union[tuple, list] = (),
        enabled: bool = True,
    ) -> ManualBackupTargetRecord:
        """Create one manual target; admin-only, no deletion counterpart."""
        self._require_role(username, role, ROLE_ADMIN)
        with self._write_lock:
            normalized_name = self._normalise_name(name)
            usernames = self._normalise_usernames(allowed_usernames)
            if not isinstance(enabled, bool):
                raise ManualBackupTargetConflict("enabled must be a boolean")
            worker_id = self._normalise_identifier(worker_id, "worker_id")
            storage_profile_id = self._normalise_identifier(storage_profile_id, "storage_profile_id")
            retention_policy_id = self._normalise_optional_identifier(
                retention_policy_id, "retention_policy_id"
            )
            self._require_worker(worker_id)
            self._require_policy(retention_policy_id)
            profile, repository = self._validated_profile(storage_profile_id)
            self._assert_storage_is_exclusive(profile.id, repository)
            record = ManualBackupTargetRecord(
                name=normalized_name,
                worker_id=worker_id,
                storage_profile_id=storage_profile_id,
                retention_policy_id=retention_policy_id,
                allowed_usernames=usernames,
                enabled=enabled,
            )
            return self.manual_targets.save(record)

    def update_target(
        self,
        username: str,
        role: str,
        target_id: str,
        *,
        name=UNSPECIFIED,
        worker_id=UNSPECIFIED,
        storage_profile_id=UNSPECIFIED,
        retention_policy_id=UNSPECIFIED,
        allowed_usernames=UNSPECIFIED,
        enabled=UNSPECIFIED,
    ) -> ManualBackupTargetRecord:
        """Replace only the explicitly passed metadata fields; admin-only."""
        self._require_role(username, role, ROLE_ADMIN)
        target_id = self._normalise_identifier(target_id, "target_id")
        with self._write_lock:
            existing = self.manual_targets.get(target_id)
            if existing is None:
                raise ManualBackupTargetConflict("unknown manual backup target")
            if storage_profile_id is not UNSPECIFIED and (
                self._normalise_identifier(storage_profile_id, "storage_profile_id")
                != existing.storage_profile_id
            ):
                # The persisted identity a version history references must
                # never be pointed at a different storage configuration.
                raise ManualBackupTargetConflict(
                    "storage_profile_id is immutable for manual backup targets"
                )
            changes = {
                "name": self._normalise_name(name) if name is not UNSPECIFIED else existing.name,
                "worker_id": self._normalise_identifier(worker_id, "worker_id")
                if worker_id is not UNSPECIFIED
                else existing.worker_id,
                "retention_policy_id": self._normalise_optional_identifier(
                    retention_policy_id, "retention_policy_id"
                )
                if retention_policy_id is not UNSPECIFIED
                else existing.retention_policy_id,
                "allowed_usernames": self._normalise_usernames(allowed_usernames)
                if allowed_usernames is not UNSPECIFIED
                else existing.allowed_usernames,
                "enabled": enabled if enabled is not UNSPECIFIED else existing.enabled,
            }
            if not isinstance(changes["enabled"], bool):
                raise ManualBackupTargetConflict("enabled must be a boolean")
            self._require_worker(changes["worker_id"])
            self._require_policy(changes["retention_policy_id"])
            # Revalidate against the current configuration so a later edit
            # elsewhere (profile or a legacy target) fails closed.
            profile, repository = self._validated_profile(existing.storage_profile_id)
            self._assert_storage_is_exclusive(profile.id, repository, exclude_target_id=existing.id)
            updated = ManualBackupTargetRecord(
                id=existing.id, storage_profile_id=existing.storage_profile_id, **changes
            )
            return self.manual_targets.save(updated)

    # ---- reads ---------------------------------------------------------------

    def list_targets(
        self, username: str, role: str
    ) -> List[Union[ManualBackupTargetRecord, ManualBackupTargetView]]:
        """Admins see every record; members see only their assigned views."""
        username, role = self._identity(username, role)
        if role == ROLE_ADMIN:
            return list(self.manual_targets.list())
        scope = [target for target in self.manual_targets.list() if username in target.allowed_usernames]
        return [self._member_view(target) for target in scope]

    def view_target(
        self, username: str, role: str, target_id: str
    ) -> Optional[Union[ManualBackupTargetRecord, ManualBackupTargetView]]:
        """Read one target: admin record, member view, uniform miss otherwise.

        Disabled targets stay readable for their members and admins; a
        nonmember or absent target is the same ``None``.
        """
        username, role = self._identity(username, role)
        target = self.manual_targets.get(self._normalise_identifier(target_id, "target_id"))
        if target is None:
            return None
        if role == ROLE_ADMIN:
            return target
        if username in target.allowed_usernames:
            return self._member_view(target)
        return None

    # ---- submissions -----------------------------------------------------------

    def authorize_submission(
        self, username: str, role: str, target_id: str
    ) -> Optional[ManualBackupTargetRecord]:
        """Authorize one submission; returns the dispatch record or a miss.

        Only administrators and explicit member operators may submit, and
        only to enabled targets whose stored configuration still validates.
        This never enqueues or dispatches anything itself; the target record
        is the input other slices use for the actual upload coordination.
        Unauthorized and absent targets are the same uniform miss.
        """
        username, role = self._identity(username, role)
        target = self.manual_targets.get(self._normalise_identifier(target_id, "target_id"))
        if target is None:
            return None
        if role == ROLE_ADMIN:
            pass
        elif role == ROLE_OPERATOR and username in target.allowed_usernames:
            pass
        else:
            return None
        if not target.enabled:
            raise ManualBackupTargetUnavailable(
                "manual backup submissions are disabled for this target"
            )
        # Request-time revalidation fails closed after any configuration
        # change elsewhere; the stored state of this target is untouched.
        self.revalidate_target_storage(target.id)
        return target

    # ---- trusted-coordinator revalidation ---------------------------------------

    def revalidate_target_storage(self, target_id: str) -> str:
        """Revalidate the target's current storage; return its exact repository.

        Trusted-coordinator method: only the application services that already
        authorized the actor (T4 worker claims, T5 reads) may call it, after
        their own authorization. It is never part of a T8 HTTP response; its
        repository return value is internal dispatch input only. Disabled
        targets stay revalidable this way, because their members remain able
        to read them.

        An unknown target is a caller invariant violation (conflict); any
        stale or conflicting storage configuration fails closed with
        :class:`ManualBackupTargetUnavailable` without touching stored state.
        """
        target_id = self._normalise_identifier(target_id, "target_id")
        target = self.manual_targets.get(target_id)
        if target is None:
            raise ManualBackupTargetConflict("unknown manual backup target")
        try:
            profile, repository = self._validated_profile(target.storage_profile_id)
            self._assert_storage_is_exclusive(
                profile.id, repository, exclude_target_id=target.id
            )
        except ManualBackupTargetConflict as error:
            raise ManualBackupTargetUnavailable(str(error)) from error
        return repository

    # ---- identity ----------------------------------------------------------------

    @staticmethod
    def _identity(username: str, role: str):
        """Validate the passed session identity; empty/unknown fails closed.

        The username is used exactly as supplied (never stripped or otherwise
        aliased), and the role must be a hashable string matching one of the
        existing ``ROLE_*`` values.
        """
        if (
            not isinstance(username, str)
            or not username
            or username != username.strip()
        ):
            raise ManualBackupTargetAccessDenied("manual backup targets require an authenticated identity")
        if not isinstance(role, str) or role not in ROLE_ORDER:
            raise ManualBackupTargetAccessDenied("manual backup targets require an authenticated identity")
        return username, role

    def _require_role(self, username: str, role: str, required_role: str):
        username, normalized_role = self._identity(username, role)
        if normalized_role != required_role:
            raise ManualBackupTargetAccessDenied("manual backup target management is restricted")

    # ---- metadata normalization ----------------------------------------------

    @staticmethod
    def _normalise_name(name) -> str:
        if not isinstance(name, str) or not name.strip():
            raise ManualBackupTargetConflict("a nonempty target name is required")
        return name.strip()

    @staticmethod
    def _normalise_identifier(value, field: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ManualBackupTargetConflict(f"{field} is required")
        return value.strip()

    @classmethod
    def _normalise_optional_identifier(cls, value, field: str) -> Optional[str]:
        if value is None:
            return None
        return cls._normalise_identifier(value, field)

    @staticmethod
    def _normalise_usernames(raw) -> Tuple[str, ...]:
        if raw is None:
            raw = ()
        if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
            raise ManualBackupTargetConflict("allowed_usernames must be a list of usernames")
        cleaned, seen = [], set()
        for username in raw:
            if not isinstance(username, str) or not username.strip():
                raise ManualBackupTargetConflict("allowed_usernames must contain only nonempty usernames")
            username = username.strip()
            if username not in seen:
                seen.add(username)
                cleaned.append(username)
        return tuple(cleaned)

    # ---- validated references --------------------------------------------------

    def _require_worker(self, worker_id: str) -> None:
        if self.workers.get(worker_id) is None:
            raise ManualBackupTargetConflict("the referenced worker does not exist")

    def _require_policy(self, policy_id: Optional[str]) -> None:
        if policy_id is not None and self.retention_policies.get(policy_id) is None:
            raise ManualBackupTargetConflict("the referenced retention policy does not exist")

    def _validated_profile(self, profile_id: str) -> Tuple[object, str]:
        """Validate the manual target's storage profile; return the repository.

        The repository must be declared directly on the profile as an exact
        lowercase ``rclone:`` value without surrounding whitespace, and is
        returned verbatim for the T1 worker runtime adapter. No global or
        host fallback exists, no secret is decrypted or read, and override
        shapes are rejected as conflicts: reserved RESTIC credential keys —
        including file- and command-based password/repository destinations —
        are rejected case-insensitively in both profile maps, and any file
        mount other than an rclone configuration is rejected.
        """
        profile = self.storage_profiles.get(profile_id)
        if profile is None:
            raise ManualBackupTargetConflict("the referenced storage profile does not exist")
        environment = profile.environment if isinstance(profile.environment, dict) else {}
        secret_refs = profile.secret_refs if isinstance(profile.secret_refs, dict) else {}
        file_secret_refs = profile.file_secret_refs if isinstance(profile.file_secret_refs, dict) else {}

        for where, mapping in (("environment", environment), ("secret references", secret_refs)):
            for key in mapping:
                if not isinstance(key, str) or not key.strip():
                    raise ManualBackupTargetConflict(
                        f"the storage profile {where} must use nonempty string keys"
                    )
                reserved_alias = key.strip().casefold() in RESERVED_CREDENTIAL_KEYS
                accepted_exact = (
                    RESTIC_REPOSITORY_ENVIRONMENT_KEY
                    if where == "environment"
                    else RESTIC_PASSWORD_SECRET_REF
                )
                if reserved_alias and key != accepted_exact:
                    raise ManualBackupTargetConflict(
                        "the storage profile must not redefine RESTIC repository or password "
                        "credentials outside RESTIC_REPOSITORY / RESTIC_PASSWORD"
                    )

        repository = environment.get(RESTIC_REPOSITORY_ENVIRONMENT_KEY)
        if (
            not isinstance(repository, str)
            or repository != repository.strip()
            or not repository.startswith(RCLONE_REPOSITORY_PREFIX)
            or not repository[len(RCLONE_REPOSITORY_PREFIX) :]
        ):
            raise ManualBackupTargetConflict(
                "the storage profile must declare RESTIC_REPOSITORY as an exact lowercase "
                "rclone: repository value; no global or host fallback exists"
            )
        password_ref = secret_refs.get(RESTIC_PASSWORD_SECRET_REF)
        if not isinstance(password_ref, str) or not password_ref.strip():
            raise ManualBackupTargetConflict(
                "the storage profile secret references must include RESTIC_PASSWORD"
            )
        # Existence only: secret content is never decrypted or read here.
        if self.secrets.get(password_ref.strip()) is None:
            raise ManualBackupTargetConflict("the referenced RESTIC_PASSWORD secret does not exist")
        for container_path in file_secret_refs:
            basename = str(container_path).strip().rstrip("/").rpartition("/")[2].lower()
            if basename != RCLONE_CONF_FILENAME:
                raise ManualBackupTargetConflict(
                    "storage profile file secret mounts other than an rclone.conf repository configuration are not allowed"
                )
        return profile, repository

    # ---- storage exclusivity ------------------------------------------------------

    def _assert_storage_is_exclusive(
        self, profile_id: str, repository: str, *, exclude_target_id: Optional[str] = None
    ) -> None:
        """Reject directly observable reuse across all other visible targets.

        Only exact, directly observable values are compared after whitespace
        normalization, including for already stored records: the assigned
        profile identifier, the direct profile repository declaration of
        other manual targets and of directly configured assigned profiles of
        legacy targets, and a legacy target's explicit runtime repository
        override. Different rclone aliases cannot prove upstream storage
        separation, so they are neither trusted nor resolved heuristically.
        """
        claimed = repository.strip()
        for other in self.manual_targets.list():
            if exclude_target_id is not None and other.id == exclude_target_id:
                continue
            if other.storage_profile_id == profile_id:
                raise ManualBackupTargetConflict(
                    "this storage profile is already assigned to another manual backup target"
                )
            other_repository = self._direct_repository(other.storage_profile_id)
            if other_repository is not None and other_repository == claimed:
                raise ManualBackupTargetConflict(
                    "this repository is already assigned to another manual backup target"
                )
        for legacy in self.legacy_targets.list():
            if legacy.storage_profile_id == profile_id:
                raise ManualBackupTargetConflict(
                    "this storage profile is already assigned to another backup target"
                )
            legacy_repository = self._direct_repository(legacy.storage_profile_id)
            if legacy_repository == claimed:
                raise ManualBackupTargetConflict(
                    "this repository is already assigned to another backup target"
                )
            runtime_environment = (
                legacy.runtime_environment if isinstance(legacy.runtime_environment, dict) else {}
            )
            runtime_repository = runtime_environment.get(RESTIC_REPOSITORY_ENVIRONMENT_KEY)
            if isinstance(runtime_repository, str) and runtime_repository.strip() == claimed:
                raise ManualBackupTargetConflict(
                    "this repository is already assigned to another backup target"
                )

    def _direct_repository(self, profile_id: str) -> Optional[str]:
        profile = self.storage_profiles.get(profile_id)
        if profile is None:
            return None
        environment = profile.environment if isinstance(profile.environment, dict) else {}
        repository = environment.get(RESTIC_REPOSITORY_ENVIRONMENT_KEY)
        if isinstance(repository, str) and repository.strip():
            return repository.strip()
        return None

    # ---- views --------------------------------------------------------------------

    @staticmethod
    def _member_view(target: ManualBackupTargetRecord) -> ManualBackupTargetView:
        return ManualBackupTargetView(
            id=target.id,
            name=target.name,
            worker_id=target.worker_id,
            storage_profile_id=target.storage_profile_id,
            retention_policy_id=target.retention_policy_id,
            enabled=target.enabled,
        )
