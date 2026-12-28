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
- A Storage profile is an rclone adapter and may back any number of regular
  and manual targets; sharing it is allowed. What stays exclusive is the
  *repository*: a manual target keeps an observable path nobody else uses.
  Comparisons cover every other visible manual target's direct profile
  declaration or its derived ``manual-targets/<other id>`` composition, and —
  for legacy targets — their assigned profile repository, an explicit runtime
  repository override, and, where injected, the legacy target's observably
  resolved effective repository. Different rclone aliases can never prove
  actual storage separation — only exact, directly observable configuration
  values are compared for reuse.
- S1: an rclone profile that does not declare ``RESTIC_REPOSITORY`` at all
  resolves instead through three trusted, injected components only: the
  Control Plane's own profile-scoped rclone.conf resolution reduced to the
  validated remote alias alone (never conf content, never the global
  configuration), the configured Settings base path (a safe POSIX path or a
  well-formed ``rclone:`` base, case preserved; traversal, other schemes and
  missing settings are rejected), and the generated immutable target id under
  the ``manual-targets/<id>`` namespace. The id is generated before create
  validation and re-used unchanged for updates and revalidations, so the
  repository is name-independent and never rewritten. Empty or invalid
  *explicitly supplied* repository values keep their fail-closed rejection
  with no fallback. The effective RESTIC_PASSWORD reference is the profile's
  own reference when present, and only for derived repositories falls back to
  the Settings default reference; existence is checked without ever
  decrypting or reading secret material. Raw secret, credential, path or
  alias data never enters error messages.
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
  service instance and — together with ``delete_target`` — under the shared
  single-deployment lifecycle lock in the fixed order lifecycle-lock-first,
  metadata-write-lock-second, so a concurrent conflicting create cannot slip
  between validation and persistence and no metadata write can read a record
  and upsert-resurrect it after a guarded delete removed it.
- ``delete_target`` (S1/S2) is the guarded, admin-only, metadata-only
  removal of an unused manual target: it confirms there is no confirmed
  version and no still-reconcilable write attempt (queued, running,
  unconfirmed, succeeded-but-unconfirmed, unknown or missing job status, or
  a pending submission whose job is missing or command-mismatching) and no
  in-flight retention job, then removes the registry record only. The
  version gate reads the pending set first and the confirmed set second
  inside the lock, and the terminal confirmation publish takes the same
  lock, so the guard always answers for one consistent snapshot. Terminal
  failed/canceled attempts stay inert (their audit/version metadata is
  never erased), and nothing is ever sent to Restic: no profile, credential,
  worker or legacy-target record is read for mutation and no data is deleted
  remotely.
- Deletion and every manual enqueue (submissions, retention) are serialized
  by :data:`MANUAL_TARGET_LIFECYCLE_LOCK`, one shared lock for the whole
  single-Control-Plane deployment: the guarded delete takes it around its
  complete check-and-remove span, and the enqueue paths take it from before
  target revalidation to after the durable job write. The lock is never held
  across waiting for worker results (the submission coordinator stages,
  registers and saves without waiting; the bounded download wait happens
  outside any enqueue). Because the check-and-remove and the enqueuer's
  durable writes each run inside that same lock, no interleaving can delete
  an in-use target or enqueue against a removed one. This is an in-process
  boundary: multi-instance deployments would additionally need cross-instance
  serialization, which the single deployment does not have.
"""

import re
import threading
from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Tuple, Union

from src.control_plane.application.ports.manual_backup_targets import (
    ManualBackupTargetRepository,
)
from src.control_plane.application.ports.manual_backup_versions import (
    ManualBackupVersionRepository,
)
from src.control_plane.application.ports.ports import (
    JobRepository,
    RetentionPolicyRepository,
    SecretRepository,
    StorageProfileRepository,
    TargetRepository,
    WorkerRepository,
)
from src.control_plane.auth import ROLE_ADMIN, ROLE_OPERATOR, ROLE_ORDER, ROLE_VIEWER
from src.control_plane.domain.manual_backup_targets import (
    MANUAL_BACKUP_GRANTABLE_ROLES,
    ManualBackupTargetRecord,
)
from src.control_plane.domain.models import JobStatus
from src.manual_backup_limits import (
    MANUAL_BACKUP_DERIVED_NAMESPACE,
    MANUAL_BACKUP_WRITE_COMMAND,
    is_vaultline_derived_manual_repository,
)

RESTIC_REPOSITORY_ENVIRONMENT_KEY = "RESTIC_REPOSITORY"
RESTIC_PASSWORD_SECRET_REF = "RESTIC_PASSWORD"
#: Canonical scheme expected by the worker runtime adapter.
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

#: Derived repositories are namespaced under this immutable, id-scoped folder:
#: ``rclone:<profile remote>:<Settings base>/manual-targets/<target id>``. The
#: exact accepted shape — and every constraint the worker's managed-init guard
#: enforces (alias, traversal, control characters, case, generated UUID) — is
#: the shared predicate in ``src/manual_backup_limits``, so a target can never
#: be created with a repository whose writes would refuse the opt-in.
DERIVED_TARGETS_NAMESPACE = MANUAL_BACKUP_DERIVED_NAMESPACE
#: A well-formed rclone base in Settings: ``rclone:<remote>:<path>``. Only the
#: scheme is case-insensitive; the Settings remote is never used for derived
#: repositories (the selected profile's own remote alias wins) and the path
#: keeps its exact case.
RCLONE_BASE_PATTERN = re.compile(r"rclone:(?P<remote>[^:]*):(?P<path>.*)\Z", re.IGNORECASE)
#: Any other URL scheme in a Settings base is rejected for derived repositories.
GENERIC_SCHEME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


class ManualBackupStorageIdentity:
    """Trusted, non-HTTP storage identity of one manual backup target.

    ``repository`` is the exact canonical ``rclone:`` repository the worker
    runtime uses; ``password_ref`` identifies the effective RESTIC_PASSWORD
    secret reference (profile reference first, Settings default only for
    derived repositories); ``derived`` distinguishes Vaultline-managed derived
    repositories (the T2 initialization gate) from explicitly declared ones.
    Never serialized in any HTTP response.
    """

    __slots__ = ("repository", "password_ref", "derived")

    def __init__(self, repository: str, password_ref: str, derived: bool):
        self.repository = repository
        self.password_ref = password_ref
        self.derived = derived


class ManualBackupTargetError(Exception):
    """Base type for manual backup target authorization outcomes."""


class ManualBackupTargetAccessDenied(ManualBackupTargetError):
    """The caller identity is empty, unknown, or not authorized here."""


class ManualBackupTargetConflict(ManualBackupTargetError):
    """Target metadata or its referenced storage configuration is invalid."""


class ManualBackupTargetUnavailable(ManualBackupTargetError):
    """An authorized submission is rejected: disabled or stale storage."""


#: 409 ``code`` for a delete refused because a confirmed version exists.
MANUAL_BACKUP_TARGET_DELETE_BLOCKED_HAS_VERSIONS = "manual_backup_target_has_versions"
#: 409 ``code`` for a delete refused because a still-reconcilable manual
#: write attempt or in-flight retention work exists for the target.
MANUAL_BACKUP_TARGET_DELETE_BLOCKED_HAS_ACTIVE_JOBS = "manual_backup_target_has_active_jobs"


class ManualBackupTargetDeleteBlocked(ManualBackupTargetError):
    """The guarded delete was refused: the target is still pinned.

    ``code`` is the API tracker code: ``manual_backup_target_has_versions"
    for a confirmed version, ``manual_backup_target_has_active_jobs`` for a
    queued/running/still-reconcilable attempt or in-flight retention work.
    A refused delete never touches stored state of any kind.
    """

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


#: One shared manual-target lifecycle lock for the whole single Control
#: Plane deployment. The guarded delete holds it across its complete
#: check-and-remove span; the manual submit and retention dispatch paths
#: hold it from before target revalidation to after their durable job
#: write. It is never held across waiting for worker results.
MANUAL_TARGET_LIFECYCLE_LOCK = threading.RLock()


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
        manual_versions: Optional[ManualBackupVersionRepository] = None,
        manual_jobs: Optional[JobRepository] = None,
        profile_rclone_remote_resolver: Optional[Callable[[Any], Optional[str]]] = None,
        settings_provider: Optional[Callable[[], Any]] = None,
        legacy_effective_repository_resolver: Optional[Callable[[Any], Optional[str]]] = None,
    ):
        self.manual_targets = manual_targets
        self.workers = workers
        self.storage_profiles = storage_profiles
        self.retention_policies = retention_policies
        self.secrets = secrets
        self.legacy_targets = legacy_targets
        #: The metadata-only manual version registry and the durable job
        #: repository, trusted collaborators for the guarded delete's bounded
        #: idleness checks. Applications wired without them cannot prove a
        #: target unused, so deletion fails closed instead of guessing.
        self.manual_versions = manual_versions
        self.manual_jobs = manual_jobs
        #: The Control Plane's own profile-scoped rclone.conf resolution,
        #: reduced to the validated remote alias only (no conf content, no
        #: global configuration fallback).
        self.profile_rclone_remote_resolver = profile_rclone_remote_resolver
        #: Read-only Settings accessor for the repository base path and the
        #: default Restic password reference (derived repositories only).
        self.settings_provider = settings_provider
        #: The Control Plane's existing legacy-target effective repository
        #: resolution, used only for deterministic, observable exclusivity
        #: comparisons; absent collaborators simply cannot observe a legacy
        #: repository and never invent one.
        self.legacy_effective_repository_resolver = legacy_effective_repository_resolver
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
        allowed_usernames=UNSPECIFIED,
        allowed_roles=UNSPECIFIED,
        enabled: bool = True,
    ) -> ManualBackupTargetRecord:
        """Create one manual target; admin-only, no deletion counterpart."""
        self._require_role(username, role, ROLE_ADMIN)
        # Same proven order as ``delete_target``: the shared single-deployment
        # lifecycle lock first, then the per-instance metadata write lock, so
        # a create/update can never interleave with (or resurrect across) a
        # guarded delete's check-and-remove.
        with MANUAL_TARGET_LIFECYCLE_LOCK, self._write_lock:
            normalized_name = self._normalise_name(name)
            usernames, roles = self._resolve_grants(allowed_usernames, allowed_roles)
            if not isinstance(enabled, bool):
                raise ManualBackupTargetConflict("enabled must be a boolean")
            worker_id = self._normalise_identifier(worker_id, "worker_id")
            storage_profile_id = self._normalise_identifier(storage_profile_id, "storage_profile_id")
            retention_policy_id = self._normalise_optional_identifier(
                retention_policy_id, "retention_policy_id"
            )
            self._require_worker(worker_id)
            self._require_policy(retention_policy_id)
            # The immutable identifier is generated before any storage
            # validation: derived repositories are namespaced under
            # manual-targets/<id>, so the id is the exact value every later
            # update and revalidation composes. A rejected create discards the
            # unsaved record object entirely — nothing is persisted.
            record = ManualBackupTargetRecord(
                name=normalized_name,
                worker_id=worker_id,
                storage_profile_id=storage_profile_id,
                retention_policy_id=retention_policy_id,
                allowed_usernames=usernames,
                allowed_roles=roles,
                enabled=enabled,
            )
            identity = self._validated_profile(storage_profile_id, target_id=record.id)
            self._assert_storage_is_exclusive(identity)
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
        allowed_roles=UNSPECIFIED,
        enabled=UNSPECIFIED,
    ) -> ManualBackupTargetRecord:
        """Replace only the explicitly passed metadata fields; admin-only."""
        self._require_role(username, role, ROLE_ADMIN)
        target_id = self._normalise_identifier(target_id, "target_id")
        # Same proven order as ``delete_target``: lifecycle lock first, then
        # the per-instance metadata write lock — a stale read-and-upsert can
        # therefore never resurrect a record a guarded delete removed.
        with MANUAL_TARGET_LIFECYCLE_LOCK, self._write_lock:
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
                "enabled": enabled if enabled is not UNSPECIFIED else existing.enabled,
            }
            changes["allowed_usernames"], changes["allowed_roles"] = self._resolve_grants(
                allowed_usernames, allowed_roles, existing
            )
            if not isinstance(changes["enabled"], bool):
                raise ManualBackupTargetConflict("enabled must be a boolean")
            self._require_worker(changes["worker_id"])
            self._require_policy(changes["retention_policy_id"])
            # The immutable id keeps driving derived repository composition.
            updated = ManualBackupTargetRecord(
                id=existing.id, storage_profile_id=existing.storage_profile_id, **changes
            )
            identity = self._validated_profile(existing.storage_profile_id, target_id=updated.id)
            self._assert_storage_is_exclusive(
                identity, exclude_target_id=updated.id
            )
            # Revalidate against the current configuration so a later edit
            # elsewhere (profile or a legacy target) fails closed.
            return self.manual_targets.save(updated)

    # ---- reads ---------------------------------------------------------------

    def list_targets(
        self, username: str, role: str
    ) -> List[Union[ManualBackupTargetRecord, ManualBackupTargetView]]:
        """Admins see every record; members see only their assigned views."""
        username, role = self._identity(username, role)
        if role == ROLE_ADMIN:
            return list(self.manual_targets.list())
        return [
            self._member_view(target)
            for target in self.manual_targets.list()
            if self._is_member(target, username, role)
        ]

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
        if self._is_member(target, username, role):
            return self._member_view(target)
        return None

    @staticmethod
    def _is_member(target: ManualBackupTargetRecord, username: str, role: str) -> bool:
        # An empty role list still selects role mode; never fall back to usernames.
        if target.allowed_roles is not None:
            return role in target.allowed_roles
        return username in target.allowed_usernames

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
        if role != ROLE_ADMIN and not (
            role == ROLE_OPERATOR and self._is_member(target, username, role)
        ):
            return None
        if not target.enabled:
            raise ManualBackupTargetUnavailable(
                "manual backup submissions are disabled for this target"
            )
        # Request-time revalidation fails closed after any configuration
        # change elsewhere; the stored state of this target is untouched.
        self.revalidate_target_storage(target.id)
        return target

    # ---- guarded admin delete (S1/S2) -----------------------------------------

    def delete_target(self, username: str, role: str, target_id: str) -> None:
        """Delete one unused manual backup target; admin-only, metadata-only.

        The unknown target is the same uniform
        ``ManualBackupTargetConflict("unknown manual backup target")`` miss
        the update path serves; a pinned target raises
        :class:`ManualBackupTargetDeleteBlocked` with the tracker ``code``.
        A successful delete removes exactly the manual target registry record
        under the shared lifecycle plus metadata write locks (in that fixed
        order, like every metadata write): no confirmed version, no still-
        reconcilable write attempt and no in-flight retention job may exist.
        Version metadata (failed/canceled attempts) stays inert, and no
        Restic call, profile change, credential change or worker change ever
        happens here.
        """
        self._require_role(username, role, ROLE_ADMIN)
        target_id = self._normalise_identifier(target_id, "target_id")
        # The delete shares the metadata write lock used by
        # ``create_target``/``update_target`` in the fixed order (lifecycle
        # first, metadata write second, everywhere): the guarded
        # check-and-remove is therefore serialized against every metadata
        # write, and a concurrent PATCH can never read the record, observe
        # the delete, and upsert-resurrect it afterwards.
        with MANUAL_TARGET_LIFECYCLE_LOCK, self._write_lock:
            target = self.manual_targets.get(target_id)
            if target is None:
                raise ManualBackupTargetConflict("unknown manual backup target")
            self._assert_target_is_unused(target)
            if not self.manual_targets.delete(target_id):
                raise ManualBackupTargetConflict("unknown manual backup target")

    def _assert_target_is_unused(self, target: ManualBackupTargetRecord) -> None:
        """Refuse any deletion while versions or reconcilable work pin it.

        The checks read bounded, target-scoped metadata only. Both version
        reads run inside the lifecycle lock, and every state transition that
        could change either (submission enqueue/rollback and the terminal
        confirmation publish) takes the same lock, so reading the *pending*
        set first and the *confirmed* set second is one consistent snapshot:
        a submission pending at the first read is still pending here (nothing
        can confirm or discard it mid-guard), and a version confirmed at any
        point before the second read is present in it. A version that becomes
        confirmed mid-guard is therefore impossible, and one already
        confirmed is always caught — a confirmed version keeps its exact
        ``versions`` code and priority over the ``active`` code.

        1. A version confirmed in that snapshot answers the ``versions`` code
           — dumps link through the confirmed version, so they are closed out
           here too.
        2. Every pending submission's job must be *provably* terminal:
           deletion proceeds only for an exact FAILED or CANCELED outcome —
           no transition exists from a terminal outcome back to an in-flight
           or succeeded state, claims take only PENDING rows, and the
           confirmation gate publishes only from a SUCCEEDED report, so a
           failed/canceled attempt can never publish a version later and its
           metadata may stay inert. A missing or command-mismatching job
           (the write job can no longer be reconciled), a
           queued/running/unknown/missing status, a succeeded-but-still-
           unconfirmed record and any other unconfirmed status all fail
           closed with the ``active`` code; blocking the succeeded-unconfirmed
           case is what prevents an orphan confirmation.
        3. Any in-flight (queued/running/unconfirmed) retention job pinned to
           this target in its payload answers the ``active`` code, even with
           zero confirmed versions.

        Without the history collaborators wired (version registry and job
        repository) the boundary cannot prove idleness at all and fails
        closed with the ``active`` code instead of guessing or deleting.
        """
        versions, jobs = self.manual_versions, self.manual_jobs
        if versions is None or jobs is None:
            raise ManualBackupTargetDeleteBlocked(
                MANUAL_BACKUP_TARGET_DELETE_BLOCKED_HAS_ACTIVE_JOBS,
                "the manual backup target cannot be proven unused and was not deleted",
            )
        # Consistent snapshot: pending first, confirmed second (see above).
        pending_job_ids = versions.list_pending_job_ids(target.id)
        if versions.list_confirmed(target.id):
            raise ManualBackupTargetDeleteBlocked(
                MANUAL_BACKUP_TARGET_DELETE_BLOCKED_HAS_VERSIONS,
                "the manual backup target has confirmed versions and cannot be deleted",
            )
        for job_id in pending_job_ids:
            job = jobs.get(job_id)
            if job is None or job.command != MANUAL_BACKUP_WRITE_COMMAND:
                raise ManualBackupTargetDeleteBlocked(
                    MANUAL_BACKUP_TARGET_DELETE_BLOCKED_HAS_ACTIVE_JOBS,
                    "a manual backup write attempt cannot be reconciled and was not deleted",
                )
            status = JobStatus.normalize(job.status)
            # Fail closed: only a provably terminal FAILED/CANCELED outcome
            # may pass; every other status — including unknown legacy values
            # and a missing status — is treated as still-reconcilable.
            if status not in (JobStatus.FAILED, JobStatus.CANCELED):
                raise ManualBackupTargetDeleteBlocked(
                    MANUAL_BACKUP_TARGET_DELETE_BLOCKED_HAS_ACTIVE_JOBS,
                    "the manual backup target has active backup jobs and cannot be deleted",
                )
        if jobs.has_active_manual_retention_for_target(target.id):
            raise ManualBackupTargetDeleteBlocked(
                MANUAL_BACKUP_TARGET_DELETE_BLOCKED_HAS_ACTIVE_JOBS,
                "the manual backup target has active retention jobs and cannot be deleted",
            )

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
        return self.resolve_storage_identity(target_id).repository

    def resolve_storage_identity(self, target_id: str) -> ManualBackupStorageIdentity:
        """Trusted accessor for the full storage identity (never over HTTP).

        Revalidates exactly like :meth:`revalidate_target_storage` and returns
        the repository together with the effective RESTIC_PASSWORD secret
        reference and whether the repository is a managed derived one — the
        T2 initialization gate. The same conflict/unavailable mapping applies.
        """
        target_id = self._normalise_identifier(target_id, "target_id")
        target = self.manual_targets.get(target_id)
        if target is None:
            raise ManualBackupTargetConflict("unknown manual backup target")
        try:
            identity = self._validated_profile(target.storage_profile_id, target_id=target.id)
            self._assert_storage_is_exclusive(
                identity, exclude_target_id=target.id
            )
        except ManualBackupTargetConflict as error:
            raise ManualBackupTargetUnavailable(str(error)) from error
        return identity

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

    @classmethod
    def _resolve_grants(
        cls, allowed_usernames, allowed_roles, existing: Optional[ManualBackupTargetRecord] = None
    ) -> Tuple[Tuple[str, ...], Optional[Tuple[str, ...]]]:
        """Validate explicit grant fields and preserve the current mode when omitted."""
        usernames = existing.allowed_usernames if existing is not None else ()
        roles = existing.allowed_roles if existing is not None else None
        if allowed_roles is not UNSPECIFIED:
            if allowed_usernames is not UNSPECIFIED:
                raise ManualBackupTargetConflict("allowed_usernames and allowed_roles cannot be combined")
            if not isinstance(allowed_roles, (list, tuple)):
                raise ManualBackupTargetConflict("allowed_roles must be a list of roles")
            if any(role not in MANUAL_BACKUP_GRANTABLE_ROLES for role in allowed_roles):
                raise ManualBackupTargetConflict("allowed_roles must contain only operator or viewer")
            return (() if roles is None else usernames), tuple(dict.fromkeys(allowed_roles))
        if allowed_usernames is not UNSPECIFIED:
            if roles is not None:
                raise ManualBackupTargetConflict("allowed_usernames cannot update a role-managed target")
            usernames = cls._normalise_usernames(allowed_usernames)
        return usernames, roles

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

    @staticmethod
    def _canonicalize_rclone_scheme(repository: str) -> str:
        scheme, separator, location = repository.partition(":")
        if separator and scheme.lower() == "rclone":
            return RCLONE_REPOSITORY_PREFIX + location
        return repository

    def _validated_profile(self, profile_id: str, *, target_id: str) -> ManualBackupStorageIdentity:
        """Validate the manual target's storage profile; return its identity.

        An explicit ``RESTIC_REPOSITORY`` must be declared on the profile
        without surrounding whitespace and keeps its exact earlier behavior:
        only the scheme is normalized, the remote and path keep their exact
        case for the worker runtime, and an empty or invalid explicitly
        supplied value is rejected with no fallback of any kind. When the key
        is genuinely absent, the repository is derived from the profile's own
        verified rclone remote alias (injected Control Plane resolution only),
        the configured Settings base path and the immutable target id under
        ``manual-targets/<id>``. No global or host fallback exists, no secret
        is decrypted or read, and override shapes are rejected as conflicts:
        reserved RESTIC credential keys — including file- and command-based
        password/repository destinations — are rejected case-insensitively in
        both profile maps, and any file mount other than an rclone
        configuration is rejected. Error messages never carry path, alias,
        repository or credential values.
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

        configured_repository = environment.get(RESTIC_REPOSITORY_ENVIRONMENT_KEY)
        if RESTIC_REPOSITORY_ENVIRONMENT_KEY in environment:
            repository = (
                self._canonicalize_rclone_scheme(configured_repository)
                if isinstance(configured_repository, str)
                else ""
            )
            derived = False
            if (
                repository != repository.strip()
                or not repository.startswith(RCLONE_REPOSITORY_PREFIX)
                or not repository[len(RCLONE_REPOSITORY_PREFIX) :]
            ):
                raise ManualBackupTargetConflict(
                    "the storage profile must declare RESTIC_REPOSITORY as an explicit rclone: repository"
                )
        else:
            repository = self._derived_repository(profile, target_id)
            derived = True
            if repository is None:
                raise ManualBackupTargetConflict(
                    "the storage profile does not provide a usable rclone remote and Settings "
                    "repository base path for a manual backup target"
                )
        password_ref = self._effective_password_ref(secret_refs, derived=derived)
        # Existence only: secret content is never decrypted or read here.
        if self.secrets.get(password_ref) is None:
            raise ManualBackupTargetConflict("the referenced RESTIC_PASSWORD secret does not exist")
        for container_path in file_secret_refs:
            basename = str(container_path).strip().rstrip("/").rpartition("/")[2].lower()
            if basename != RCLONE_CONF_FILENAME:
                raise ManualBackupTargetConflict(
                    "storage profile file secret mounts other than an rclone.conf repository configuration are not allowed"
                )
        return ManualBackupStorageIdentity(
            repository=repository, password_ref=password_ref, derived=derived
        )

    # ---- derived repository resolution (S1) -------------------------------------

    def _effective_password_ref(self, secret_refs: dict, *, derived: bool) -> str:
        """The effective RESTIC_PASSWORD reference: profile first, then Settings.

        An explicitly declared repository still requires the profile's own
        reference exactly as before. Only a derived repository may fall back
        to the Settings default reference. Existence of the chosen reference
        is enforced by the caller without decryption.
        """
        profile_password_ref = secret_refs.get(RESTIC_PASSWORD_SECRET_REF)
        if isinstance(profile_password_ref, str) and profile_password_ref.strip():
            return profile_password_ref.strip()
        if not derived:
            raise ManualBackupTargetConflict(
                "the storage profile secret references must include RESTIC_PASSWORD"
            )
        settings_password_ref = self._settings_password_ref()
        if settings_password_ref is None:
            raise ManualBackupTargetConflict(
                "the storage profile and Settings provide no usable RESTIC_PASSWORD secret reference"
            )
        return settings_password_ref

    def _settings_password_ref(self) -> Optional[str]:
        settings = self._safe_settings()
        if settings is None:
            return None
        value = getattr(settings, "restic_password_secret_id", None)
        if isinstance(value, str) and value.strip():
            return value.strip()
        return None

    def _safe_settings(self):
        """Read-only Settings access; any failure is the same safe absence."""
        if not callable(self.settings_provider):
            return None
        try:
            return self.settings_provider() or None
        except Exception:
            return None

    def _profile_remote_alias(self, profile) -> Optional[str]:
        """The profile's own verified rclone remote alias, injected only.

        The resolver is the Control Plane's profile-scoped rclone.conf
        resolution reduced to the alias; conf content is never returned to
        this service and the global rclone configuration is never consulted.
        Any resolution failure is the same safe absence.
        """
        resolver = self.profile_rclone_remote_resolver
        if not callable(resolver):
            return None
        try:
            alias = resolver(profile)
        except Exception:
            return None
        if not isinstance(alias, str):
            return None
        alias = alias.strip()
        if not alias or ":" in alias or "/" in alias:
            return None
        return alias

    def _derived_repository(self, profile, target_id) -> Optional[str]:
        """Compose the derived repository, or ``None`` when unusable.

        ``rclone:<profile remote>:<Settings base>/manual-targets/<target id>``
        — the Settings remote (if any) is never substituted for the selected
        profile's own remote, paths keep their case, and traversal segments,
        non-rclone schemes, unsafe characters and absent settings are all safe
        rejections. No value is ever guessed or heuristically repaired.
        """
        alias = self._profile_remote_alias(profile)
        if alias is None:
            return None
        settings = self._safe_settings()
        base = getattr(settings, "restic_repository_base", None) if settings is not None else None
        if not isinstance(base, str) or not base or base != base.strip():
            return None
        rclone_base = RCLONE_BASE_PATTERN.match(base)
        if rclone_base:
            base_path = rclone_base.group("path")
        elif GENERIC_SCHEME_PATTERN.match(base):
            # Any non-rclone scheme can never be joined as a safe base here.
            return None
        else:
            base_path = base
        if not self._is_safe_repository_subpath(base_path):
            return None
        target_id = target_id.strip() if isinstance(target_id, str) else ""
        if not target_id or "/" in target_id or target_id in (".", ".."):
            return None
        base_prefix = base_path.rstrip("/")
        suffix = f"{DERIVED_TARGETS_NAMESPACE}/{target_id}"
        repository = (
            f"rclone:{alias}:{base_prefix}/{suffix}"
            if base_prefix
            else f"rclone:{alias}:{suffix}"
        )
        # T2: the composed value must be the exact shared managed shape — an
        # alias or Settings base the worker guard cannot accept is a safe
        # create-time rejection instead of a create-success/write-fail.
        if not is_vaultline_derived_manual_repository(repository):
            return None
        return repository

    @staticmethod
    def _is_safe_repository_subpath(path: str) -> bool:
        """Safe POSIX base path: case preserved, no traversal or control chars."""
        if "\\" in path or "\x00" in path:
            return False
        if any(ord(character) < 32 or ord(character) == 127 for character in path):
            return False
        segments = path.split("/")
        meaningful = segments[1:] if segments and segments[0] == "" else segments
        return all(segment not in ("", ".", "..") for segment in meaningful)

    # ---- storage exclusivity ------------------------------------------------------

    def _assert_storage_is_exclusive(
        self,
        identity: ManualBackupStorageIdentity,
        *,
        exclude_target_id: Optional[str] = None,
    ) -> None:
        """Reject directly observable repository reuse across all other targets.

        A Storage profile is an rclone adapter and may back any number of
        regular and manual targets; sharing it is allowed. What stays
        exclusive is the *repository*: a manual target keeps an observable
        path nobody else uses. Comparisons cover every other visible manual
        target's direct profile declaration or its derived
        ``manual-targets/<other id>`` composition, and — for legacy targets —
        their assigned profile repository, an explicit runtime repository
        override, and, where injected, the legacy target's observably resolved
        effective repository. Values are compared after normalizing
        surrounding whitespace and the rclone scheme. Different rclone
        aliases cannot prove upstream storage separation, so they are neither
        trusted nor resolved heuristically; unresolvable collaborators simply
        cannot observe a value and never invent one.
        """
        claimed = self._canonicalize_rclone_scheme(identity.repository.strip())
        for other in self.manual_targets.list():
            if exclude_target_id is not None and other.id == exclude_target_id:
                continue
            other_repository = self._observable_repository(other.storage_profile_id, other.id)
            if other_repository is not None and other_repository == claimed:
                raise ManualBackupTargetConflict(
                    "this repository is already assigned to another manual backup target"
                )
        for legacy in self.legacy_targets.list():
            legacy_repository = self._direct_repository(legacy.storage_profile_id)
            if legacy_repository == claimed:
                raise ManualBackupTargetConflict(
                    "this repository is already assigned to another backup target"
                )
            runtime_environment = (
                legacy.runtime_environment if isinstance(legacy.runtime_environment, dict) else {}
            )
            runtime_repository = runtime_environment.get(RESTIC_REPOSITORY_ENVIRONMENT_KEY)
            if (
                isinstance(runtime_repository, str)
                and self._canonicalize_rclone_scheme(runtime_repository.strip()) == claimed
            ):
                raise ManualBackupTargetConflict(
                    "this repository is already assigned to another backup target"
                )
            if callable(self.legacy_effective_repository_resolver):
                try:
                    effective = self.legacy_effective_repository_resolver(legacy)
                except Exception:
                    effective = None
                if (
                    isinstance(effective, str)
                    and effective.strip()
                    and self._canonicalize_rclone_scheme(effective.strip()) == claimed
                ):
                    raise ManualBackupTargetConflict(
                        "this repository is already assigned to another backup target"
                    )

    def _observable_repository(self, profile_id: str, target_id: Optional[str] = None) -> Optional[str]:
        """The full repository of another manual target's profile, read-only."""
        profile = self.storage_profiles.get(profile_id)
        if profile is None:
            return None
        environment = profile.environment if isinstance(profile.environment, dict) else {}
        if RESTIC_REPOSITORY_ENVIRONMENT_KEY in environment:
            return self._direct_repository(profile_id)
        try:
            return self._derived_repository(profile, target_id or "")
        except Exception:
            return None

    def _direct_repository(self, profile_id: str) -> Optional[str]:
        profile = self.storage_profiles.get(profile_id)
        if profile is None:
            return None
        environment = profile.environment if isinstance(profile.environment, dict) else {}
        repository = environment.get(RESTIC_REPOSITORY_ENVIRONMENT_KEY)
        if isinstance(repository, str) and repository.strip():
            return self._canonicalize_rclone_scheme(repository.strip())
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
