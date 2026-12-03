"""Terminal confirmation and publication wiring for manual backup versions.

Boundary of this unit (T10):

- The trusted confirmation service publishes a manual backup version exactly
  once: only a *succeeded* ``manual_backup.write`` job that reports an exact
  full 64-hex snapshot ID confirms its still-pending submission, and only
  while the submission's target is still present, enabled and assigned to the
  same worker with an unchanged, currently valid storage identity. Unknown
  jobs, non-succeeded jobs, malformed snapshot reports, changed repository
  identities and missing or disabled targets are silent no-ops — the failed
  and unreconciled cases never publish.
- The terminal hook installs itself after the Control Plane service's
  existing ``update_job_status`` flow (idempotently; a second install is an
  explicit no-op) and never changes the generic update behavior: the wrapped
  method returns exactly what the original method returned and the hook only
  attempts a confirmation for succeeded manual write jobs. Confirmation
  errors (including an already-confirmed conflict) become one safe, static
  error line and never propagate to the update caller.
- The manual worker environment resolver reuses the Control Plane service's
  existing runtime-dependency resolution (profile environment, secret
  references, file mounts and global settings) for a manual-target-shaped
  record, then pins the exact ``rclone:`` repository revalidated by the
  target service. It is read-only and fails closed (``None``); a resolved
  value is never persisted at rest, never stored in a durable job payload
  and never logged.
- No HTTP, retention, history or UI surface belongs here; export bytes,
  credentials and snapshot IDs are never accepted, logged or persisted in
  this module.
"""

import hmac
import logging
import re
import threading
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Dict, Optional

from src.control_plane.application.ports.manual_backup_versions import (
    ManualBackupVersionConfirmationConflictError,
    ManualBackupVersionRepository,
)
from src.control_plane.application.ports.ports import JobRepository
from src.control_plane.application.services.manual_backup_targets import (
    MANUAL_TARGET_LIFECYCLE_LOCK,
)
from src.control_plane.domain.models import JobStatus
from src.manual_backup_limits import MANUAL_BACKUP_WRITE_COMMAND

__all__ = [
    "ManualBackupConfirmationService",
    "install_manual_backup_confirmation_hook",
    "resolve_manual_backup_worker_environment",
]

_SNAPSHOT_ID_PATTERN = re.compile(r"[0-9a-f]{64}")

logger = logging.getLogger(__name__)


def _is_full_hex_id(value: Any) -> bool:
    return isinstance(value, str) and _SNAPSHOT_ID_PATTERN.fullmatch(value) is not None


def _same_worker(stored, supplied) -> bool:
    """Exact identifier equality; absent or non-text identifiers fail closed."""
    return isinstance(stored, str) and stored != "" and stored == supplied


def resolve_manual_backup_worker_environment(
    control_plane_service, targets, target
) -> Optional[Dict[str, str]]:
    """Resolve the trusted worker environment for one manual target.

    Read-only reuse of the Control Plane service's existing runtime
    dependency resolution over a manual-target-shaped record (its profile,
    secret references, file mounts and global settings), with the exact
    canonical ``rclone:`` repository revalidated through the target service.
    The RESTIC_PASSWORD always follows the effective reference precedence
    resolved by the target service — the selected profile's own secret
    reference first, and only a derived repository may fall back to the
    Settings default reference; the target-shaped record never carries its
    own credential override, so no arbitrary fallback exists. For a derived
    repository the selected profile's own rclone.conf content is the one
    carried (the profile-scoped file mount suppresses any global Settings
    rclone.conf substitution). Fails closed (``None``) for any missing
    credential, unvalidatable storage or dependency error; no resolved value
    is ever logged.
    """
    if control_plane_service is None or targets is None or target is None:
        return None
    try:
        repository = targets.resolve_storage_identity(target.id).repository
        if not isinstance(repository, str) or not repository.startswith("rclone:"):
            return None
        shell = SimpleNamespace(
            id=getattr(target, "id", ""),
            name=getattr(target, "name", ""),
            storage_profile_id=getattr(target, "storage_profile_id", None),
            runtime_environment={},
            runtime_volumes={},
            backup_strategy="restic",
            restic_password_secret_id=None,
            path_storage=None,
        )
        environment, _, _ = control_plane_service._resolve_runtime_dependencies(shell)
        password = environment.get("RESTIC_PASSWORD") if isinstance(environment, dict) else None
        if not isinstance(password, str) or not password:
            return None
        # The transient per-lease response carries exactly the three trusted
        # value keys: nothing else from the profile or settings resolution is
        # ever materialized for the manual export.
        resolved = {"RESTIC_REPOSITORY": repository, "RESTIC_PASSWORD": password}
        conf_content = environment.get("RCLONE_CONF_CONTENT")
        if isinstance(conf_content, str) and conf_content:
            resolved["RCLONE_CONF_CONTENT"] = conf_content
        return resolved
    except Exception:
        return None


class ManualBackupConfirmationService:
    """Idempotent gate: publish one confirmed manual version per succeeded job."""

    _CONFIRMED_ERROR_MESSAGE = "manual backup version confirmation failed"

    def __init__(
        self,
        *,
        jobs: JobRepository,
        versions: ManualBackupVersionRepository,
        targets,
        repository_fingerprint: Callable[[Any], Optional[str]],
        clock: Optional[Callable[[], datetime]] = None,
    ):
        """Wire trusted collaborators without owning any of them.

        ``jobs`` is the durable job repository, ``versions`` the metadata-only
        manual version repository, ``targets`` the T7 manual-target service
        (its ``manual_targets`` store supplies the current target state) and
        ``repository_fingerprint`` the trusted runtime-wiring resolver that
        revalidates the target's storage and hashes safe identities only.
        """
        self.jobs = jobs
        self.versions = versions
        self.targets = targets
        self.repository_fingerprint = repository_fingerprint
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._confirm_lock = threading.Lock()

    def observe_terminal(self, job: Any) -> None:
        """One bounded confirmation attempt after a terminal job update.

        Never raises and never exposes job payload, credential or snapshot
        diagnostics: only ``job.command`` and the outcome status are gates
        here; everything else is a repository read that fails closed.
        """
        try:
            self._confirm_succeeded_manual_job(job)
        except Exception as error:
            logger.error(
                "%s (%s)", self._CONFIRMED_ERROR_MESSAGE, type(error).__name__
            )

    def _confirm_succeeded_manual_job(self, job) -> None:
        if job is None or getattr(job, "command", None) != MANUAL_BACKUP_WRITE_COMMAND:
            return
        if getattr(job, "status", None) != JobStatus.SUCCEEDED:
            # Failed, canceled or reconciled (lease-expired) jobs never publish.
            return
        summary = job.result_summary if isinstance(job.result_summary, dict) else {}
        snapshot_id = summary.get("snapshot_id")
        if not isinstance(snapshot_id, str) or not _is_full_hex_id(snapshot_id):
            return
        # The publish is metadata-only but terminal: it joins the shared
        # single-deployment lifecycle lock, so it can never cross the guarded
        # delete's own check-and-remove — while the delete guard reads its
        # consistent (pending-first, then confirmed) snapshot no version can
        # be published mid-guard, and while this publication runs no delete
        # can interleave between its reads and the removal (which is what
        # keeps a confirmed version always answered by its own 409 code and
        # the guarded delete's idleness proof intact). The publish happens
        # immediately inside the lock; the lock is never held across waiting
        # for worker results.
        with MANUAL_TARGET_LIFECYCLE_LOCK, self._confirm_lock:
            submission = self.versions.get_submission(job.id)
            if submission is None or not submission.is_pending:
                # Unknown submissions and already confirmed versions are safe
                # no-ops: a confirmed version is never rewritten.
                return
            target = self.targets.manual_targets.get(submission.target_id)
            if target is None or not target.enabled:
                return
            if not _same_worker(target.worker_id, job.worker_id):
                return
            try:
                current_fingerprint = self.repository_fingerprint(target)
            except Exception:
                return
            if not isinstance(current_fingerprint, str) or not current_fingerprint:
                return
            if not hmac.compare_digest(
                submission.repository_fingerprint, current_fingerprint
            ):
                return
            # Exactly once per pending job: the repository keeps the initial
            # outcome on identical retries and refuses conflicting ones, which
            # ``observe_terminal`` reduces to one safe, static error line.
            self.versions.confirm(job.id, snapshot_id, self.clock())


def install_manual_backup_confirmation_hook(control_plane_service, confirmation_service) -> bool:
    """A small hook after the existing ``update_job_status`` terminal flow.

    The hook wraps the service's existing bound method: the original update
    runs unchanged and the returned job is offered to the confirmation gate
    afterwards. The install is idempotent — a service already hooked keeps
    the first (bound) confirmation service, and every later install returns
    ``False`` without touching the wrapper again.
    """
    if control_plane_service is None or confirmation_service is None:
        return False
    if getattr(control_plane_service, "_manual_backup_confirmation_hooked", False):
        return False
    original = getattr(control_plane_service, "update_job_status", None)
    if not callable(original):
        return False

    def update_job_status_with_manual_confirmation(*args, **kwargs):
        saved_job = original(*args, **kwargs)
        try:
            confirmation_service.observe_terminal(saved_job)
        except Exception as error:
            logger.error(
                "manual backup confirmation hook failed (%s)", type(error).__name__
            )
        return saved_job

    control_plane_service.update_job_status = update_job_status_with_manual_confirmation
    control_plane_service._manual_backup_confirmation_hooked = True
    return True
