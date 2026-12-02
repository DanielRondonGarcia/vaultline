"""Application-side runtime wiring for the manual backup transfer.

Assembles the submission coordinator (``ManualBackupSubmissionService``)
over an application's real repositories and validated collaborators, owns the
application-scoped upload back-pressure slots and the idle purge lane that
expires staged volatile data independently of HTTP requests.

Boundary of this unit:

- no HTTP lives here — the request surface is ``manual_backup_transfer_http``;
- actual worker execution and terminal publication belong to their own
  work unit;
- the fingerprint resolver revalidates the target's storage through the
  manual-target authorization service and hashes identifiers only (profile
  binding, repository value and current credential/file secret references):
  no secret is ever decrypted, materialized or returned;
- worker dispatch eligibility reuses the Control Plane service's existing
  ``is_worker_eligible`` validator unchanged.
"""

import hashlib
import hmac
import json
import logging
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from src.control_plane.application.services.manual_backup_confirmation import (
    ManualBackupConfirmationService,
    install_manual_backup_confirmation_hook,
    resolve_manual_backup_worker_environment,
)
from src.control_plane.application.services.manual_backup_staging import (
    ManualBackupStaging,
)
from src.control_plane.application.services.manual_backup_submissions import (
    ManualBackupSubmissionService,
)
from src.control_plane.application.services.manual_backup_targets import (
    ManualBackupStorageIdentity,
)

#: At most this many manual export uploads may be in flight (body read up to
#: the staging handoff) for the whole application; a fifth gets a nonblocking
#: 503 instead of competing for bounded memory and the staging quota.
MAX_INFLIGHT_MANUAL_UPLOADS = 4

#: Idle purge cadence: expired staged data is erased periodically, whether or
#: not any request ever arrives.
MANUAL_PURGE_INTERVAL_SECONDS = 60

#: T2: the strict managed-initialization marker joins the transient per-lease
#: export environment ONLY here — in the write/export responder — and ONLY
#: for a Vaultline-derived repository (``manual-targets/<generated-UUID>``).
#: Explicit repositories never carry it, and the shared dump/retention
#: environment resolution never adds it. The value is permanently fixed; the
#: worker's environment decoder validates exactly this value.
MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY = "MANUAL_BACKUP_INIT_REPOSITORY"
MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE = "1"

logger = logging.getLogger(__name__)


def resolve_manual_backup_repository_identity(target_service, target) -> Optional[str]:
    """Trusted storage fingerprint: revalidate, then hash safe identities.

    Fails closed (``None``) for any stale, conflicting or unvalidatable
    configuration. The identity covers the explicit profile binding, the
    canonical repository value (explicit declaration or — since S1 — the
    derived ``manual-targets/<id>`` composition revalidated through the T7
    service), the *effective* RESTIC_PASSWORD secret reference (the profile's
    own reference, or the Settings default for derived-only fallback) and the
    current file secret reference identities; only identifiers are hashed —
    never secret content, never its decrypted return value. File reference
    paths are administrative aliases: only their normalized ``basename``
    participates, so an equivalent path does not invalidate a live lease while
    a different configuration does. Explicitly declared repositories keep
    their exact earlier fingerprint representation unchanged.
    """
    try:
        identity = target_service.resolve_storage_identity(target.id)
        if (
            not isinstance(identity, ManualBackupStorageIdentity)
            or not isinstance(identity.repository, str)
            or not identity.repository
            or not isinstance(identity.password_ref, str)
            or not identity.password_ref
        ):
            return None
        profile = target_service.storage_profiles.get(target.storage_profile_id)
        if profile is None:
            return None
        file_secret_refs = profile.file_secret_refs if isinstance(profile.file_secret_refs, dict) else {}
        files = sorted(
            f"{str(path).strip().rstrip('/').rpartition('/')[2].casefold()}={file_ref.strip()}"
            for path, file_ref in file_secret_refs.items()
            if isinstance(file_ref, str) and file_ref.strip()
        )
        identity_fields = {
            "profile": target.storage_profile_id,
            "repository": identity.repository,
            "password_ref": identity.password_ref,
            "file_refs": files,
        }
        if identity.derived:
            identity_fields["derived"] = True
        return hashlib.sha256(
            json.dumps(identity_fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
    except Exception:
        return None


def _eligible_worker_validator(control_plane_service):
    """Reuse the existing eligibility validator unchanged (fail closed)."""

    def eligible(worker_id: str) -> bool:
        return bool(control_plane_service.is_worker_eligible(worker_id))

    return eligible


def resolve_manual_write_worker_environment(control_plane_service, targets, versions, job_id):
    """Trusted write/export responder environment for one live lease (T2).

    Resolves the shared three-key per-lease environment through the trusted
    confirmation resolver (already bound to the validated stage/job/target/
    profile and the exact canonical repository), then additionally:

    - adds the strict ``MANUAL_BACKUP_INIT_REPOSITORY`` marker (value ``"1"``)
      only for a Vaultline-derived repository, bound to the exact canonical
      repository the target service just revalidated for this lease — never
      for an explicitly declared repository;
    - rechecks access AFTER the slow credential derivation: the current
      validated repository fingerprint must equal the staged submission's
      exact fingerprint and the submission must still be pending — a changed
      storage configuration during resolution serves nothing.

    Fails closed (``None``) on every drift, missing collaborator or
    resolution failure; a resolved value is never logged or persisted.
    """
    try:
        submission = versions.get_submission(job_id)
        if submission is None or not submission.is_pending:
            return None
        target = targets.manual_targets.get(submission.target_id)
        if target is None or not target.enabled:
            return None
        resolved = resolve_manual_backup_worker_environment(
            control_plane_service, targets, target
        )
        if not isinstance(resolved, dict) or not resolved.get("RESTIC_REPOSITORY"):
            return None
        # Bind the marker to the exact canonical repository revalidated for
        # this target right now: any drift against the resolved environment
        # serves nothing.
        identity = targets.resolve_storage_identity(target.id)
        if not isinstance(identity, ManualBackupStorageIdentity):
            return None
        if identity.repository != resolved["RESTIC_REPOSITORY"]:
            return None
        if identity.derived:
            resolved[MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY] = (
                MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE
            )
        # Last access check after the slow credential derivation: the staged
        # submission's validated fingerprint must still match the current
        # validated storage identity (it covers the profile binding, the
        # canonical repository, the effective password reference, the file
        # references and the derived flag).
        current_fingerprint = resolve_manual_backup_repository_identity(targets, target)
        latest = versions.get_submission(job_id)
        if (
            current_fingerprint is None
            or latest is None
            or not latest.is_pending
            or not isinstance(latest.repository_fingerprint, str)
            or not latest.repository_fingerprint
            or not hmac.compare_digest(current_fingerprint, latest.repository_fingerprint)
        ):
            return None
        return resolved
    except Exception:
        return None


class ManualBackupTransferRuntime:
    """Upload slots plus the request-independent idle purge lane."""

    def __init__(
        self,
        submissions: ManualBackupSubmissionService,
        *,
        max_inflight_uploads: int = MAX_INFLIGHT_MANUAL_UPLOADS,
        purge_interval_seconds: float = MANUAL_PURGE_INTERVAL_SECONDS,
        environment_resolver: Optional[Any] = None,
    ):
        self.submissions = submissions
        self.environment_resolver = environment_resolver
        self.max_inflight_uploads = max_inflight_uploads
        self._upload_slots = threading.Semaphore(max_inflight_uploads)
        if not isinstance(purge_interval_seconds, (int, float)) or purge_interval_seconds <= 0:
            raise ValueError("purge_interval_seconds must be positive")
        self._purge_interval = purge_interval_seconds
        self._purge_thread: Optional[threading.Thread] = None
        self._purge_stop = threading.Event()

    # ---- per-lease worker environment -----------------------------------------

    def resolve_worker_environment(self, job_id: str) -> Optional[Dict[str, str]]:
        """Trusted accessor for the signed worker export route: resolve the
        transient per-lease worker environment through T7 revalidation for a
        still-pending submission, with the T2 strict managed-init marker for
        derived repositories and a post-derivation fingerprint recheck
        (:meth:`resolve_manual_write_worker_environment`). ``None`` (unknown
        job, missing or already confirmed submission, missing or disabled
        target, unresolvable, drifted or changed storage) fails closed; a
        resolved value is returned only to the transport that will encode it
        for this exact lease and never logged, rested or attached to any
        durable state."""
        resolver = self.environment_resolver
        if not callable(resolver):
            return None
        try:
            return resolver(job_id)
        except Exception:
            return None

    # ---- upload backpressure -------------------------------------------------

    def acquire_upload_slot(self) -> bool:
        """Nonblocking slot acquire; one slot per in-flight upload."""
        return self._upload_slots.acquire(blocking=False)

    def release_upload_slot(self) -> None:
        """Always paired in a finally block by the HTTP boundary."""
        try:
            self._upload_slots.release()
        except ValueError:
            pass

    # ---- idle purge lane -------------------------------------------------------

    def purge_once(self) -> int:
        """One bounded pass of expired staged data; errors are contained."""
        try:
            return self.submissions.purge()
        except Exception as error:
            logger.error("manual backup idle purge failed (%s)", type(error).__name__)
            return 0

    def start_purge_lane(self) -> None:
        if self._purge_thread is not None and self._purge_thread.is_alive():
            return
        self._purge_stop.clear()
        self._purge_thread = threading.Thread(
            target=self._purge_loop, daemon=True, name="cp-manual-backup-purge"
        )
        self._purge_thread.start()

    def stop_purge_lane(self) -> None:
        self._purge_stop.set()
        if self._purge_thread is not None:
            self._purge_thread.join(timeout=5)

    def _purge_loop(self) -> None:
        # The first pass waits one full interval: startup performs no scan.
        if self._purge_stop.wait(self._purge_interval):
            return
        while not self._purge_stop.is_set():
            self.purge_once()
            if self._purge_stop.wait(self._purge_interval):
                return


def build_manual_backup_transfer_runtime(
    control_plane_service,
    *,
    targets,
    versions,
    staging=None,
    clock=None,
    max_inflight_uploads: int = MAX_INFLIGHT_MANUAL_UPLOADS,
    purge_interval_seconds: float = MANUAL_PURGE_INTERVAL_SECONDS,
) -> ManualBackupTransferRuntime:
    """Assemble the coordinator over the application's existing collaborators.

    T10 wiring: no durable state is changed for manual jobs — the
    ``manual_backup.write`` job keeps its payload-free record exactly as the
    submission coordinator saved it, and the resolved, transient per-lease
    worker environment is only ever supplied to the trusted signed worker
    export transport through :meth:`ManualBackupTransferRuntime.resolve_
    worker_environment\n` (T7 revalidation happens at fetch time, so a changed
    storage configuration fails closed). The terminal confirmation gate is
    installed as a small hook after the Control Plane service's existing
    ``update_job_status`` flow. Both are guarded: applications or fixtures
    without the real collaborators keep the previous coordinator behavior.
    """
    submission_service = ManualBackupSubmissionService(
        targets=targets,
        manual_targets=targets.manual_targets,
        versions=versions,
        jobs=getattr(control_plane_service, "job_repository", None),
        staging=staging if staging is not None else ManualBackupStaging(),
        repository_fingerprint=lambda target: resolve_manual_backup_repository_identity(
            targets, target
        ),
        eligible_worker=_eligible_worker_validator(control_plane_service),
        clock=clock if clock is not None else (lambda: datetime.now(timezone.utc)),
    )

    def environment_resolver(job_id: str) -> Optional[Dict[str, str]]:
        return resolve_manual_write_worker_environment(
            control_plane_service, targets, versions, job_id
        )

    runtime = ManualBackupTransferRuntime(
        submission_service,
        max_inflight_uploads=max_inflight_uploads,
        purge_interval_seconds=purge_interval_seconds,
        environment_resolver=environment_resolver,
    )
    raw_jobs = getattr(control_plane_service, "job_repository", None)
    if (
        raw_jobs is not None
        and callable(getattr(control_plane_service, "update_job_status", None))
        and callable(getattr(versions, "confirm", None))
    ):
        confirmation = ManualBackupConfirmationService(
            jobs=raw_jobs,
            versions=versions,
            targets=targets,
            repository_fingerprint=lambda target: resolve_manual_backup_repository_identity(
                targets, target
            ),
            clock=clock,
        )
        install_manual_backup_confirmation_hook(control_plane_service, confirmation)
    return runtime
