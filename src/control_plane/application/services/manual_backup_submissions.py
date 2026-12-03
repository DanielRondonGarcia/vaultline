"""Authenticated manual backup submission and leased stage access.

This coordinator owns the submission lifecycle between the future HTTP layer,
the manual-target authorization service, the volatile staging store, the
metadata-only submission registry and the durable job queue. It is independent
of HTTP and mutates no existing service; the HTTP routes, the authenticated
binary transport, the runtime wiring, and terminal outcomes, results and
credentials belong to other work units and are not implemented here.

Caller obligations this module relies on and documents explicitly:

- only a trusted application service may call into it; the future HTTP layer
  must first authorize the actor and authenticate the worker transport;
- the staging store is process-local volatile state, never durable storage:
  a restart or TTL expiry loses in-flight bytes and never publishes a version;

``submit`` coordinates, in order:

1. Target-service authorization first: an absent or nonmember target is the
   uniform ``None`` miss; malformed identities, disabled targets and stale
   storage fail closed with typed errors (the target service's own types are
   wrapped, never leaked with extra detail).
2. Input validation on the immutable ``bytes`` export (shared
   ``MAX_MANUAL_BACKUP_BYTES`` ceiling), the portable single-basename
   filename (Unicode allowed; no separators, Windows-illegal characters,
   control characters, empty/dot names or Windows-reserved device basenames;
   at most 255 UTF-8 bytes) and the optional change ticket (<= 128 UTF-8
   bytes) and the required nonblank note for every new submission
   (<= 1024 UTF-8 bytes, line breaks allowed, no other control characters).
   Only metadata is trimmed; the bytes are stored and referenced value-exact
   and are never mutated. Input is never logged.
3. The trusted eligible-worker callback decides dispatch eligibility (wired
   by the HTTP integration using the existing worker validation); the trusted
   ``repository_fingerprint`` resolver validates the target's current
   explicit storage profile and supplies a full, safe SHA-256 identity (the
   runtime wiring installs the actual configuration resolver). Both fail
   closed.
4. A fresh job identifier is allocated, the exact bytes are staged BEFORE any
   durable write (a staging quota rejection therefore happens with no
   persistent writes at all), then the metadata-only pending record is
   registered, and the ``manual_backup.write`` job is saved last — so no
   worker can ever claim a job whose stage and submission are not yet
   durable. The job carries a mandatory worker binding, ``payload={}``,
   ``target_id=None`` and safe fixed ``requested_by``/``trigger`` labels;
   export bytes, filename/ticket/note metadata, repository values,
   credentials and stage handles never enter the job payload, logs or
   results. Only the safe job identifier is returned to the HTTP layer.

Rollback contract: the staged bytes are released on EVERY error after the
stage step, so no quota is left occupied until TTL expiry. The pending
metadata is deleted only for a KNOWN successful registration (the enqueue
failure rollback); an unexpected or ambiguous registration outcome leaves its
record alone because ownership cannot be proven — the record is inert and
unpublished regardless (no ``manual_backup.write`` job is ever saved for it,
so no worker can claim it, and only confirmed records are ever published).
Rollback repository errors are suppressed after the stage is released so the
authoritative typed failure surfaces; the submit phase never re-raises
anything upstream: it raises a typed error or returns the job identifier, and
never logs exception details or export contents.

``read_for_worker`` is called only AFTER the HTTP layer has authenticated the
worker (worker HMAC transport); this gate decides eligibility only. All
denied, missing or ineligible fetches — including an unknown job, a non-``in_progress``
command/status, a wrong or non-ASCII worker or token, a past or missing lease
deadline, a missing or non-pending submission, a disappeared or disabled or
reassigned target, a changed or unvalidatable repository identity, any
dependency error, and missing staged bytes — are the uniform ``None``;
nothing is raised and the staged bytes are left in place so a worker may
retry under the same live lease. The gate checks (in order) exact command,
in-progress status, assigned worker and owner binding, constant-time
lease-token match, strictly-future UTC deadline, pending submission, current
enabled target bound to the same worker, and a current repository fingerprint
equal (constant-time) to the recorded one. Because fingerprint revalidation
can take time, every early gate is re-checked against freshly re-fetched
state immediately before the staged bytes are read (command, status, owner,
token, fresh UTC deadline, unchanged pending record and unchanged validated
target), so an expired, reassigned or re-registered lease or a submission or
target that changed during the resolver cannot slip through.

``purge`` is the small delegation hook for the future periodic maintenance
lane (idle TTL expiry); there is deliberately no timer here.
"""

import hmac
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from uuid import uuid4

from src.control_plane.application.ports.manual_backup_targets import (
    ManualBackupTargetRepository,
)
from src.control_plane.application.services.manual_backup_staging import (
    ManualBackupStaging,
)
from src.control_plane.application.services.manual_backup_targets import (
    MANUAL_TARGET_LIFECYCLE_LOCK,
    ManualBackupTargetAccessDenied,
    ManualBackupTargetService,
    ManualBackupTargetUnavailable,
)
from src.control_plane.application.ports.manual_backup_versions import (
    ManualBackupVersionError,
    ManualBackupVersionJobIdInUseError,
    ManualBackupVersionRepository,
)
from src.control_plane.application.ports.ports import JobRepository
from src.control_plane.domain.manual_backup_targets import ManualBackupTargetRecord
from src.control_plane.domain.manual_backup_versions import (
    ManualBackupVersionRecord,
    ensure_full_hex_id,
)
from src.control_plane.domain.models import JobRecord, JobStatus
from src.manual_backup_limits import MANUAL_BACKUP_WRITE_COMMAND, MAX_MANUAL_BACKUP_BYTES

#: Safe fixed job labels: the uploader's username or any request detail never
#: enters the durable ``manual_backup.write`` job record.
MANUAL_BACKUP_JOB_REQUESTED_BY = "manual_backups"
MANUAL_BACKUP_JOB_TRIGGER = "manual_backups"

_FILENAME_MAX_UTF8_BYTES = 255
_TICKET_MAX_UTF8_BYTES = 128
_NOTE_MAX_UTF8_BYTES = 1024

#: Characters Windows forbids inside a filename component (separators are
#: checked separately), so a stored name stays portable across platforms.
_WINDOWS_ILLEGAL_NAME_CHARACTERS = '<>:"|?*'

#: Windows reserved device basenames, matched case-insensitively against the
#: basename portion before any extension.
_WINDOWS_RESERVED_BASENAMES = frozenset(
    (
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{index}" for index in range(1, 10)),
        *(f"lpt{index}" for index in range(1, 10)),
    )
)


class ManualBackupSubmissionError(Exception):
    """Base type for manual backup submission coordination outcomes."""


class ManualBackupSubmissionValidationError(ManualBackupSubmissionError):
    """The export bytes or the metadata are missing, malformed or oversized."""


class ManualBackupSubmissionAccessDeniedError(ManualBackupSubmissionError):
    """The caller identity is empty, malformed or of an unknown role."""


class ManualBackupSubmissionUnavailableError(ManualBackupSubmissionError):
    """Fail-closed outcome: disabled or stale target, ineligible worker, an
    unvalidatable repository identity, or an ambiguous enqueue that was
    rolled back."""


class ManualBackupSubmissionCapacityError(ManualBackupSubmissionError):
    """The staging quota rejected this (or another) submission."""


class ManualBackupSubmissionConflictError(ManualBackupSubmissionError):
    """The allocated job identifier is already in use by a submission."""


class ManualBackupSubmissionService:
    """Trusted coordinator: authenticated submissions and leased stage reads."""

    def __init__(
        self,
        *,
        targets: ManualBackupTargetService,
        manual_targets: ManualBackupTargetRepository,
        versions: ManualBackupVersionRepository,
        jobs: JobRepository,
        staging: ManualBackupStaging,
        repository_fingerprint: Callable[[ManualBackupTargetRecord], str],
        eligible_worker: Callable[[str], Any],
        clock: Callable[[], datetime],
    ):
        """Wire trusted collaborators without owning any of them.

        ``targets`` is the manual-target authorization service;
        ``manual_targets`` is the target record repository the read gate needs
        to fetch the *current*
        target state for a leased worker fetch (the authorization service
        exposes only actor-shaped reads, and the coordinator must revalidate
        the exact record the resolved fingerprint belongs to). All callables
        are trusted application collaborators installed by the runtime wiring.
        """
        self.targets = targets
        self.manual_targets = manual_targets
        self.versions = versions
        self.jobs = jobs
        self.staging = staging
        self.repository_fingerprint = repository_fingerprint
        self.eligible_worker = eligible_worker
        self.clock = clock
        self._submit_lock = threading.Lock()

    # ---- submission -------------------------------------------------------------

    def submit(
        self,
        username,
        role,
        target_id,
        contents,
        *,
        filename,
        change_ticket=None,
        note=None,
    ) -> Optional[str]:
        """Authorize, validate, stage, register and enqueue; return the job ID.

        Absent and nonmember targets are the uniform ``None``. Everything
        else is either a typed :class:`ManualBackupSubmissionError` outcome or
        the safe (opaque) durable job identifier the HTTP layer may pass on.

        The whole enqueue path — target authorization and revalidation, the
        staging handoff, the pending registration and the durable job write —
        runs inside the shared single-deployment
        :data:`MANUAL_TARGET_LIFECYCLE_LOCK`, so a concurrent guarded admin
        delete can never interleave its check-and-remove between this
        enqueue's revalidation and its durable write (and the delete's
        refusals always observe the completed enqueue state). The lock is
        never held across waiting for worker results: this method returns as
        soon as the job is durably saved; every worker-side wait happens
        elsewhere.
        """
        with MANUAL_TARGET_LIFECYCLE_LOCK:
            return self._submit_locked(
                username,
                role,
                target_id,
                contents,
                filename=filename,
                change_ticket=change_ticket,
                note=note,
            )

    def _submit_locked(
        self,
        username,
        role,
        target_id,
        contents,
        *,
        filename,
        change_ticket=None,
        note=None,
    ) -> Optional[str]:
        """The enqueue critical section; see :meth:`submit` for the contract."""
        target = self._authorize(username, role, target_id)
        if target is None:
            return None
        clean_filename = self._validate_filename(filename)
        clean_ticket = self._validate_ticket(change_ticket)
        clean_note = self._validate_note(note)
        self._validate_contents(contents)
        self._require_eligible_worker(target.worker_id)
        fingerprint = self._safe_fingerprint(target)
        if fingerprint is None:
            raise ManualBackupSubmissionUnavailableError(
                "the storage configuration for this manual backup target could not be validated"
            )
        submitted_at = self._utc_now()
        # A fresh identifier per submission: no distinct job ever reuses an ID,
        # so stale terminal cleanup can never discard a different attempt.
        job_id = str(uuid4())
        with self._submit_lock:
            if not self.staging.register(job_id, target.id, target.worker_id, contents):
                raise ManualBackupSubmissionCapacityError(
                    "the manual backup staging capacity is exhausted"
                )
            # Known-successful registration flag: only then does any later
            # failure delete this call's pending metadata.
            registered = False
            try:
                record = ManualBackupVersionRecord(
                    job_id=job_id,
                    target_id=target.id,
                    uploader_username=username,
                    filename=clean_filename,
                    repository_fingerprint=fingerprint,
                    submitted_at=submitted_at,
                    change_ticket=clean_ticket,
                    note=clean_note,
                )
                self.versions.register(record)
                registered = True
            except ManualBackupVersionJobIdInUseError:
                # A known rejection: nothing was claimed, so nothing durable
                # exists to delete — releasing the volatile stage is enough.
                self._release_staged(job_id, target.id, target.worker_id)
                raise ManualBackupSubmissionConflictError(
                    "a submission already exists under the allocated job identifier"
                ) from None
            except ManualBackupVersionError:
                self._release_staged(job_id, target.id, target.worker_id)
                raise ManualBackupSubmissionUnavailableError(
                    "the manual backup submission was rolled back and failed closed"
                ) from None
            except Exception:
                # Unexpected or ambiguous registration outcome: the durable
                # record may or may not exist and ownership cannot be proven,
                # so only the volatile stage is released and metadata is left
                # alone. The record stays inert and unpublished either way:
                # no manual_backup.write job is ever saved for it, so no
                # worker can claim it, and only confirmed records are ever
                # published.
                self._release_staged(job_id, target.id, target.worker_id)
                raise ManualBackupSubmissionUnavailableError(
                    "the manual backup submission was rolled back and failed closed"
                ) from None
            try:
                self.jobs.save(_build_write_job(job_id, target.worker_id))
            except Exception:
                # The durable enqueue outcome is ambiguous; fail closed and
                # remove only the metadata this call registered (ownership is
                # proven because registration just succeeded). A phantom job
                # (if any) is inert: its pending submission and staged bytes
                # are gone.
                self._rollback_registered(job_id, target.id, target.worker_id)
                raise ManualBackupSubmissionUnavailableError(
                    "the manual backup submission was rolled back and failed closed"
                ) from None
        return job_id

    # ---- leased stage access ----------------------------------------------------

    def read_for_worker(self, worker_id, job_id, lease_token) -> Optional[bytes]:
        """Return the staged export bytes for the exact live lease, else ``None``.

        Call only AFTER the HTTP layer authenticated this worker (HMAC
        transport): this gate authorizes the lease, the submission and the
        current target/repository state, never the transport identity. Denied,
        missing, ineligible or dependency-erroring fetches uniformly return
        ``None`` and never raise or consume the staged bytes.
        """
        try:
            return self._gated_read(worker_id, job_id, lease_token)
        except Exception:
            # Fail closed on any dependency error without surfacing its
            # diagnostics to the worker transport; the stage is not consumed.
            return None

    def _gated_read(self, worker_id, job_id, lease_token) -> Optional[bytes]:
        if not _is_text(worker_id) or not _is_text(job_id) or not _is_text(lease_token):
            return None
        job = self._gate_or_none(job_id, worker_id, lease_token)
        if job is None:
            return None
        submission = self.versions.get_submission(job_id)
        if submission is None or not submission.is_pending:
            return None
        target = self.manual_targets.get(submission.target_id)
        if target is None or not target.enabled:
            return None
        if not _same_text(target.worker_id, worker_id) or not _same_text(
            job.worker_id, target.worker_id
        ):
            return None
        # Fingerprint revalidation can take time; the resolver runs only now.
        current_fingerprint = self._safe_fingerprint(target)
        if current_fingerprint is None or not hmac.compare_digest(
            submission.repository_fingerprint, current_fingerprint
        ):
            return None
        # Re-check the early gates against freshly re-fetched state: the lease
        # may have expired or been reassigned, or the submission or validated
        # target may have changed while the resolver ran.
        retry_job = self._gate_or_none(job_id, worker_id, lease_token)
        if retry_job is None or retry_job.id != job.id:
            return None
        retry_submission = self.versions.get_submission(job_id)
        if retry_submission is None or retry_submission != submission:
            return None
        retry_target = self.manual_targets.get(submission.target_id)
        if retry_target is None or retry_target != target or not retry_target.enabled:
            return None
        return self.staging.read(job_id, submission.target_id, worker_id)

    def _gate_or_none(self, job_id: str, worker_id: str, lease_token: str):
        """Fetch the job and verify the command, live status, owner binding,
        constant-time token match and strictly-future deadline; ``None`` on
        any miss."""
        job = self.jobs.get(job_id)
        if job is None or job.command != MANUAL_BACKUP_WRITE_COMMAND:
            return None
        if job.status != JobStatus.IN_PROGRESS:
            return None
        if not _same_text(job.worker_id, worker_id):
            return None
        if not _same_text(job.owner_worker_id, worker_id):
            return None
        if not _token_matches(job.lease_token, lease_token):
            return None
        if not _lease_deadline_is_future(job.lease_expires_at, self.clock()):
            return None
        return job

    # ---- maintenance ------------------------------------------------------------

    def purge(self) -> int:
        """Delegation hook for the future periodic maintenance lane."""
        return self.staging.purge()

    # ---- helpers ----------------------------------------------------------------

    def _authorize(self, username, role, target_id):
        """Target-service authorization first; uniform miss, typed fail-closed
        outcomes."""
        try:
            return self.targets.authorize_submission(username, role, target_id)
        except ManualBackupTargetAccessDenied as error:
            raise ManualBackupSubmissionAccessDeniedError(str(error)) from None
        except ManualBackupTargetUnavailable as error:
            raise ManualBackupSubmissionUnavailableError(str(error)) from None

    def _require_eligible_worker(self, worker_id: str) -> None:
        try:
            eligible = self.eligible_worker(worker_id)
        except Exception:
            raise ManualBackupSubmissionUnavailableError(
                "manual backup submissions require an eligible worker"
            ) from None
        if not eligible:
            raise ManualBackupSubmissionUnavailableError(
                "manual backup submissions require an eligible worker"
            )

    def _safe_fingerprint(self, target: ManualBackupTargetRecord) -> Optional[str]:
        """Trusted resolver output, or ``None`` when it fails closed."""
        try:
            fingerprint = self.repository_fingerprint(target)
            ensure_full_hex_id(fingerprint, "repository_fingerprint")
            return fingerprint
        except Exception:
            return None

    def _release_staged(self, job_id: str, target_id: str, worker_id: str) -> None:
        """Release the volatile staged bytes on every post-stage error.

        Release errors are suppressed so the authoritative typed failure is
        not masked; an un-released stage remains volatile and expires by TTL,
        and no durable state depends on it.
        """
        try:
            self.staging.discard(job_id, target_id, worker_id)
        except Exception:
            pass

    def _rollback_registered(self, job_id: str, target_id: str, worker_id: str) -> None:
        """For a known-successful registration: release the stage, then delete
        only the pending record this submission registered under ``job_id``
        (never a confirmed version, never another job's metadata). Rollback
        repository errors are suppressed after the stage is released so the
        typed failure surfaces; a dangling pending record is inert and
        unpublished (its job is never saved, so no worker can claim it)."""
        self._release_staged(job_id, target_id, worker_id)
        try:
            self.versions.discard_pending(job_id)
        except Exception:
            pass

    def _utc_now(self) -> datetime:
        moment = self.clock()
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc)

    # ---- input validation ---------------------------------------------------------

    def _validate_contents(self, contents) -> None:
        """Immutable ``bytes`` only, bounded by the shared export ceiling.

        Mutable ``bytearray``/``memoryview`` inputs and non-bytes types are
        rejected so staged data can never be observed changing under a read.
        """
        if not isinstance(contents, bytes):
            raise ManualBackupSubmissionValidationError(
                "manual backup contents must be immutable bytes"
            )
        if len(contents) > MAX_MANUAL_BACKUP_BYTES:
            raise ManualBackupSubmissionValidationError(
                "the manual backup export exceeds the shared size limit"
            )

    @staticmethod
    def _validate_filename(filename) -> str:
        """Portable single basename: Unicode allowed, separators and control
        characters rejected, empty and dot names rejected, 255 UTF-8 bytes."""
        if not isinstance(filename, str):
            raise ManualBackupSubmissionValidationError(
                "filename must be a portable single basename"
            )
        name = filename.strip()
        if not name or name in (".", ".."):
            raise ManualBackupSubmissionValidationError(
                "filename must be a portable single basename"
            )
        if "/" in name or "\\" in name:
            raise ManualBackupSubmissionValidationError(
                "filename must be a portable single basename"
            )
        if any(character in _WINDOWS_ILLEGAL_NAME_CHARACTERS for character in name):
            raise ManualBackupSubmissionValidationError(
                "filename must not contain characters that are illegal in portable basenames"
            )
        for character in name:
            code = ord(character)
            if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
                raise ManualBackupSubmissionValidationError(
                    "filename must not contain control characters"
                )
        if name.partition(".")[0].casefold() in _WINDOWS_RESERVED_BASENAMES:
            raise ManualBackupSubmissionValidationError(
                "filename must not use a reserved device basename"
            )
        if _utf8_length(name) > _FILENAME_MAX_UTF8_BYTES:
            raise ManualBackupSubmissionValidationError(
                "filename exceeds the 255 UTF-8 byte limit"
            )
        return name

    @staticmethod
    def _validate_ticket(change_ticket):
        if change_ticket is None:
            return None
        if not isinstance(change_ticket, str):
            raise ManualBackupSubmissionValidationError(
                "change_ticket must be text"
            )
        ticket = change_ticket.strip()
        if not ticket or _has_disallowed_control_character(ticket, allowed=()):
            raise ManualBackupSubmissionValidationError(
                "change_ticket must be non-empty text without control characters"
            )
        if _utf8_length(ticket) > _TICKET_MAX_UTF8_BYTES:
            raise ManualBackupSubmissionValidationError(
                "change_ticket exceeds the 128 UTF-8 byte limit"
            )
        return ticket

    @staticmethod
    def _validate_note(note):
        """Every new submission carries a required nonblank note.

        Missing, ``None`` and whitespace-only notes are the fixed
        ``"note is required"`` typed validation error; prior validation is
        unchanged for non-string notes, disallowed control characters and the
        1024 UTF-8-byte limit. Confirmed historical versions without notes
        stay readable: they were created before this contract and are never
        rewritten.
        """
        if note is None:
            raise ManualBackupSubmissionValidationError("note is required")
        if not isinstance(note, str):
            raise ManualBackupSubmissionValidationError(
                "note must be text"
            )
        text = note.strip()
        if not text:
            raise ManualBackupSubmissionValidationError("note is required")
        if _has_disallowed_control_character(text, allowed=("\n", "\r")):
            raise ManualBackupSubmissionValidationError(
                "note must be text without control characters other than line breaks"
            )
        if _utf8_length(text) > _NOTE_MAX_UTF8_BYTES:
            raise ManualBackupSubmissionValidationError(
                "note exceeds the 1024 UTF-8 byte limit"
            )
        return text


def _build_write_job(job_id: str, worker_id: str) -> JobRecord:
    """The durable write job: worker-bound, payload-free, target-free."""
    return JobRecord(
        id=job_id,
        worker_id=worker_id,
        command=MANUAL_BACKUP_WRITE_COMMAND,
        payload={},
        requested_by=MANUAL_BACKUP_JOB_REQUESTED_BY,
        target_id=None,
        trigger=MANUAL_BACKUP_JOB_TRIGGER,
    )


def _is_text(value) -> bool:
    return isinstance(value, str) and value != ""


def _same_text(stored, supplied) -> bool:
    """Exact identifier equality; anything unset fails closed."""
    return isinstance(stored, str) and stored != "" and stored == supplied


def _token_matches(stored, supplied) -> bool:
    """Constant-time token compare; absent or non-comparable tokens fail."""
    if not isinstance(stored, str) or not stored:
        return False
    try:
        return hmac.compare_digest(stored, supplied)
    except (TypeError, ValueError):
        return False


def _lease_deadline_is_future(deadline, now: datetime) -> bool:
    """A valid lease deadline (UTC-normalizable) strictly after ``now``."""
    if not isinstance(deadline, datetime) or not isinstance(now, datetime):
        return False
    if deadline.tzinfo is None:
        deadline = deadline.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now < deadline


def _utf8_length(text: str) -> int:
    """UTF-8 encoded length; lone surrogates are a typed validation error,
    never a ``UnicodeEncodeError`` escaping the boundary."""
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ManualBackupSubmissionValidationError(
            "metadata must be valid encodable Unicode text without lone surrogates"
        ) from None


def _has_disallowed_control_character(value: str, *, allowed) -> bool:
    allowed_codes = {ord(character) for character in allowed}
    for character in value:
        code = ord(character)
        if code < 0x20 and code not in allowed_codes:
            return True
        if code == 0x7F or 0x80 <= code <= 0x9F:
            return True
    return False
