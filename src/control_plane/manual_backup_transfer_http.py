"""HTTP boundary for the manual backup binary transfer.

Two focused routes, both served before the shared generic body reader:

- ``POST /api/v1/manual-backup-targets/{target_id}/submissions`` — an
  authenticated session of operator role or above. The exact manual-target
  submit authorization runs BEFORE any body byte is read; a nonmember or
  absent
  target is the uniform ``404``. The body is ``application/octet-stream`` of
  up to the shared ceiling with a single valid decimal ``Content-Length``
  (duplicates, ``Transfer-Encoding`` and invalid lengths are rejected and the
  connection is safely closed), and metadata travels in the bounded
  ``X-Manual-Backup-Metadata`` header as canonical base64url UTF-8 JSON with
  exactly ``filename`` and optional ``change_ticket``/``note`` keys; the
  coordinator at the staging handoff then requires a nonblank ``note`` for
  every new submission (missing, null or whitespace-only → fixed
  ``400 {"error": "note is required"}`` with no staging, registration or
  job side effects). At most 4
  uploads are in flight application-wide (nonblocking ``503``); the read is
  bounded by a total monotonic deadline with a per-chunk socket timeout, and
  the original socket timeout is restored. On success the submission
  coordinator revalidates the target at handoff and the route answers ``202
  {"job_id": ...}``. Errors are safe and private (``no-store``); neither
  bytes nor metadata are ever logged.

- ``POST /api/v1/workers/{worker_id}/manual-backup-submissions/{job_id}/
  export`` — a signed worker request. The raw body (fixed 4 KiB bound, a
  JSON object whose sole key is ``lease_token``) is read first and its exact
  bytes are verified by the existing worker HMAC identity check BEFORE the
  JSON is parsed or the job is looked up; the live-lease coordination gate
  then decides.
  Success streams the exact staged bytes as ``application/octet-stream`` with
  the transient per-lease worker environment in the bounded canonical
  ``X-Manual-Backup-Environment`` header (resolved through T7 revalidation for
  this exact lease, with a post-derivation fingerprint recheck; for a
  Vaultline-derived repository the environment additionally carries the fixed
  strict ``MANUAL_BACKUP_INIT_REPOSITORY`` managed-init marker and nothing
  else changes — explicit repositories never carry the marker and the shared
  download/retention environment never gains it; unresolvable or >8 KiB
  outcomes are the static fail-closed
  ``503`` with no diagnostic echo and nothing logged); the raw body carries no
  credential material and nothing rests in any durable payload; a missing,
  wrong-lease or unassigned job is the uniform
  ``404``. No credential route belongs to this surface, and nothing is
  exposed in URLs, query strings, extra headers or logs.

Applications built without the transfer runtime keep both routes uniformly
closed (the same bounded ``404``) without touching any other route.
"""

import base64
import json
import logging
import time
from typing import Optional

from src.control_plane.application.services.manual_backup_submissions import (
    ManualBackupSubmissionAccessDeniedError,
    ManualBackupSubmissionCapacityError,
    ManualBackupSubmissionConflictError,
    ManualBackupSubmissionError,
    ManualBackupSubmissionValidationError,
)
from src.control_plane.application.services.manual_backup_targets import (
    ManualBackupTargetAccessDenied,
    ManualBackupTargetUnavailable,
)
from src.control_plane.auth import ROLE_OPERATOR
from src.manual_backup_limits import MAX_MANUAL_BACKUP_BYTES

MANUAL_BACKUP_METADATA_HEADER = "X-Manual-Backup-Metadata"
#: Bounded metadata header: the raw base64url value is at most 4 KiB.
MANUAL_BACKUP_METADATA_HEADER_BOUND_BYTES = 4 * 1024
#: The signed worker export 200 response carries the transient per-lease
#: manual backup environment in this bounded header (canonical base64url
#: UTF-8 JSON; mirrors the worker transport's strict decoder).
MANUAL_BACKUP_ENVIRONMENT_HEADER_NAME = "X-Manual-Backup-Environment"
#: The raw base64url environment header value is at most 8 KiB.
MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES = 8 * 1024
_MANUAL_BACKUP_ENVIRONMENT_UNAVAILABLE = {
    "error": "manual backup environment is unavailable"
}
#: Fixed raw bound for the worker's ``{"lease_token"}`` JSON body.
MANUAL_BACKUP_EXPORT_BODY_BOUND_BYTES = 4 * 1024
#: Bounded total upload read deadline, sampled with a monotonic clock and
#: enforced per chunk with the connection socket timeout.
MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS = 30.0
MANUAL_BACKUP_UPLOAD_CHUNK_BYTES = 64 * 1024

_NO_STORE = {"Cache-Control": "no-store"}
_NOT_FOUND = {"error": "not found"}
_FORBIDDEN = {"error": "forbidden"}
_TARGET_MISS = {"error": "manual backup target not found"}
_EXPORT_MISS = {"error": "manual backup export not available"}
_BODY_INVALID = {"error": "request body is invalid or exceeds the permitted bound"}

_URLSAFE_BASE64 = bytes.maketrans(b"-_", b"+/")

logger = logging.getLogger(__name__)


class ManualTransferBodyError(Exception):
    """A request-shape rejection the focused routes write as a safe response.

    ``close`` marks the only rejections that force the connection closed:
    framing the server cannot trust (transfer encoded, absent, duplicated or
    non-decimal lengths) and actual read failures mid-stream. Every other
    response keeps the handler's default connection semantics, shared with
    all other routes.
    """

    def __init__(self, status: int, message: str, *, close: bool = False):
        self.status = status
        self.message = message
        self.close = close
        super().__init__(message)


class ManualBackupTransferHTTPMixin:
    """The authenticated binary submission and leased worker export routes."""

    def _manual_backup_transfer_runtime(self):
        return getattr(self.server.application, "manual_backup_transfer_runtime", None)

    def _write_manual_transfer_rejection(self, error):
        """Write a body-shape rejection; force close only when the stream
        cannot be resynchronised. GET/HEAD and unrelated POST error paths are
        never affected by these close semantics."""
        self.close_connection = self.close_connection or error.close
        return self._write_json(error.status, {"error": error.message}, extra_headers=_NO_STORE)

    # ---- operator submission -----------------------------------------------------

    def _handle_manual_backup_submission(self, target_id: str):
        """Authenticated binary upload, authorized strictly before any read.

        Connection-close is scoped to the actual transfer reads: only the
        framing-unknowable rejections and mid-read failures below force a
        close; all other outcomes keep the server's default semantics."""
        session = self._require_auth(ROLE_OPERATOR, api_mode=True)
        if session is None:
            # No upload slot is ever taken for an unauthenticated request.
            return
        runtime = self._manual_backup_transfer_runtime()
        if runtime is None or runtime.submissions is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        try:
            try:
                target = runtime.submissions.targets.authorize_submission(
                    session["username"], session["role"], target_id
                )
            except ManualBackupTargetUnavailable as error:
                return self._write_json(400, {"error": str(error)}, extra_headers=_NO_STORE)
            except ManualBackupTargetAccessDenied as error:
                logger.info("manual backup submission denied (%s)", type(error).__name__)
                return self._write_json(403, _FORBIDDEN, extra_headers=_NO_STORE)
            if target is None:
                return self._write_json(404, _TARGET_MISS, extra_headers=_NO_STORE)
            # Header-shape rejection happens BEFORE any upload slot is taken:
            # unauthenticated, unauthorized and malformed-header requests
            # never compete for the bounded in-flight capacity, and a
            # rejected Content-Length can never hold a slot.
            declared_length, metadata = self._prepare_manual_upload_shape()
            if not runtime.acquire_upload_slot():
                return self._write_json(
                    503, {"error": "manual backup upload capacity is busy"}, extra_headers=_NO_STORE
                )
            try:
                return self._submit_bounded_manual_upload(
                    session, runtime, target, declared_length, metadata
                )
            finally:
                # Paired on every path, including client disconnects: the
                # release runs before any response-write failure propagates.
                runtime.release_upload_slot()
        except ManualTransferBodyError as error:
            return self._write_manual_transfer_rejection(error)
        except ManualBackupSubmissionError as error:
            return self._write_manual_backup_submission_outcome(error)
        except Exception as error:
            logger.error("manual backup submission request failed (%s)", type(error).__name__)
            return self._write_json(
                500,
                {"error": "manual backup submission is temporarily unavailable"},
                extra_headers=_NO_STORE,
            )

    def _prepare_manual_upload_shape(self):
        """Validate Content-Type, the declared length and the bounded header
        metadata before any slot is taken or any body byte is read."""
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/octet-stream":
            raise ManualTransferBodyError(
                415, "Content-Type must be application/octet-stream"
            )
        declared_length = self._declared_manual_body_length(MAX_MANUAL_BACKUP_BYTES)
        return declared_length, self._manual_backup_metadata()

    def _submit_bounded_manual_upload(self, session, runtime, target, length, metadata):
        """Read the bounded body and hand off; only called with a held slot."""
        # The deadline is read at call time so bounded-runtime tuning stays
        # testable without changing any bounded behavior.
        contents = self._read_bounded_manual_stream(
            length, deadline_seconds=MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS
        )
        service = runtime.submissions
        try:
            job_id = service.submit(
                session["username"],
                session["role"],
                target.id,
                contents,
                filename=metadata["filename"],
                change_ticket=metadata.get("change_ticket"),
                note=metadata.get("note"),
            )
        except ManualBackupSubmissionError as error:
            return self._write_manual_backup_submission_outcome(error)
        if job_id is not None:
            return self._write_json(202, {"job_id": job_id}, extra_headers=_NO_STORE)
        return self._write_json(404, _TARGET_MISS, extra_headers=_NO_STORE)

    def _write_manual_backup_submission_outcome(self, error) -> None:
        """Map typed coordination outcomes to safe, private responses.

        The coordinator messages are fixed sentences that never echo input,
        bytes or metadata; they are safe to return verbatim.
        """
        if isinstance(error, ManualBackupSubmissionValidationError):
            status, message = 400, str(error)
        elif isinstance(error, ManualBackupSubmissionAccessDeniedError):
            status, message = 403, "forbidden"
        elif isinstance(error, (ManualBackupSubmissionCapacityError,)):
            status, message = 503, str(error)
        elif isinstance(error, ManualBackupSubmissionConflictError):
            status, message = 409, str(error)
        else:
            status, message = 503, str(error)
        self._write_json(status, {"error": message}, extra_headers=_NO_STORE)

    # ---- worker leased export ------------------------------------------------------

    def _handle_manual_backup_worker_export(self, worker_id: str, job_id: str):
        """Signed worker read of the staged export bytes for its live lease."""
        # The raw body is exactly one bounded read attempt; it is the only
        # input to the worker HMAC. An invalid announced length is rejected
        # BEFORE the identity step runs and leaves the identity input empty,
        # so no stale body can ever be signed and rejected reads never echo
        # any body content.
        self._raw_body = b""
        runtime = self._manual_backup_transfer_runtime()
        if runtime is None or runtime.submissions is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        try:
            declared_length = self._declared_manual_body_length(
                MANUAL_BACKUP_EXPORT_BODY_BOUND_BYTES
            )
            raw = self._read_bounded_manual_stream(
                declared_length,
                deadline_seconds=MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS,
                chunk_bytes=MANUAL_BACKUP_UPLOAD_CHUNK_BYTES,
            )
        except ManualTransferBodyError as error:
            # The raw body is the input to the worker signature; without a
            # bounded readable body the identity check cannot proceed.
            logger.error("manual backup export request failed (%s)", type(error).__name__)
            return self._write_manual_transfer_rejection(error)
        self._raw_body = raw
        if not self._require_worker_identity(worker_id):
            return
        try:
            try:
                parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_hook) if raw else None
            except (UnicodeDecodeError, ValueError):
                parsed = None
            if (
                not isinstance(parsed, dict)
                or set(parsed) != {"lease_token"}
                or not isinstance(parsed.get("lease_token"), str)
                or not parsed.get("lease_token")
            ):
                return self._write_json(400, _BODY_INVALID, extra_headers=_NO_STORE)
            staged = runtime.submissions.read_for_worker(
                worker_id, job_id, parsed["lease_token"]
            )
            if staged is None:
                return self._write_json(404, _EXPORT_MISS, extra_headers=_NO_STORE)
            # The transient per-lease environment is resolved through T7
            # revalidation for this exact lease; an unresolvable or unboundable
            # outcome is the static fail-closed 503 and nothing is logged.
            encoded_environment = _encode_manual_environment_header(
                runtime.resolve_worker_environment(job_id)
            )
            if encoded_environment is None:
                return self._write_json(
                    503, _MANUAL_BACKUP_ENVIRONMENT_UNAVAILABLE, extra_headers=_NO_STORE
                )
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(staged)))
            self.send_header("Cache-Control", "no-store")
            self.send_header(MANUAL_BACKUP_ENVIRONMENT_HEADER_NAME, encoded_environment)
            self.end_headers()
            self.wfile.write(staged)
            self.wfile.flush()
        except ManualTransferBodyError as error:
            return self._write_manual_transfer_rejection(error)
        except Exception as error:
            logger.error("manual backup export request failed (%s)", type(error).__name__)
            return self._write_json(
                500,
                {"error": "manual backup export is temporarily unavailable"},
                extra_headers=_NO_STORE,
            )

    # ---- shared bounded input handling ------------------------------------------------

    def _declared_manual_body_length(self, bound: int) -> int:
        """A single valid decimal Content-Length inside the exact bound.

        Rejects ``Transfer-Encoding``, duplicated headers and anything that is
        not a plain nonnegative ASCII decimal integer. Those framing
        rejections and every mid-read failure force the connection closed
        (the stream cannot be resynchronised); a single VALID length inside
        or outside the bound and all later rejections answer without touching
        connection semantics, exactly like any other route of this server.
        """
        if (self.headers.get("Transfer-Encoding") or "").strip():
            raise ManualTransferBodyError(
                400, "transfer-encoding uploads are not supported", close=True
            )
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            raise ManualTransferBodyError(
                400, "a single Content-Length header is required", close=True
            )
        declared = lengths[0].strip()
        if not (declared.isascii() and declared.isdigit()):
            raise ManualTransferBodyError(
                400, "Content-Length must be a decimal byte count", close=True
            )
        length = int(declared)
        if length > bound:
            raise ManualTransferBodyError(
                413, "the manual backup export exceeds the permitted bound"
            )
        return length

    def _manual_backup_metadata(self) -> dict:
        """Parse the bounded canonical base64url metadata header exactly once.

        Duplicated headers, oversized values, non-canonical base64url, invalid
        UTF-8, non-object JSON, duplicate JSON keys and any key outside the
        required ``filename`` plus optional ``change_ticket``/``note`` are
        rejected generically; metadata values themselves are validated by the
        coordinator at the staging handoff (which requires a nonblank
        ``note`` for every new submission).
        """
        values = self.headers.get_all(MANUAL_BACKUP_METADATA_HEADER) or []
        invalid = ManualTransferBodyError(400, "submission metadata is invalid")
        if len(values) != 1:
            raise invalid
        raw = values[0].strip()
        if not raw or len(raw) > MANUAL_BACKUP_METADATA_HEADER_BOUND_BYTES:
            raise invalid
        try:
            data = raw.encode("ascii")
            decoded = base64.b64decode(
                data.translate(_URLSAFE_BASE64) + b"=" * (-len(data) % 4), validate=True
            )
            if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != raw:
                raise ValueError("non-canonical base64url")
            text = decoded.decode("utf-8")
            parsed = json.loads(text, object_pairs_hook=_pairs_hook) if text else None
        except (ValueError, UnicodeError):
            raise invalid from None
        if not isinstance(parsed, dict) or not isinstance(parsed.get("filename"), str):
            raise invalid
        if set(parsed) - {"filename", "change_ticket", "note"}:
            raise invalid
        return parsed

    def _read_bounded_manual_stream(
        self,
        length: int,
        *,
        deadline_seconds: float = MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS,
        chunk_bytes: int = MANUAL_BACKUP_UPLOAD_CHUNK_BYTES,
    ) -> bytes:
        """Read exactly ``length`` bytes under a bounded total read deadline.

        The deadline is one monotonic start-to-finish budget; each chunk read
        waits at most the remaining budget through the connection socket
        timeout, which is restored afterwards. A slow or short upload is
        rejected with a safe status and the staged quota untouched.
        """
        started = time.monotonic()
        received = 0
        chunks = []
        original_timeout = None
        try:
            original_timeout = self.connection.gettimeout()
        except OSError:
            original_timeout = None
        try:
            while received < length:
                remaining = deadline_seconds - (time.monotonic() - started)
                if remaining <= 0:
                    # Mid-read deadline failure: the stream cannot be
                    # resynchronised, so this connection must close.
                    self.close_connection = True
                    raise ManualTransferBodyError(
                        408, "the manual backup upload exceeded the permitted time window"
                    )
                try:
                    self.connection.settimeout(remaining)
                except OSError:
                    self.close_connection = True
                    raise ManualTransferBodyError(413, "incomplete request body") from None
                try:
                    chunk = self.rfile.read1(min(chunk_bytes, length - received))
                except TimeoutError:
                    self.close_connection = True
                    raise ManualTransferBodyError(
                        408,
                        "the manual backup upload exceeded the permitted time window",
                    ) from None
                except OSError:
                    self.close_connection = True
                    raise ManualTransferBodyError(413, "incomplete request body") from None
                if not chunk:
                    self.close_connection = True
                    raise ManualTransferBodyError(413, "incomplete request body")
                chunks.append(chunk)
                received += len(chunk)
        finally:
            try:
                self.connection.settimeout(original_timeout)
            except OSError:
                pass
        return b"".join(chunks)


def _encode_manual_environment_header(environment) -> Optional[str]:
    """Canonical base64url UTF-8 JSON inside the 8 KiB bound, or ``None``
    (the caller answers the static fail-closed 503 without echoing content)."""
    if not isinstance(environment, dict):
        return None
    try:
        encoded = base64.urlsafe_b64encode(
            json.dumps(
                environment, ensure_ascii=True, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
    except (TypeError, ValueError, UnicodeError):
        return None
    if len(encoded) > MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES:
        return None
    return encoded


def _pairs_hook(pairs):
    """JSON object reader that rejects duplicate keys instead of silently
    keeping the last one."""
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate JSON key")
    return dict(pairs)
