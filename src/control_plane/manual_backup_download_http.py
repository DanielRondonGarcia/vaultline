"""HTTP boundary for authorized manual backup downloads, history and retention.

Two session routes and three signed worker routes, all served before the
shared generic body reader:

- ``GET /api/v1/manual-backup-targets/{id}/versions`` — confirmed-only,
  newest-first history authorized by the T7 view gate; a nonmember, an
  absent target or an absent service is the uniform ``404``. Disabled
  targets stay readable for their members.
- ``GET /api/v1/manual-backup-targets/{id}/submission-status`` — the
  metadata-only submission status projection for the target's newest
  visible manual write attempt (own attempts for members, any attempt for
  administrators, same T7 gate and uniform ``404`` as the history).
  A successful response is ``200`` with exactly ``{"status": ...}`` and
  ``no-store``: ``null`` when no attempt is visible, otherwise the static
  ``pending``/``running``/``confirmed``/``failed``/``unconfirmed`` token
  judged by the confirmed version record, never by job success. No job
  identifier, filename, snapshot, credential or attempt detail ever leaves
  this route (T4, S3).
- ``GET /api/v1/manual-backup-targets/{id}/versions/{job_id}/download`` —
  session download of the confirmed version's exact bytes as
  ``application/octet-stream`` with the original filename and ``no-store``.
  A dispatching failure never serves anything: a changed repository
  fingerprint is the fail-closed ``409``; a worker that fails or never
  answers within the bounded wait is a static ``503``; capacity exhaustion
  is a nonblocking ``503``.
- ``POST /api/v1/manual-backup-targets/{id}/retention-run`` — administrators
  only; a manual retention job is dispatched only when the target has a
  configured retention policy (no silent auto-enable).
- ``POST /api/v1/workers/{worker_id}/manual-backup-versions/{job_id}/dump`` —
  the assigned worker's signed claim for one live dump lease: the confirmed
  snapshot ID in the JSON body and the transient per-lease environment in the
  bounded ``X-Manual-Backup-Environment`` header (same channel as the manual
  write export).
- ``POST /api/v1/workers/{worker_id}/manual-backup-versions/{job_id}/result``
  — the assigned worker's signed upload of the dumped bytes (bounded by the
  shared manual export ceiling with the lease token in the bounded metadata
  header, never the URL). Bytes enter the volatile download lane only; a
  duplicate or oversized result is refused.
- ``POST /api/v1/workers/{worker_id}/manual-backup-jobs/{job_id}/
  environment`` — the assigned worker's signed environment claim for a live
  manual retention job.

Applications built without the download service keep every route uniformly
closed (the same bounded ``404``) without touching any other route. Neither
the history, the download nor any worker response ever logs or persists
configuration contents; error bodies are static and ``no-store``.
"""

import base64
import json
import logging
import time
from typing import Optional

from src.control_plane.application.services.manual_backup_download import (
    MANUAL_BACKUP_VERSION_DUMP_COMMAND,
    MANUAL_SUBMISSION_STATUS_NONE,
    ManualBackupDownloadCapacity,
    ManualBackupDownloadError,
    ManualBackupDownloadInvalidResult,
    ManualBackupDownloadMiss,
    ManualBackupDownloadStorageChanged,
    ManualBackupDownloadUnavailable,
    ManualBackupRetentionAccessDenied,
    ManualBackupRetentionMissingPolicy,
)
from src.control_plane.auth import ROLE_ADMIN, ROLE_VIEWER
from src.manual_backup_limits import MAX_MANUAL_BACKUP_BYTES
from src.control_plane.manual_backup_transfer_http import (
    MANUAL_BACKUP_EXPORT_BODY_BOUND_BYTES,
    MANUAL_BACKUP_METADATA_HEADER,
    MANUAL_BACKUP_METADATA_HEADER_BOUND_BYTES,
    MANUAL_BACKUP_UPLOAD_CHUNK_BYTES,
    MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS,
    ManualTransferBodyError,
)

MANUAL_BACKUP_ENVIRONMENT_HEADER_NAME = "X-Manual-Backup-Environment"
MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES = 8 * 1024
_MANUAL_BACKUP_ENVIRONMENT_UNAVAILABLE = {"error": "manual backup environment is unavailable"}

_URLSAFE_BASE64 = bytes.maketrans(b"-_", b"+/")

_NO_STORE = {"Cache-Control": "no-store"}
_NOT_FOUND = {"error": "not found"}
_FORBIDDEN = {"error": "forbidden"}
_VERSION_MISS = {"error": "manual backup version not found"}
_STORAGE_CHANGED = {"error": "manual backup repository configuration changed"}
_DOWNLOAD_BUSY = {"error": "manual backup download capacity is busy"}
_DOWNLOAD_UNAVAILABLE = {"error": "manual backup version download failed"}
_RETENTION_UNAVAILABLE = {"error": "manual backup retention is unavailable"}
_MANUAL_UNAVAILABLE = {"error": "manual backup download is temporarily unavailable"}
_RETENTION_POLICY_MISSING = {"error": "manual backup target has no retention policy configured"}
_BODY_INVALID = {"error": "request body is invalid or exceeds the permitted bound"}
_RESULT_INVALID = {"error": "manual backup result exceeds the permitted bound"}

logger = logging.getLogger(__name__)


def _encode_manual_environment_header(environment) -> Optional[str]:
    """Canonical base64url UTF-8 JSON within the bounded header value."""
    if not isinstance(environment, dict) or not environment:
        return None
    try:
        encoded = base64.urlsafe_b64encode(
            json.dumps(environment, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
    except (TypeError, ValueError, UnicodeError):
        return None
    if len(encoded) > MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES:
        return None
    return encoded


def _parse_lease_metadata(values) -> Optional[str]:
    """Strict bounded ``{"lease_token": ...}`` metadata header read."""
    if len(values or []) != 1:
        return None
    raw = values[0].strip() if isinstance(values[0], str) else ""
    if not raw or len(raw) > MANUAL_BACKUP_METADATA_HEADER_BOUND_BYTES:
        return None
    try:
        data = raw.encode("ascii")
        decoded = base64.b64decode(data.translate(_URLSAFE_BASE64) + b"=" * (-len(data) % 4), validate=True)
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != raw:
            return None
        parsed = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeError):
        return None
    if not isinstance(parsed, dict) or set(parsed) != {"lease_token"}:
        return None
    lease_token = parsed["lease_token"]
    if not isinstance(lease_token, str) or not lease_token:
        return None
    return lease_token


class ManualBackupDownloadHTTPMixin:
    """Authorized manual backup history, download and retention routes."""

    def _manual_backup_download_service(self):
        return getattr(self.server.application, "manual_backup_download_service", None)

    # ---- session: history --------------------------------------------------------

    def _handle_manual_backup_versions_list(self, target_id: str, head_only: bool):
        session = self._require_auth(ROLE_VIEWER, head_only=head_only, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_download_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, head_only=head_only, extra_headers=_NO_STORE)
        try:
            history = service.list_versions(session["username"], session["role"], target_id)
        except Exception:
            logger.error("manual backup history request failed (%s)", type(ManualBackupDownloadError).__name__)
            return self._write_json(
                500, _MANUAL_UNAVAILABLE, head_only=head_only, extra_headers=_NO_STORE
            )
        if history is None:
            return self._write_json(404, _VERSION_MISS, head_only=head_only, extra_headers=_NO_STORE)
        return self._write_json(200, {"items": history}, head_only=head_only, extra_headers=_NO_STORE)

    def _handle_manual_backup_version_detail(self, target_id: str, job_id: str, head_only: bool):
        session = self._require_auth(ROLE_VIEWER, head_only=head_only, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_download_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, head_only=head_only, extra_headers=_NO_STORE)
        try:
            version = service.get_version(session["username"], session["role"], target_id, job_id)
        except Exception:
            logger.error("manual backup version detail request failed")
            return self._write_json(500, _MANUAL_UNAVAILABLE, head_only=head_only, extra_headers=_NO_STORE)
        if version is None:
            return self._write_json(404, _VERSION_MISS, head_only=head_only, extra_headers=_NO_STORE)
        return self._write_json(200, version, head_only=head_only, extra_headers=_NO_STORE)

    # ---- session: submission status (T4, S3) -------------------------------------

    def _handle_manual_backup_submission_status(self, target_id: str, head_only: bool):
        session = self._require_auth(ROLE_VIEWER, head_only=head_only, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_download_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, head_only=head_only, extra_headers=_NO_STORE)
        try:
            status = service.submission_status(session["username"], session["role"], target_id)
        except Exception:
            logger.error(
                "manual backup submission status request failed (%s)",
                type(ManualBackupDownloadError).__name__,
            )
            return self._write_json(500, _MANUAL_UNAVAILABLE, head_only=head_only, extra_headers=_NO_STORE)
        if status is None:
            return self._write_json(404, _VERSION_MISS, head_only=head_only, extra_headers=_NO_STORE)
        if status == MANUAL_SUBMISSION_STATUS_NONE:
            return self._write_json(200, {"status": None}, head_only=head_only, extra_headers=_NO_STORE)
        return self._write_json(200, {"status": status}, head_only=head_only, extra_headers=_NO_STORE)

    # ---- session: exact-bytes download ---------------------------------------------

    def _handle_manual_backup_version_download(self, target_id: str, job_id: str):
        session = self._require_auth(ROLE_VIEWER, head_only=False, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_download_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        try:
            try:
                data, filename = service.download(session["username"], session["role"], target_id, job_id)
            except ManualBackupDownloadMiss:
                return self._write_json(404, _VERSION_MISS, extra_headers=_NO_STORE)
            except ManualBackupDownloadStorageChanged:
                return self._write_json(409, _STORAGE_CHANGED, extra_headers=_NO_STORE)
            except ManualBackupDownloadCapacity:
                return self._write_json(503, _DOWNLOAD_BUSY, extra_headers=_NO_STORE)
            except ManualBackupDownloadUnavailable:
                return self._write_json(503, _DOWNLOAD_UNAVAILABLE, extra_headers=_NO_STORE)
        except Exception:
            logger.error("manual backup version download failed (%s)", type(ManualBackupDownloadError).__name__)
            return self._write_json(500, _MANUAL_UNAVAILABLE, extra_headers=_NO_STORE)
        return self._write_manual_version_download(data, filename)

    def _write_manual_version_download(self, data: bytes, filename: str):
        """Original filename in the Content-Disposition; never logged."""
        try:
            safe = (filename or "manual-backup").encode("utf-8").decode("ascii", errors="ignore")
        except UnicodeError:
            safe = "manual-backup"
        safe = safe.replace('"', "").replace("\\", "") or "manual-backup"
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Disposition", f'attachment; filename="{safe}"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()

    # ---- session: admin retention dispatch -------------------------------------------

    def _handle_manual_backup_retention_run(self, target_id: str):
        session = self._require_auth(ROLE_ADMIN, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_download_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        try:
            try:
                job_id = service.dispatch_retention(session["username"], session["role"], target_id)
            except ManualBackupDownloadMiss:
                return self._write_json(404, _VERSION_MISS, extra_headers=_NO_STORE)
            except (ManualBackupRetentionAccessDenied,):
                return self._write_json(403, _FORBIDDEN, extra_headers=_NO_STORE)
            except (ManualBackupRetentionMissingPolicy,):
                return self._write_json(400, _RETENTION_POLICY_MISSING, extra_headers=_NO_STORE)
            except (ManualBackupDownloadUnavailable,):
                return self._write_json(503, _RETENTION_UNAVAILABLE, extra_headers=_NO_STORE)
        except Exception:
            logger.error("manual backup retention dispatch failed (%s)", type(ManualBackupDownloadError).__name__)
            return self._write_json(500, _MANUAL_UNAVAILABLE, extra_headers=_NO_STORE)
        return self._write_json(202, {"job_id": job_id}, extra_headers=_NO_STORE)

    # ---- signed worker: dump claim ------------------------------------------------------

    def _handle_manual_backup_version_dump_claim(self, worker_id: str, job_id: str):
        self._raw_body = b""
        service = self._manual_backup_download_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        try:
            declared = self._declared_manual_body_length(MANUAL_BACKUP_EXPORT_BODY_BOUND_BYTES)
            raw = self._read_bounded_manual_stream(
                declared,
                deadline_seconds=MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS,
                chunk_bytes=MANUAL_BACKUP_UPLOAD_CHUNK_BYTES,
            )
        except ManualTransferBodyError as error:
            logger.error("manual backup dump claim failed (%s)", type(error).__name__)
            return self._write_manual_transfer_rejection(error)
        self._raw_body = raw
        if not self._require_worker_identity(worker_id):
            return
        try:
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else None
            except (ValueError, UnicodeDecodeError):
                parsed = None
            if (
                not isinstance(parsed, dict)
                or set(parsed) != {"lease_token"}
                or not isinstance(parsed.get("lease_token"), str)
                or not parsed.get("lease_token")
            ):
                return self._write_json(400, _BODY_INVALID, extra_headers=_NO_STORE)
            claim = service.claim_dump(worker_id, job_id, parsed["lease_token"])
        except Exception:
            logger.error("manual backup dump claim failed (%s)", type(ManualBackupDownloadError).__name__)
            return self._write_json(500, _MANUAL_UNAVAILABLE, extra_headers=_NO_STORE)
        if not isinstance(claim, dict) or claim.get("snapshot_id") is None:
            return self._write_json(404, _VERSION_MISS, extra_headers=_NO_STORE)
        encoded = _encode_manual_environment_header(claim.get("environment"))
        if encoded is None:
            return self._write_json(503, _MANUAL_BACKUP_ENVIRONMENT_UNAVAILABLE, extra_headers=_NO_STORE)
        return self._write_json(
            200,
            {"snapshot_id": claim["snapshot_id"]},
            extra_headers={MANUAL_BACKUP_ENVIRONMENT_HEADER_NAME: encoded, **_NO_STORE},
        )

    # ---- signed worker: volatile result upload --------------------------------------------

    def _handle_manual_backup_version_dump_result(self, worker_id: str, job_id: str):
        self._raw_body = b""
        service = self._manual_backup_download_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        try:
            declared = self._declared_manual_body_length(MAX_MANUAL_BACKUP_BYTES)
            raw = self._read_bounded_manual_stream(
                declared,
                deadline_seconds=MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS,
                chunk_bytes=MANUAL_BACKUP_UPLOAD_CHUNK_BYTES,
            )
        except ManualTransferBodyError as error:
            logger.error("manual backup result upload failed (%s)", type(error).__name__)
            return self._write_manual_transfer_rejection(error)
        self._raw_body = raw
        if not self._require_worker_identity(worker_id):
            return
        lease_token = _parse_lease_metadata(self.headers.get_all(MANUAL_BACKUP_METADATA_HEADER) or [])
        if lease_token is None:
            return self._write_json(400, _BODY_INVALID, extra_headers=_NO_STORE)
        try:
            service.accept_dump_result(worker_id, job_id, lease_token, raw)
        except ManualBackupDownloadInvalidResult:
            return self._write_json(413, _RESULT_INVALID, extra_headers=_NO_STORE)
        except ManualBackupDownloadCapacity:
            return self._write_json(503, _DOWNLOAD_BUSY, extra_headers=_NO_STORE)
        except ManualBackupDownloadMiss:
            return self._write_json(404, _VERSION_MISS, extra_headers=_NO_STORE)
        except Exception:
            logger.error("manual backup result upload failed (%s)", type(ManualBackupDownloadError).__name__)
            return self._write_json(500, _MANUAL_UNAVAILABLE, extra_headers=_NO_STORE)
        return self._write_json(200, {"accepted": True}, extra_headers=_NO_STORE)

    # ---- signed worker: retention environment ----------------------------------------------

    def _handle_manual_backup_job_environment(self, worker_id: str, job_id: str):
        self._raw_body = b""
        service = self._manual_backup_download_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        try:
            declared = self._declared_manual_body_length(MANUAL_BACKUP_EXPORT_BODY_BOUND_BYTES)
            raw = self._read_bounded_manual_stream(
                declared,
                deadline_seconds=MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS,
                chunk_bytes=MANUAL_BACKUP_UPLOAD_CHUNK_BYTES,
            )
        except ManualTransferBodyError as error:
            logger.error("manual retention environment claim failed (%s)", type(error).__name__)
            return self._write_manual_transfer_rejection(error)
        self._raw_body = raw
        if not self._require_worker_identity(worker_id):
            return
        try:
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else None
            except (ValueError, UnicodeDecodeError):
                parsed = None
            if (
                not isinstance(parsed, dict)
                or set(parsed) != {"lease_token"}
                or not isinstance(parsed.get("lease_token"), str)
                or not parsed.get("lease_token")
            ):
                return self._write_json(400, _BODY_INVALID, extra_headers=_NO_STORE)
            environment = service.resolve_retention_environment(worker_id, job_id, parsed["lease_token"])
        except Exception:
            logger.error("manual retention environment claim failed (%s)", type(ManualBackupDownloadError).__name__)
            return self._write_json(500, _MANUAL_UNAVAILABLE, extra_headers=_NO_STORE)
        if not isinstance(environment, dict) or not environment:
            return self._write_json(404, _VERSION_MISS, extra_headers=_NO_STORE)
        encoded = _encode_manual_environment_header(environment)
        if encoded is None:
            return self._write_json(503, _MANUAL_BACKUP_ENVIRONMENT_UNAVAILABLE, extra_headers=_NO_STORE)
        return self._write_json(
            200,
            {"ok": True},
            extra_headers={MANUAL_BACKUP_ENVIRONMENT_HEADER_NAME: encoded, **_NO_STORE},
        )
