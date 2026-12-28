import base64
import json
import re
import ssl
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib import request
from urllib.error import HTTPError
from urllib.parse import urlsplit

from src.security.hmac_protocol import digest_secret, sign_request
from src.worker_agent.infrastructure.security.credential_store import WorkerCredentialStore


_HTTP_ERROR_DETAIL_LIMIT = 512
_HTTP_ERROR_BODY_READ_LIMIT = 4096

#: The signed worker export response carries the transient per-lease manual
#: backup environment in this bounded header (canonical base64url UTF-8 JSON).
MANUAL_BACKUP_ENVIRONMENT_HEADER = "X-Manual-Backup-Environment"
#: The raw base64url header value is at most 8 KiB.
MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES = 8 * 1024
_MANUAL_BACKUP_ENVIRONMENT_KEYS = frozenset(
    {"RESTIC_REPOSITORY", "RESTIC_PASSWORD", "RCLONE_CONF_CONTENT"}
)
#: T2: the strict managed-initialization marker is an OPTIONAL, additional
#: environment key carried ONLY by the write/export responder for a
#: Vaultline-derived repository. Its value is permanently fixed; any other
#: value makes the whole header invalid.
MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY = "MANUAL_BACKUP_INIT_REPOSITORY"
MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE = "1"
_ALL_MANUAL_BACKUP_ENVIRONMENT_KEYS = frozenset(
    _MANUAL_BACKUP_ENVIRONMENT_KEYS | {MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY}
)
_MANUAL_EXPORT_ENVIRONMENT_INVALID = "the manual backup environment header is missing or invalid"
_URLSAFE_BASE64 = bytes.maketrans(b"-_", b"+/")


class ManualExportEnvironmentError(RuntimeError):
    """The export response's per-lease environment header is missing or
    malformed. Its message is a fixed, static sentence that never echoes
    header material."""


def _reject_duplicate_keys(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate JSON key")
    return dict(pairs)


def _decode_manual_environment_header(raw_value: Any) -> Dict[str, str]:
    """Decode the bounded per-lease environment header exactly.

    Accepts only a canonical base64url UTF-8 JSON object inside the 8 KiB
    bound whose keys are exactly ``RESTIC_REPOSITORY`` and
    ``RESTIC_PASSWORD`` (both non-empty strings; ``RESTIC_REPOSITORY`` must
    be an explicit ``rclone:`` repository) plus, optionally, one non-empty
    string ``RCLONE_CONF_CONTENT`` and, optionally, the strict
    ``MANUAL_BACKUP_INIT_REPOSITORY`` marker whose only valid value is the
    fixed ``"1"``. Anything else — missing, oversized, non-canonical,
    duplicate keys, any extra or unknown key, wrong types, empty values or a
    non-fixed marker value — raises the static, content-free
    :class:`ManualExportEnvironmentError`.
    """
    invalid = ManualExportEnvironmentError(_MANUAL_EXPORT_ENVIRONMENT_INVALID)
    if not isinstance(raw_value, (str, bytes)):
        raise invalid
    try:
        raw = raw_value.strip().encode("ascii")
    except (AttributeError, UnicodeError):
        raise invalid from None
    if not raw or len(raw) > MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES:
        raise invalid
    try:
        decoded = base64.b64decode(raw.translate(_URLSAFE_BASE64) + b"=" * (-len(raw) % 4), validate=True)
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != raw_value.strip():
            raise ValueError("non-canonical base64url")
        parsed = json.loads(decoded.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeError, ValueError, TypeError):
        raise invalid from None
    if not isinstance(parsed, dict) or set(parsed) - _ALL_MANUAL_BACKUP_ENVIRONMENT_KEYS:
        raise invalid
    if "RESTIC_REPOSITORY" not in parsed or "RESTIC_PASSWORD" not in parsed:
        raise invalid
    for value in parsed.values():
        if not isinstance(value, str) or not value:
            raise invalid
    if not parsed["RESTIC_REPOSITORY"].startswith("rclone:"):
        raise invalid
    marker = parsed.get(MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY)
    if (
        marker is not None
        and (not isinstance(marker, str) or marker != MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE)
    ):
        raise invalid
    return parsed


def safe_diagnostic_text(value: Any, limit: int = _HTTP_ERROR_DETAIL_LIMIT) -> str:
    text = " ".join(str(value or "").split())
    text = re.sub(r"(?i)(?:https?|http\+docker)://[^\s]+", "<url>", text)
    text = re.sub(
        r"(?i)\b(?:authorization|bearer|token|secret|password|credential)\b\s*[:=]\s*[^\s,;]+",
        "<redacted>",
        text,
    )
    if len(text) <= limit:
        return text
    return f"{text[:limit - 3]}..."


def _safe_endpoint_path(path: str) -> str:
    raw_path = str(path or "/").strip()
    try:
        parsed = urlsplit(raw_path)
        raw_path = parsed.path or raw_path
    except ValueError:
        pass
    raw_path = raw_path.split("?", 1)[0].split("#", 1)[0]
    if not raw_path.startswith("/"):
        raw_path = f"/{raw_path}"
    return safe_diagnostic_text(raw_path) or "/"


class ControlPlaneHTTPError(HTTPError):
    """A bounded, endpoint-only representation of a Control Plane rejection."""

    def __init__(
        self,
        method: str,
        path: str,
        status: int,
        detail: str = "",
        server_code: Any = None,
    ):
        self.method = str(method).upper()
        self.path = _safe_endpoint_path(path)
        self.detail = safe_diagnostic_text(detail)
        self.server_code = safe_diagnostic_text(server_code) if server_code is not None else ""

        message = f"Control Plane rejected {self.method} {self.path}: HTTP {status}"
        if self.server_code:
            message += f" (code={self.server_code})"
        if self.detail:
            message += f": {self.detail}"
        self._diagnostic_message = message
        super().__init__(self.path, status, message, {}, None)
        self.close()

    def __str__(self) -> str:
        return self._diagnostic_message

    @property
    def status(self) -> int:
        return self.code


def _parse_http_error_detail(body: str, reason: Any) -> tuple[str, Any]:
    payload = None
    if body:
        try:
            payload = json.loads(body)
        except (TypeError, ValueError):
            pass

    server_code = None
    detail = body
    if isinstance(payload, dict):
        server_code = payload.get("code")
        for key in ("error", "message", "detail"):
            if payload.get(key) is not None:
                detail = payload[key]
                break

    safe_detail = safe_diagnostic_text(detail)
    if not safe_detail:
        safe_detail = safe_diagnostic_text(reason) or "no response detail"
    return safe_detail, server_code


class ControlPlaneClient:
    def __init__(
        self,
        base_url: str,
        timeout_seconds: int = 15,
        ca_file: str | None = None,
        credential_store: WorkerCredentialStore | None = None,
        worker_id: str | None = None,
        enrollment_secret: str | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.ca_file = ca_file
        self.credential_store = credential_store
        self.worker_id = worker_id
        self.enrollment_secret = enrollment_secret

    def reconfigure(self, base_url: str | None = None, ca_file: str | None = None) -> None:
        """Point the client at another Control Plane after enrollment settings appear.

        The SSL context is derived per request from ``base_url``/``ca_file``, so
        updating these two fields is enough; no cached state needs rebuilding.
        """
        if base_url:
            self.base_url = base_url.rstrip("/")
        if ca_file is not None:
            self.ca_file = ca_file or None

    def register_worker(
        self,
        name: str,
        host_name: str,
        version: str,
        labels: Dict[str, str],
        worker_id: str | None = None,
    ) -> Dict[str, Any]:
        if self.enrollment_secret: response = self.enroll_worker(self.enrollment_secret, "1", labels); self.worker_id = response["worker_id"]; self.credential_store.save(response["worker_id"], self.enrollment_secret, response["credential_version"]); return response
        raise RuntimeError("worker enrollment secret is not configured")

    def enroll_worker(self, token: str, version: str, labels: Dict[str, str]) -> Dict[str, Any]:
        return self._post(
            "/api/v1/worker-enrollments/complete",
            {
                "secret": token,
                "version": version,
                "labels": labels,
            },
            authenticate=False,
        )

    def complete_worker_enrollment_v2(
        self,
        bootstrap_secret: str,
        attempt_id: str,
        credential_secret: str,
        labels: Dict[str, str] | None = None,
    ) -> Dict[str, Any]:
        response = self._post(
            "/api/v2/worker-enrollments/complete",
            {
                "secret": bootstrap_secret,
                "attempt_id": attempt_id,
                "credential_secret": credential_secret,
                "labels": labels or {},
            },
            authenticate=False,
        )
        worker_id = response["worker_id"]
        credential_version = response["credential_version"]
        self.worker_id = worker_id
        if self.credential_store:
            self.credential_store.save(worker_id, credential_secret, credential_version)
        return {**response, "attempt_id": attempt_id, "durable_credential_secret": credential_secret}

    def send_heartbeat(self, worker_id: str, version: str, labels: Dict[str, str]) -> Dict[str, Any]:
        return self._post(f"/api/v1/workers/{worker_id}/heartbeat", {"version": version, "labels": labels})

    def sync_inventory(self, worker_id: str, inventory: Dict[str, Any]) -> Dict[str, Any]:
        return self._post(f"/api/v1/workers/{worker_id}/inventory", {"inventory": inventory})

    def fetch_jobs(self, worker_id: str) -> List[Dict[str, Any]]:
        return self._post(f"/api/v1/workers/{worker_id}/jobs/fetch", {}).get("items", [])

    def fetch_interactive_jobs(self, worker_id: str) -> List[Dict[str, Any]]:
        try:
            return self._post(f"/api/v1/workers/{worker_id}/jobs/fetch-interactive", {}).get("items", [])
        except (AttributeError, NotImplementedError):
            return self.fetch_jobs(worker_id)
        except HTTPError as exc:
            if exc.code not in (404, 405, 501):
                raise
            return self.fetch_jobs(worker_id)

    def is_job_cancelled(self, worker_id: str, job_id: str) -> bool:
        result = self._post(f"/api/v1/workers/{worker_id}/jobs/{job_id}/cancel-status", {})
        return bool(result.get("canceled", False))

    def update_job_status(
        self,
        worker_id: str,
        job_id: str,
        status: str,
        result_summary: Dict[str, Any],
        log_lines: List[str],
        lease_token: str | None = None,
        lease_context: Dict[str, Any] | None = None,
        log_timestamps: List[Optional[str]] | None = None,
    ) -> Dict[str, Any]:
        payload = {
            "status": status,
            "result_summary": result_summary,
            "log_lines": log_lines,
            "lease_token": lease_token,
        }
        if isinstance(lease_context, dict):
            payload["lease_context"] = lease_context
        if log_timestamps is not None:
            payload["log_timestamps"] = list(log_timestamps)
        return self._post(f"/api/v1/workers/{worker_id}/jobs/{job_id}/status", payload)

    def update_job_progress(
        self,
        worker_id: str,
        job_id: str,
        sequence: int,
        progress: Dict[str, Any],
        log_lines: List[str],
        lease_token: str | None = None,
        lease_context: Dict[str, Any] | None = None,
        log_timestamps: List[Optional[str]] | None = None,
    ) -> Dict[str, Any]:
        payload = {
            "sequence": sequence,
            "progress": progress,
            "log_lines": log_lines,
            "lease_token": lease_token,
        }
        if isinstance(lease_context, dict):
            payload["lease_context"] = lease_context
        if log_timestamps is not None:
            payload["log_timestamps"] = list(log_timestamps)
        return self._post(f"/api/v1/workers/{worker_id}/jobs/{job_id}/progress", payload)

    def renew_job_lease(self, worker_id: str, job_id: str, lease_token: str) -> Dict[str, Any]:
        return self._post(
            f"/api/v1/workers/{worker_id}/jobs/{job_id}/renew-lease",
            {"lease_token": lease_token},
        )

    def report_job_lease_diagnostic(
        self,
        worker_id: str,
        job_id: str,
        lease_context: Dict[str, Any],
        lease_token: str | None = None,
    ) -> Dict[str, Any]:
        return self._post(
            f"/api/v1/workers/{worker_id}/jobs/{job_id}/lease-diagnostic",
            {
                "lease_context": lease_context,
                "lease_token": lease_token,
            },
        )

    def fetch_manual_backup_export(self, worker_id: str, job_id: str, lease_token: str):
        """Signed worker fetch of the staged export bytes for one live manual lease.

        The request body is the exact bounded raw JSON ``{"lease_token": ...}``
        bytes the HMAC signature covers; the response body is the exact staged
        octet-stream export, returned verbatim, never decoded as JSON and
        never logged. The response's bounded X-Manual-Backup-Environment
        header carries the transient per-lease runtime environment; it is
        decoded strictly (canonical base64url JSON with exactly the allowed
        keys) and returned alongside the bytes. Any non-2xx outcome raises
        :class:`ControlPlaneHTTPError`: the uniform 404 covers a missing,
        expired or unassigned lease and the caller decides the failure; a
        missing or malformed environment header raises the static, content-
        free :class:`ManualExportEnvironmentError`.
        """
        path = f"/api/v1/workers/{worker_id}/manual-backup-submissions/{job_id}/export"
        data = json.dumps({"lease_token": lease_token}).encode("utf-8")
        body, headers = self._post_binary(path, data, content_type="application/json")
        header_value = headers.get(MANUAL_BACKUP_ENVIRONMENT_HEADER) if headers is not None else None
        if header_value is None:
            raise ManualExportEnvironmentError(_MANUAL_EXPORT_ENVIRONMENT_INVALID)
        environment = _decode_manual_environment_header(header_value)
        return body, environment

    def _post_binary(self, path: str, data: bytes, content_type: str = "application/octet-stream"):
        """The dedicated binary-capable transport: identical worker HMAC
        identity protocol as ``_post``, but the response is returned as the
        raw body bytes together with the response headers (never parsed as
        JSON, never decoded, never logged)."""
        headers = {"Content-Type": content_type}
        credential = self.credential_store.load() if self.credential_store else None
        if credential is None or not self.worker_id:
            raise RuntimeError("worker credential is not configured")
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(18)
        headers.update(
            {
                "X-Worker-ID": self.worker_id,
                "X-Worker-Credential-Version": credential.version,
                "X-Worker-Timestamp": timestamp,
                "X-Worker-Nonce": nonce,
                "X-Worker-Signature": sign_request(
                    digest_secret(credential.secret), "POST", path, data, timestamp, nonce,
                    self.worker_id, credential.version,
                ),
            }
        )
        http_request = request.Request(
            url=f"{self.base_url}{path}",
            data=data,
            method="POST",
            headers=headers,
        )
        ssl_context = self._build_ssl_context()
        try:
            with request.urlopen(http_request, timeout=self.timeout_seconds, context=ssl_context) as response:
                body = response.read()
                return body, getattr(response, "headers", None)
        except HTTPError as exc:
            try:
                raw_body = exc.read(_HTTP_ERROR_BODY_READ_LIMIT)
            except Exception:
                raw_body = b""
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            if isinstance(raw_body, bytes):
                error_body = raw_body.decode("utf-8", errors="replace")
            else:
                error_body = str(raw_body or "")
            detail, server_code = _parse_http_error_detail(error_body, exc.reason)
            raise ControlPlaneHTTPError("POST", path, exc.code, detail, server_code) from exc

    def download_schedule_state(self, worker_id: str) -> Optional[Dict[str, Any]]:
        """Download the control-plane schedule state with resolved payloads.

        Control planes that predate the schedule contract answer 404/405/501;
        they yield ``None`` so the worker keeps its durable last configuration.
        """
        try:
            return self._post(f"/api/v1/workers/{worker_id}/schedule-state", {})
        except ControlPlaneHTTPError as exc:
            if exc.code in (404, 405, 501):
                return None
            raise

    def acknowledge_schedule_state(self, worker_id: str, revision: str) -> Dict[str, Any]:
        return self._post(f"/api/v1/workers/{worker_id}/schedule-ack", {"revision": revision})

    def submit_offline_result(self, worker_id: str, record: Dict[str, Any]) -> Dict[str, Any]:
        """Deliver one offline scheduled result after reconnection."""
        return self._post(f"/api/v1/workers/{worker_id}/offline-results", {"result": record})

    def fetch_live_requests(self, worker_id: str, limit: int = 4) -> List[Dict[str, Any]]:
        bounded = max(1, min(int(limit), 16))
        return self._post(f"/api/v1/workers/{worker_id}/live/poll", {"limit": bounded}).get("items", [])

    def send_live_response(self, worker_id: str, operation_id: str, result: Dict[str, Any]) -> Dict[str, Any]:
        return self._post(
            f"/api/v1/workers/{worker_id}/live/response",
            {"operation_id": operation_id, "result": result},
        )

    def send_live_chunk(self, worker_id: str, operation_id: str, chunk: bytes, final: bool = False) -> Dict[str, Any]:
        data = bytes(chunk)
        if len(data) > 64 * 1024:
            raise ValueError("live chunk exceeds the permitted bound")
        return self._post(
            f"/api/v1/workers/{worker_id}/live/chunk",
            data,
            extra_headers={"X-Live-Operation": operation_id, "X-Live-Final": "1" if final else "0"},
        )

    def send_live_change(self, worker_id: str, target_id: str, config_revision: str, kind: str, path: str, entry_type: str, size=None, mtime_ns=None) -> Dict[str, Any]:
        return self._post(
            f"/api/v1/workers/{worker_id}/live/change",
            {
                "worker_id": worker_id, "target_id": target_id, "config_revision": config_revision,
                "kind": kind, "path": path, "entry_type": entry_type, "size": size, "mtime_ns": mtime_ns,
            },
        )

    def _post(self, path: str, payload: Any, authenticate: bool = True, extra_headers: Dict[str, str] | None = None) -> Dict[str, Any]:
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/octet-stream" if isinstance(payload, bytes) else "application/json", **(extra_headers or {})}
        if authenticate:
            credential = self.credential_store.load() if self.credential_store else None
            if credential is None or not self.worker_id:
                raise RuntimeError("worker credential is not configured")
            timestamp = str(int(time.time()))
            nonce = secrets.token_urlsafe(18)
            headers.update(
                {
                    "X-Worker-ID": self.worker_id,
                    "X-Worker-Credential-Version": credential.version,
                    "X-Worker-Timestamp": timestamp,
                    "X-Worker-Nonce": nonce,
                    "X-Worker-Signature": sign_request(
                        digest_secret(credential.secret), "POST", path, data, timestamp, nonce,
                        self.worker_id, credential.version,
                    ),
                }
            )
        http_request = request.Request(
            url=f"{self.base_url}{path}",
            data=data,
            method="POST",
            headers=headers,
        )
        ssl_context = self._build_ssl_context()
        try:
            with request.urlopen(http_request, timeout=self.timeout_seconds, context=ssl_context) as response:
                body = response.read().decode("utf-8")
        except HTTPError as exc:
            try:
                raw_body = exc.read(_HTTP_ERROR_BODY_READ_LIMIT)
            except Exception:
                raw_body = b""
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            if isinstance(raw_body, bytes):
                error_body = raw_body.decode("utf-8", errors="replace")
            else:
                error_body = str(raw_body or "")
            detail, server_code = _parse_http_error_detail(error_body, exc.reason)
            raise ControlPlaneHTTPError("POST", path, exc.code, detail, server_code) from exc
        return json.loads(body) if body else {}

    def _build_ssl_context(self) -> ssl.SSLContext | None:
        if not self.base_url.lower().startswith("https://"):
            return None
        if self.ca_file and Path(self.ca_file).exists():
            context = ssl.create_default_context(cafile=self.ca_file)
        else:
            context = ssl.create_default_context()
        return context
