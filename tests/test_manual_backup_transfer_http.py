"""HTTP boundary for the manual backup binary transfer.

Behavior-level tests over real HTTP against the real
``ControlPlaneRequestHandler`` and a runtime assembled through
``build_application()`` semantics (memory mode, realistic seeded fixture).
The unit owns only the authenticated binary staging upload and the signed
leased worker export: actual worker execution and terminal publication belong
to their own work unit and must stay closed. Rejections never mutate staged
data, metadata or job state, and export bytes never enter URLs, headers, logs
or job payloads.
"""

import base64
import http.client
import json
import re
import socket
import tempfile
import uuid
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from src.control_plane.application.services.manual_backup_staging import (
    ManualBackupStaging,
)
from src.control_plane.application.services.manual_backup_targets import (
    ManualBackupTargetService,
)
from src.control_plane.domain.models import SecretRecord
from src.control_plane.infrastructure.repositories.manual_backup_targets import (
    InMemoryManualBackupTargetRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_versions import (
    InMemoryManualBackupVersionRepository,
)
from src.control_plane.infrastructure.security.worker_auth import WorkerAuthState
from src.security.hmac_protocol import digest_secret, sign_request

import src.control_plane.main as main_module

MASTER_KEY = base64.urlsafe_b64encode(b"0" * 32).decode()
MANUAL_REPOSITORY = "rclone:manual-repo:manual-backups"
WORKER_ID = "worker-a"
WORKER_ID_B = "worker-b"
WORKER_SECRET = "transfer-worker-secret-0123456789abcdef"
WORKER_SECRET_B = "transfer-worker-secret-b-0123456789ab"
CONTENTS = b"export\x00\xff-binary\r\n" + b"payload-marker-9z8" + b"tail"
MAX_MANUAL_BACKUP_BYTES = 16 * 1024 * 1024
METADATA_HEADER = "X-Manual-Backup-Metadata"
UPLOAD_PATH_FMT = "/api/v1/manual-backup-targets/{target}/submissions"
EXPORT_PATH_FMT = "/api/v1/workers/{worker}/manual-backup-submissions/{job}/export"


def metadata_b64(value) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode("utf-8")).rstrip(b"=").decode("ascii")


class _Clock:
    """Controllable UTC clock injected into the runtime submissions gate."""

    def __init__(self):
        self.moment = datetime.now(timezone.utc)

    def advance(self, seconds: float):
        self.moment = self.moment + timedelta(seconds=seconds)

    def __call__(self):
        return self.moment


class ManualBackupTransferRouteTestCase(unittest.TestCase):
    """Real HTTP against the memory-mode build_application transfer wiring."""

    def setUp(self):
        import os

        self.tmp = tempfile.TemporaryDirectory(prefix="manual-transfer-http-")
        self.addCleanup(self.tmp.cleanup)
        users_path = Path(self.tmp.name) / "users.json"
        users_path.write_text(
            json.dumps(
                [
                    {"username": "admin1", "password": "pw-admin", "role": "admin"},
                    {"username": "operator1", "password": "pw-operator", "role": "operator"},
                    {"username": "operator2", "password": "pw-operator", "role": "operator"},
                    {"username": "viewer1", "password": "pw-viewer", "role": "viewer"},
                ]
            ),
            encoding="utf-8",
        )
        saved = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(saved)))
        os.environ.update(
            {
                "CONTROL_PLANE_REPOSITORY": "memory",
                "CONTROL_PLANE_DB_PATH": str(Path(self.tmp.name) / "memory.db"),
                "CONTROL_PLANE_MASTER_KEY": MASTER_KEY,
                "CONTROL_PLANE_USERS_FILE": str(users_path),
                "CONTROL_PLANE_USERS_JSON": "",
                "CONTROL_PLANE_SESSION_KEY": "transfer-test-session-key",
            }
        )
        self.application = main_module.build_application()
        self.application.dashboard_read_service = None
        cp = self.application.control_plane_service
        cp.register_worker(WORKER_ID, "worker-a-host", worker_id=WORKER_ID)
        cp.register_worker(WORKER_ID_B, "worker-b-host", worker_id=WORKER_ID_B)
        cp.heartbeat(WORKER_ID)
        cp.heartbeat(WORKER_ID_B)
        auth = WorkerAuthState()
        for worker_id, secret in ((WORKER_ID, WORKER_SECRET), (WORKER_ID_B, WORKER_SECRET_B)):
            auth.create_enrollment(worker_id, "host", {}, secret, worker_id=worker_id)
            auth.complete(secret)
        cp.worker_auth = auth
        secret = cp.secret_repository.save(
            SecretRecord(
                name="transfer-restic-password",
                scope="storage_profiles",
                secret_type="generic",
                ciphertext=cp.secret_codec.encrypt("not-a-real-secret"),
            )
        )
        self.profile_id = cp.create_storage_profile(
            name="transfer-profile",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY},
            secret_refs={"RESTIC_PASSWORD": secret.id},
        ).id
        self.profile_b_id = cp.create_storage_profile(
            name="transfer-profile-b",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": "rclone:other-repo:manual-backups-b"},
            secret_refs={"RESTIC_PASSWORD": secret.id},
        ).id
        self.service = ManualBackupTargetService(
            manual_targets=InMemoryManualBackupTargetRepository(),
            workers=cp.worker_repository,
            storage_profiles=cp.storage_profile_repository,
            retention_policies=cp.retention_policy_repository,
            secrets=cp.secret_repository,
            legacy_targets=cp.target_repository,
        )
        self.application.manual_backup_target_service = self.service
        self.clock = _Clock()
        self.versions = InMemoryManualBackupVersionRepository()
        self.runtime = main_module.build_manual_backup_transfer_runtime(
            cp,
            targets=self.service,
            versions=self.versions,
            clock=self.clock,
        )
        self.application.manual_backup_transfer_runtime = self.runtime
        self.target = self.service.create_target(
            "admin1",
            "admin",
            name="edge-router",
            worker_id=WORKER_ID,
            storage_profile_id=self.profile_id,
            allowed_usernames=["operator1"],
            enabled=True,
        )
        self.target_b = self.service.create_target(
            "admin1",
            "admin",
            name="other-router",
            worker_id=WORKER_ID,
            storage_profile_id=self.profile_b_id,
            allowed_usernames=["operator2"],
            enabled=True,
        )
        self.cookies = {
            name: "cp_session="
            + self.application.auth_service.issue_session_token(
                self.application.auth_service.get_user(name)
            )
            for name in ("admin1", "operator1", "operator2", "viewer1")
        }
        self._server = ThreadingHTTPServer(
            ("127.0.0.1", 0), main_module.ControlPlaneRequestHandler
        )
        self._server.application = self.application
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    # --- helpers ---------------------------------------------------------

    def upload_path(self, target=None):
        if isinstance(target, str):
            return UPLOAD_PATH_FMT.format(target=target)
        return UPLOAD_PATH_FMT.format(target=(target or self.target).id)

    def export_path(self, job_id, worker=WORKER_ID):
        return EXPORT_PATH_FMT.format(worker=worker, job=job_id)

    def upload(self, body, *, actor="operator1", metadata=None, target=None, content_type="application/octet-stream"):
        headers = self.metadata_headers(
            **(metadata if metadata is not None else {"filename": "edge-router.cfg", "note": "edge router snapshot"})
        )
        headers["Content-Type"] = content_type
        return self.request_with_headers("POST", self.upload_path(target), body, actor, headers)

    @staticmethod
    def metadata_headers(filename="edge-router.cfg", change_ticket=None, note=None):
        payload = {"filename": filename}
        if change_ticket is not None:
            payload["change_ticket"] = change_ticket
        if note is not None:
            payload["note"] = note
        return {METADATA_HEADER: metadata_b64(payload)}

    def request_with_headers(self, method, path, body=None, actor=None, extra_headers=None):
        headers = {}
        if actor:
            headers["Cookie"] = self.cookies[actor]
        headers.update(extra_headers or {})
        connection = http.client.HTTPConnection(*self._server.server_address, timeout=10)
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        raw = response.read()
        result = (response.status, raw, dict(response.getheaders()))
        connection.close()
        return result

    def signed_worker_request(self, method, path, raw_body=b"", worker=WORKER_ID, signature="good", timestamp=None, nonce=None):
        secret = WORKER_SECRET_B if worker != WORKER_ID else WORKER_SECRET
        timestamp = timestamp or str(int(time.time()))
        nonce = nonce or f"nonce-{uuid.uuid4().hex}"
        if signature == "good":
            signature = sign_request(
                digest_secret(secret), method, path, raw_body, timestamp, nonce, worker, "1"
            )
        connection = http.client.HTTPConnection(*self._server.server_address, timeout=10)
        connection.request(
            method, path, raw_body,
            headers={
                "Content-Type": "application/json",
                "X-Worker-ID": worker,
                "X-Worker-Credential-Version": "1",
                "X-Worker-Timestamp": timestamp,
                "X-Worker-Nonce": nonce,
                "X-Worker-Signature": signature,
            },
        )
        response = connection.getresponse()
        raw = response.read()
        result = (response.status, raw, dict(response.getheaders()))
        connection.close()
        return result

    def raw_request(self, method, path, headers, content_length=None, body=b"", delay=0.0):
        """Raw socket request with an explicitly announced Content-Length."""
        sock = socket.create_connection(self._server.server_address, timeout=10)
        try:
            try:
                sock.sendall((f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" + "\r\n".join(headers) + "\r\n").encode())
                if content_length is not None:
                    sock.sendall(f"Content-Length: {content_length}\r\n".encode())
                sock.sendall(b"\r\n")
                if body:
                    sock.sendall(body)
                if delay:
                    time.sleep(delay)
            except OSError:
                pass
            if not delay:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            response = b""
            while True:
                try:
                    chunk = sock.recv(65536)
                except OSError:
                    break
                if not chunk:
                    break
                response += chunk
        finally:
            sock.close()
        head, _, response_body = response.partition(b"\r\n\r\n")
        if not head:
            return None, b"", response_body
        return int(head.split(b" ")[1]), head, response_body

    def claim(self, worker=WORKER_ID, job_id=None):
        path = f"/api/v1/workers/{worker}/jobs/fetch"
        status, raw, _ = self.signed_worker_request("POST", path, b"{}", worker=worker)
        self.assertEqual(status, 200, raw)
        items = json.loads(raw)["items"]
        if job_id is not None:
            items = [item for item in items if item["id"] == job_id]
        return items[0] if items else None

    def staged_bytes(self):
        return len(self.runtime.submissions.staging._staged)

    def _upload_slots_held(self):
        return self.runtime.max_inflight_uploads - self.runtime._upload_slots._value

    def _open_connection(self):
        return socket.create_connection(self._server.server_address, timeout=10)

    def _exchange(self, sock, payload, *, head_only=False):
        """One full request/response over a possibly reused socket; ``None``
        when the server closes or times out without a complete response."""
        sock.sendall(payload)
        buffer = b""
        while True:
            try:
                chunk = sock.recv(65536)
            except OSError:
                return None
            if not chunk:
                return None
            buffer += chunk
            if b"\r\n\r\n" in buffer:
                head, _, body = buffer.partition(b"\r\n\r\n")
                lengths = [
                    int(line.split(b":", 1)[1])
                    for line in head.split(b"\r\n")
                    if line.lower().startswith(b"content-length:")
                ]
                if lengths and (len(body) >= lengths[0] or head_only):
                    return head, body

    # --- lifecycle: upload -> claim -> leased export ----------------------

    def upload_and_claim(self, body=CONTENTS, *, actor="operator1", metadata=None, target=None, worker=WORKER_ID):
        status, raw, _ = self.upload(body, actor=actor, metadata=metadata, target=target)
        self.assertEqual(status, 202, raw)
        job_id = json.loads(raw)["job_id"]
        claimed = self.claim(worker=worker, job_id=job_id)
        self.assertIsNotNone(claimed)
        return job_id, claimed

    def test_binary_submission_claim_and_exact_hmac_export(self):
        job_id, claimed = self.upload_and_claim(CONTENTS)
        self.assertEqual(claimed["command"], "manual_backup.write")
        self.assertEqual(claimed["payload"], {})
        # No export bytes are present anywhere in the durable job view.
        self.assertNotIn("payload-marker-9z8", json.dumps(claimed))
        version = self.versions.get_submission(job_id)
        self.assertEqual(version.uploader_username, "operator1")
        self.assertEqual(version.filename, "edge-router.cfg")
        body = json.dumps({"lease_token": claimed["lease_token"]}).encode()
        status, raw, headers = self.signed_worker_request("POST", self.export_path(job_id), body)
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "application/octet-stream")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(int(headers.get("Content-Length")), len(CONTENTS))
        self.assertEqual(raw, CONTENTS)

    def test_empty_export_roundtrip(self):
        status, raw_body, _ = self.upload(b"", metadata={"filename": "empty.cfg", "note": "empty export probe"})
        self.assertEqual(status, 202, raw_body)
        claimed = self.claim(job_id=json.loads(raw_body)["job_id"])
        status, raw, headers = self.signed_worker_request(
            "POST", self.export_path(claimed["id"]), json.dumps({"lease_token": claimed["lease_token"]}).encode()
        )
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"")
        self.assertEqual(int(headers.get("Content-Length")), 0)
        self.assertEqual(headers.get("Content-Type"), "application/octet-stream")

    def test_submission_authorization_precedes_body_reading(self):
        large = 4 * 1024 * 1024
        meta_line = f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg'})}"
        cases = [
            ("no session", None, self.upload_path(), (401, {"error": "authentication required"})),
            ("viewer role", "viewer1", self.upload_path(), (403, {"error": "forbidden"})),
            ("nonmember operator", "operator2", self.upload_path(), (404, {"error": "manual backup target not found"})),
            ("absent target", "operator1", "/api/v1/manual-backup-targets/absent/submissions", (404, {"error": "manual backup target not found"})),
            ("cross-target nonmember", "operator2", self.upload_path(self.target_b).replace(self.target_b.id, "missing-target"), (404, {"error": "manual backup target not found"})),
        ]
        for label, actor, path, expected in cases:
            with self.subTest(label):
                headers = ["Content-Type: application/octet-stream", meta_line]
                if actor:
                    headers.insert(0, f"Cookie: {self.cookies[actor]}")
                status, _, body = self.raw_request("POST", path, headers, content_length=large, body=b"")
                self.assertEqual((status, json.loads(body)), expected)
                self.assertEqual(self.staged_bytes(), 0)
                self.assertEqual(list(self.versions._items), [])

    def test_disabled_target_rejects_without_reading_body(self):
        self.service.update_target("admin1", "admin", self.target.id, enabled=False)
        headers = [
            f"Cookie: {self.cookies['operator1']}",
            "Content-Type: application/octet-stream",
            f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg'})}",
        ]
        status, _, body = self.raw_request("POST", self.upload_path(), headers, content_length=1024, body=b"")
        self.assertEqual(
            (status, json.loads(body)),
            (400, {"error": "manual backup submissions are disabled for this target"}),
        )
        self.assertEqual(self.staged_bytes(), 0)

    def test_worker_export_uniform_denials(self):
        fixed_nonce = "fixed-replay-nonce-01"
        job_id, claimed = self.upload_and_claim()
        export_path = self.export_path(job_id)
        body = json.dumps({"lease_token": claimed["lease_token"]}).encode()
        # Invalid signature.
        status, _, _ = self.signed_worker_request("POST", export_path, body, signature="bad")
        self.assertEqual(status, 401)
        # A valid signed fetch, then the replayed nonce is rejected.
        status, raw, _ = self.signed_worker_request(
            "POST", export_path, body,
            timestamp=str(int(time.time())), nonce=fixed_nonce,
        )
        self.assertEqual(status, 200)
        status, _, _ = self.signed_worker_request(
            "POST", export_path, body,
            timestamp=str(int(time.time())), nonce=fixed_nonce,
        )
        self.assertEqual(status, 401)
        # Unknown job, wrong lease token and another authenticated worker are
        # uniform misses (the other worker signs its own transport identity).
        for path, payload, worker in (
            (self.export_path("missing-job"), body, WORKER_ID),
            (export_path, json.dumps({"lease_token": "wrong" * 10}).encode(), WORKER_ID),
            (self.export_path(job_id, worker=WORKER_ID_B), body, WORKER_ID_B),
        ):
            status, _, _ = self.signed_worker_request("POST", path, payload, worker=worker)
            self.assertEqual(status, 404)
        self.assertEqual(self.staged_bytes(), 1)

    def test_worker_export_after_lease_expiry_fails_closed(self):
        job_id, claimed = self.upload_and_claim()
        body = json.dumps({"lease_token": claimed["lease_token"]}).encode()
        self.clock.advance(60 * 60)
        status, _, _ = self.signed_worker_request("POST", self.export_path(job_id), body)
        self.assertEqual(status, 404)
        self.assertEqual(self.staged_bytes(), 1)

    def test_worker_export_rejects_malformed_bodies(self):
        job_id, claimed = self.upload_and_claim()
        for label, raw in (
            ("not json", b"{not json"),
            ("array", b"[]"),
            ("missing token", b"{}"),
            ("extra key", json.dumps({"lease_token": "x", "note": "x"}).encode()),
            ("null token", b'{"lease_token": null}'),
            ("empty token", b'{"lease_token": ""}'),
            ("duplicate keys", b'{"lease_token": "1", "lease_token": "2"}'),
        ):
            with self.subTest(label):
                status, raw_body, _ = self.signed_worker_request("POST", self.export_path(job_id), raw)
                self.assertEqual(
                    (status, json.loads(raw_body)),
                    (400, {"error": "request body is invalid or exceeds the permitted bound"}),
                )
        self.assertEqual(self.staged_bytes(), 1)
        # Still claimable with the correct body afterwards.
        status, raw, _ = self.signed_worker_request(
            "POST", self.export_path(job_id), json.dumps({"lease_token": claimed["lease_token"]}).encode()
        )
        self.assertEqual(status, 200)

    def test_worker_export_rejects_invalid_lengths_before_identity(self):
        job_id, claimed = self.upload_and_claim()
        export_path = self.export_path(job_id)
        body = json.dumps({"lease_token": claimed["lease_token"]}).encode()
        base_lines = [
            "Content-Type: application/json",
            f"X-Worker-ID: {WORKER_ID}",
            "X-Worker-Credential-Version: 1",
            f"X-Worker-Timestamp: {int(time.time())}",
            f"X-Worker-Nonce: nonce-{uuid.uuid4().hex}",
        ]
        signed_lines = base_lines + ["X-Worker-Signature: not-a-signature"]
        # A bad announced length is answered before HMAC processing is ever
        # attempted: an invalid signature produces the length rejection, not
        # the 401 an identity failure would return.
        cases = [
            ("missing length", list(signed_lines), None, 400, {"error": "a single Content-Length header is required"}),
            ("duplicate length", list(signed_lines) + ["Content-Length: 16", "Content-Length: 16"], None, 400, {"error": "a single Content-Length header is required"}),
            ("oversized length", list(signed_lines), 4097, 413, {"error": "the manual backup export exceeds the permitted bound"}),
            ("nondecimal length", list(signed_lines), "7x", 400, {"error": "Content-Length must be a decimal byte count"}),
        ]
        for label, headers, length, expected_status, expected_body in cases:
            with self.subTest(label):
                status, _, payload_body = self.raw_request(
                    "POST", export_path, headers, content_length=length, body=b""
                )
                self.assertEqual((status, json.loads(payload_body)), (expected_status, expected_body))
                self.assertEqual(self.staged_bytes(), 1)
        # With a valid announced length the identical invalid signature now
        # reaches the identity check and answers 401, proving the ordering.
        status, _, payload_body = self.raw_request(
            "POST", export_path, list(signed_lines), content_length=len(body), body=body
        )
        self.assertEqual(status, 401)
        self.assertEqual(self.staged_bytes(), 1)

    def test_upload_declared_bounds_and_header_shapes(self):
        actor = f"Cookie: {self.cookies['operator1']}"
        meta_line = f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg'})}"
        cases = [
            ("oversized announced", [actor, "Content-Type: application/octet-stream", meta_line], MAX_MANUAL_BACKUP_BYTES + 1, b"", (413, {"error": "the manual backup export exceeds the permitted bound"})),
            ("negative length", [actor, "Content-Type: application/octet-stream", meta_line], -1, b"", (400, {"error": "Content-Length must be a decimal byte count"})),
            ("nondecimal length", [actor, "Content-Type: application/octet-stream", meta_line], "abc", b"", (400, {"error": "Content-Length must be a decimal byte count"})),
            ("missing length", [actor, "Content-Type: application/octet-stream", meta_line], None, b"", (400, {"error": "a single Content-Length header is required"})),
            ("wrong content type", [actor, "Content-Type: application/json", meta_line], 4, b"", (415, {"error": "Content-Type must be application/octet-stream"})),
            ("missing metadata", [actor, "Content-Type: application/octet-stream"], 4, b"", (400, {"error": "submission metadata is invalid"})),
            ("duplicate metadata", [actor, "Content-Type: application/octet-stream", meta_line, meta_line], 4, b"", (400, {"error": "submission metadata is invalid"})),
            ("oversized metadata", [actor, "Content-Type: application/octet-stream", f"{METADATA_HEADER}: {'A' * 5000}"], 4, b"", (400, {"error": "submission metadata is invalid"})),
            ("bad metadata encoding", [actor, "Content-Type: application/octet-stream", f"{METADATA_HEADER}: !!!not-base64url!!!"], 4, b"", (400, {"error": "submission metadata is invalid"})),
            ("metadata array", [actor, "Content-Type: application/octet-stream", f"{METADATA_HEADER}: {metadata_b64([])}"], 4, b"", (400, {"error": "submission metadata is invalid"})),
            ("metadata unknown key", [actor, "Content-Type: application/octet-stream", f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg', 'extra': 1})}"], 4, b"", (400, {"error": "submission metadata is invalid"})),
            ("metadata missing filename", [actor, "Content-Type: application/octet-stream", f"{METADATA_HEADER}: {metadata_b64({'note': 'x'})}"], 4, b"", (400, {"error": "submission metadata is invalid"})),
            ("metadata nonstring filename", [actor, "Content-Type: application/octet-stream", f"{METADATA_HEADER}: {metadata_b64({'filename': 7})}"], 4, b"", (400, {"error": "submission metadata is invalid"})),
        ]
        for label, headers, length, body, expected in cases:
            with self.subTest(label):
                status, _, response_body = self.raw_request("POST", self.upload_path(), headers, content_length=length, body=body)
                self.assertEqual((status, json.loads(response_body)), expected)
                self.assertEqual(self.staged_bytes(), 0)
                self.assertEqual(list(self.versions._items), [])

    def test_upload_rejects_transfer_encoding_and_duplicate_lengths(self):
        actor = f"Cookie: {self.cookies['operator1']}"
        meta_line = f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg'})}"
        # The server rejects on the announced headers alone; transmitting the
        # body would risk the Windows RST data-loss the earlier transport
        # regression documented, so these cases announce without sending bytes.
        for label, extra in (
            ("transfer-encoding", ["Transfer-Encoding: chunked"]),
            ("duplicate length", ["Content-Length: 4", "Content-Length: 4"]),
        ):
            with self.subTest(label):
                status, _, raw_body = self.raw_request(
                    "POST", self.upload_path(), [actor, "Content-Type: application/octet-stream", meta_line, *extra], content_length=None, body=b""
                )
                self.assertEqual(status, 400)
                self.assertIn("error", json.loads(raw_body))
                self.assertEqual(self.staged_bytes(), 0)

    def test_upload_metadata_values_validated_at_handoff(self):
        for label, metadata in (
            ("separator in filename", {"filename": "dir/file.cfg"}),
            ("blank filename", {"filename": "   "}),
            ("oversized ticket", {"filename": "x.cfg", "change_ticket": "T" * 129}),
            ("note with control char", {"filename": "x.cfg", "note": "bad\x01note"}),
        ):
            with self.subTest(label):
                status, body, _ = self.upload(CONTENTS, metadata=metadata)
                self.assertEqual(status, 400)
                # Safe rejections: fixed sentence, no staging state and no
                # request metadata echoed back.
                self.assertEqual(list(json.loads(body)), ["error"])
                self.assertEqual(self.staged_bytes(), 0)
                self.assertEqual(list(self.versions._items), [])
        # Valid optional metadata lands in the pending record only.
        status, raw, _ = self.upload(
            CONTENTS, metadata={"filename": "edge.cfg", "change_ticket": "CHG-7", "note": "before\nmigration"}
        )
        self.assertEqual(status, 202, raw)
        version = self.versions.get_submission(json.loads(raw)["job_id"])
        self.assertEqual(version.filename, "edge.cfg")
        self.assertEqual(version.change_ticket, "CHG-7")
        self.assertEqual(version.note, "before\nmigration")
        self.assertEqual(self.staged_bytes(), 1)

    def test_upload_requires_nonblank_note_on_new_submissions(self):
        """S3: the same submission route rejects a missing, null, empty or
        whitespace note with the fixed safe 400 and no side effects."""
        cases = [
            ("missing note", {"filename": "x.cfg"}),
            ("whitespace-only note", {"filename": "x.cfg", "note": "   \n\t "}),
            ("empty note", {"filename": "x.cfg", "note": ""}),
        ]
        for label, metadata in cases:
            with self.subTest(label):
                status, raw, _ = self.upload(CONTENTS, metadata=metadata)
                self.assertEqual((status, json.loads(raw)), (400, {"error": "note is required"}))
                self.assertEqual(self.staged_bytes(), 0)
                self.assertEqual(list(self.versions._items), [])
        # A JSON-null note key reaches the coordinator the same way.
        headers = {METADATA_HEADER: metadata_b64({"filename": "x.cfg", "note": None})}
        headers["Content-Type"] = "application/octet-stream"
        status, raw, _ = self.request_with_headers(
            "POST", self.upload_path(), CONTENTS, actor="operator1", extra_headers=headers
        )
        self.assertEqual((status, json.loads(raw)), (400, {"error": "note is required"}))
        self.assertEqual(self.staged_bytes(), 0)
        self.assertEqual(list(self.versions._items), [])

    def test_incomplete_upload_is_rejected(self):
        headers = [
            f"Cookie: {self.cookies['operator1']}",
            "Content-Type: application/octet-stream",
            f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg'})}",
        ]
        status, _, body = self.raw_request("POST", self.upload_path(), headers, content_length=8, body=b"short")
        self.assertEqual((status, json.loads(body)), (413, {"error": "incomplete request body"}))
        self.assertEqual(self.staged_bytes(), 0)
        self.assertEqual(list(self.versions._items), [])

    def test_upload_read_deadline_is_bounded(self):
        transfer_http = __import__("src.control_plane.manual_backup_transfer_http", fromlist=["x"])
        actor = f"Cookie: {self.cookies['operator1']}"
        meta_line = f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg'})}"
        headers = [actor, "Content-Type: application/octet-stream", meta_line]
        with patch.object(transfer_http, "MANUAL_BACKUP_UPLOAD_TIMEOUT_SECONDS", 0.2):
            status, _, body = self.raw_request(
                "POST", self.upload_path(), headers, content_length=65536, body=b"begin", delay=0.6
            )
        self.assertEqual(
            (status, json.loads(body)),
            (408, {"error": "the manual backup upload exceeded the permitted time window"}),
        )
        self.assertEqual(self.staged_bytes(), 0)
        # A disconnected or failed read must hand its slot back immediately.
        self.assertEqual(self._upload_slots_held(), 0)

    def test_upload_backpressure_is_nonblocking_at_four_in_flight(self):
        for _ in range(4):
            self.assertTrue(self.runtime.acquire_upload_slot())
        self.assertEqual(self._upload_slots_held(), 4)
        headers = [
            f"Cookie: {self.cookies['operator1']}",
            "Content-Type: application/octet-stream",
            f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg'})}",
        ]
        status, _, body = self.raw_request(
            # Announce-only (the accepted T8 transport methodology): the 503
            # is decided before any body byte is read, so transmitting the
            # announced bytes would only risk the Windows RST response-loss
            # the transport regression documented.
            "POST", self.upload_path(), headers, content_length=4, body=b""
        )
        self.assertEqual((status, json.loads(body)), (503, {"error": "manual backup upload capacity is busy"}))
        self.assertEqual(self.staged_bytes(), 0)
        self.runtime.release_upload_slot()
        self.assertEqual(self._upload_slots_held(), 3)
        status, raw, _ = self.upload(b"abcd")
        self.assertEqual(status, 202, raw)
        self.assertEqual(self.staged_bytes(), 1)
        # The accepted upload handed its slot back: only the three still held
        # by this probe remain.
        deadline = time.monotonic() + 2
        while self._upload_slots_held() > 3 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(self._upload_slots_held(), 3)

    def test_reader_rejections_never_consume_upload_slots(self):
        for _ in range(4):
            self.assertTrue(self.runtime.acquire_upload_slot())
        meta_line = f"{METADATA_HEADER}: {metadata_b64({'filename': 'x.cfg'})}"
        octet = "Content-Type: application/octet-stream"
        cases = [
            ("no session", None, self.upload_path(), [octet, meta_line], 1024, (401, {"error": "authentication required"})),
            ("viewer role", "viewer1", self.upload_path(), [octet, meta_line], 1024, (403, {"error": "forbidden"})),
            ("nonmember operator", "operator2", self.upload_path(), [octet, meta_line], 1024, (404, {"error": "manual backup target not found"})),
            ("absent target", "operator1", "/api/v1/manual-backup-targets/absent/submissions", [octet, meta_line], 1024, (404, {"error": "manual backup target not found"})),
            ("bad content type", "operator1", self.upload_path(), [f"Cookie: {self.cookies['operator1']}", "Content-Type: application/json", meta_line], 4, (415, {"error": "Content-Type must be application/octet-stream"})),
            ("missing length", "operator1", self.upload_path(), [f"Cookie: {self.cookies['operator1']}", octet, meta_line], None, (400, {"error": "a single Content-Length header is required"})),
            ("negative length", "operator1", self.upload_path(), [f"Cookie: {self.cookies['operator1']}", octet, meta_line], -5, (400, {"error": "Content-Length must be a decimal byte count"})),
        ]
        for label, actor, path, headers, length, expected in cases:
            with self.subTest(label):
                if actor and not any(line.startswith("Cookie:") for line in headers):
                    headers = [f"Cookie: {self.cookies[actor]}"] + headers
                status, _, body = self.raw_request("POST", path, headers, content_length=length, body=b"")
                # The correct rejection — not the saturation 503 — proves the
                # route never needed a slot; the unchanged semaphore counters
                # prove none was taken or leaked.
                self.assertEqual((status, json.loads(body)), expected)
                self.assertEqual(self._upload_slots_held(), 4)
                self.assertEqual(self.staged_bytes(), 0)
        for _ in range(4):
            self.runtime.release_upload_slot()
        self.assertEqual(self.runtime._upload_slots._value, self.runtime.max_inflight_uploads)

    def test_idle_purge_removes_expired_stage_data(self):
        job_id, claimed = self.upload_and_claim(b"purge-me")
        self.runtime.submissions.staging.ttl_seconds = 0
        time.sleep(0.05)
        self.assertEqual(self.runtime.purge_once(), 1)
        self.assertEqual(self.staged_bytes(), 0)
        status, _, _ = self.signed_worker_request(
            "POST", self.export_path(job_id), json.dumps({"lease_token": claimed["lease_token"]}).encode()
        )
        self.assertEqual(status, 404)

    def test_purge_lane_start_stop_without_side_effects(self):
        purge_runtime = main_module.build_manual_backup_transfer_runtime(
            self.application.control_plane_service,
            targets=self.service,
            versions=InMemoryManualBackupVersionRepository(),
            staging=ManualBackupStaging(ttl_seconds=1),
            purge_interval_seconds=0.05,
        )
        purge_runtime.submissions.staging.register("job-p", self.target.id, WORKER_ID, b"lane")
        purge_runtime.start_purge_lane()
        deadline = time.monotonic() + 5
        while purge_runtime.submissions.staging._staged and time.monotonic() < deadline:
            time.sleep(0.05)
        purge_runtime.stop_purge_lane()
        self.assertFalse(purge_runtime._purge_thread.is_alive())
        self.assertEqual(len(purge_runtime.submissions.staging._staged), 0)
        # Stopping an unwired (never started) runtime is side-effect free.
        fresh = main_module.build_manual_backup_transfer_runtime(
            self.application.control_plane_service,
            targets=self.service,
            versions=InMemoryManualBackupVersionRepository(),
        )
        fresh.stop_purge_lane()
        self.assertIsNone(fresh._purge_thread)

    def test_memory_mode_build_application_constructs_its_own_runtime(self):
        app = main_module.build_application()
        runtime = app.manual_backup_transfer_runtime
        self.assertIsNotNone(runtime)
        # Each application owns its runtime: one coordinator, staging store,
        # upload-slot semaphore and a purge lane that only the server lifecycle
        # starts (SimpleNamespace-style embedded apps get none of these).
        self.assertIsNot(runtime, self.runtime)
        self.assertIsNot(runtime.submissions.staging, self.runtime.submissions.staging)
        self.assertIsInstance(runtime.submissions.staging, ManualBackupStaging)
        self.assertIsNot(runtime.submissions.targets, self.service)
        self.assertIsNone(runtime._purge_thread)
        # Slots are per-application and never shared between instances.
        self.assertTrue(runtime.acquire_upload_slot())
        self.assertTrue(self.runtime.acquire_upload_slot())
        runtime.release_upload_slot()
        self.runtime.release_upload_slot()

    def test_unwired_application_keeps_transfer_routes_closed(self):
        self.application.manual_backup_transfer_runtime = None
        status, raw, _ = self.upload(b"abcd")
        self.assertEqual((status, json.loads(raw)), (404, {"error": "not found"}))

    # --- connection semantics: close is scoped to actual transfer reads -----

    _AUTH_REQUIRED_401_BODY = b'{"error": "authentication required"}'

    @staticmethod
    def _headers_of(head):
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            headers[name.strip().lower()] = value.strip()
        return headers

    def test_unauth_get_exact_bytes_status_and_close(self):
        """Unauthenticated GET/HEAD shared routes keep the exact baseline
        bytes, status and one-request-then-EOF close on their own transport.
        """
        requests = [
            ("legacy list", b"GET /api/v1/targets HTTP/1.0\r\nHost: localhost\r\n\r\n", False),
            ("manual list", b"GET /api/v1/manual-backup-targets HTTP/1.0\r\nHost: localhost\r\n\r\n", False),
            ("manual detail", b"GET /api/v1/manual-backup-targets/absent HTTP/1.0\r\nHost: localhost\r\n\r\n", False),
            ("legacy detail fallthrough", b"GET /api/v1/targets/absent HTTP/1.0\r\nHost: localhost\r\n\r\n", False),
            ("legacy head", b"HEAD /api/v1/targets HTTP/1.0\r\nHost: localhost\r\n\r\n", True),
            ("manual list head", b"HEAD /api/v1/manual-backup-targets HTTP/1.0\r\nHost: localhost\r\n\r\n", True),
        ]
        for label, request, head_only in requests:
            with self.subTest(label):
                sock = self._open_connection()
                try:
                    result = self._exchange(sock, request, head_only=head_only)
                    self.assertIsNotNone(result)
                    head, body = result
                    if label == "legacy detail fallthrough":
                        # The legacy detail path is no route: it always fell
                        # through to the generic GET miss, without auth and
                        # with a different fixed body than the manual detail
                        # (which is auth-first, as committed for T8).
                        self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.0 404 Not Found")
                        self.assertEqual(body, b'{"error": "not found"}')
                        self.assertEqual(int(self._headers_of(head)[b"content-length"]), len(body))
                        continue
                    self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.0 401 Unauthorized")
                    headers = self._headers_of(head)
                    self.assertEqual(headers.get(b"content-type"), b"application/json")
                    self.assertNotIn(b"cache-control", headers)
                    self.assertNotIn(b"set-cookie", headers)
                    expected_body = b"" if head_only else self._AUTH_REQUIRED_401_BODY
                    # HEAD serves the GET representation's Content-Length with
                    # an empty body — exactly the shared baseline behavior.
                    self.assertEqual(int(headers[b"content-length"]), 36)
                    self.assertEqual(body, expected_body)
                    # One request, then EOF: the close semantics belong to the
                    # shared HTTP/1.0 handler, not to the transfer routes.
                    self.assertIsNone(self._exchange(sock, request))
                finally:
                    sock.close()

    def test_manual_unauth_response_bytes_equal_legacy_unauth_bytes(self):
        """Full raw response blocks (Date masked, byte-for-byte) for the two
        manual GET/HEAD paths equal the legacy unauthenticated responses of
        the shared router; the manual detail's auth-first 401 is the committed
        T8 behavior and the legacy detail path never was a route."""
        pairs = [
            (
                b"GET /api/v1/manual-backup-targets HTTP/1.0\r\nHost: localhost\r\n\r\n",
                b"GET /api/v1/targets HTTP/1.0\r\nHost: localhost\r\n\r\n",
                False,
            ),
            (
                b"HEAD /api/v1/manual-backup-targets HTTP/1.0\r\nHost: localhost\r\n\r\n",
                b"HEAD /api/v1/targets HTTP/1.0\r\nHost: localhost\r\n\r\n",
                True,
            ),
        ]

        def fetch(request, head_only=False):
            sock = self._open_connection()
            try:
                head, body = self._exchange(sock, request, head_only=head_only)
                self.assertIsNotNone(head)
            finally:
                sock.close()
            return re.sub(rb"Date: [^\r\n]+", b"Date: <m>", head) + b"\r\n\r\n" + body

        for manual, legacy, head_only in pairs:
            with self.subTest(manual.split(b" ")[1]):
                self.assertEqual(fetch(manual, head_only=head_only), fetch(legacy, head_only=head_only))

    def _announce_upload_request(self, *, target=None, extra):
        path = self.upload_path(target)
        return (
            f"POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n"
            f"Cookie: {self.cookies['operator1']}\r\n{extra}\r\n"
        ).encode()

    def test_manual_route_rejections_answer_exact_bodies_without_close_header(self):
        """Rejections beyond the actual transfer reads keep the default
        connection semantics: exact status/body and no forced-close marker in
        the response (this server ends every connection EOF-style, shared
        with all routes, so no header or extra bytes may appear)."""
        meta = f"X-Manual-Backup-Metadata: {metadata_b64({'filename': 'x.cfg'})}\r\n"
        cases = [
            (
                "uniform 404 miss (announce-only)",
                self._announce_upload_request(target="absent", extra=f"Content-Type: application/octet-stream\r\n{meta}Content-Length: 1024\r\n"),
                b"HTTP/1.0 404 Not Found",
                {"error": "manual backup target not found"},
            ),
            (
                "wrong content type (announce-only)",
                self._announce_upload_request(extra="Content-Type: application/json\r\n" + meta + "Content-Length: 16\r\n"),
                b"HTTP/1.0 415 Unsupported Media Type",
                {"error": "Content-Type must be application/octet-stream"},
            ),
            (
                "invalid metadata (announce-only)",
                self._announce_upload_request(extra="Content-Type: application/octet-stream\r\n" + f"{METADATA_HEADER}: not-canonical\r\n" + "Content-Length: 16\r\n"),
                b"HTTP/1.0 400 Bad Request",
                {"error": "submission metadata is invalid"},
            ),
            (
                "oversized announce",
                self._announce_upload_request(extra="Content-Type: application/octet-stream\r\n" + meta + f"Content-Length: {MAX_MANUAL_BACKUP_BYTES + 1}\r\n"),
                b"HTTP/1.0 413 Request Entity Too Large",
                {"error": "the manual backup export exceeds the permitted bound"},
            ),
        ]
        for label, request, expected_head, expected_body in cases:
            with self.subTest(label):
                sock = self._open_connection()
                try:
                    result = self._exchange(sock, request)
                    self.assertIsNotNone(result, label)
                    head, body = result
                    self.assertEqual(head.split(b"\r\n")[0], expected_head, label)
                    self.assertEqual(json.loads(body), expected_body, label)
                    self.assertNotIn(b"connection:", head.lower(), label)
                finally:
                    sock.close()

    def test_upload_success_keeps_default_connection_semantics(self):
        body = b"abcd"
        request = (
            f"POST {self.upload_path()} HTTP/1.1\r\nHost: localhost\r\n"
            f"Connection: keep-alive\r\nCookie: {self.cookies['operator1']}\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"{METADATA_HEADER}: {metadata_b64({'filename': 'conn.cfg', 'note': 'connectivity snapshot'})}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        sock = self._open_connection()
        try:
            head, response_body = self._exchange(sock, request)
            self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.0 202 Accepted")
            payload = json.loads(response_body)
            self.assertEqual(list(payload), ["job_id"])
            self.assertNotIn(b"connection:", head.lower())
            # The announced body was consumed whole and the slot handed back.
            deadline = time.monotonic() + 2
            while self._upload_slots_held() and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(self._upload_slots_held(), 0)
        finally:
            sock.close()

    def test_framing_unknown_rejections_close_the_connection(self):
        """Transfer-Encoding and unusable Content-Length headers are the only
        pre-read rejections that force the connection closed; their responses
        stay exact and generic."""
        meta = f"X-Manual-Backup-Metadata: {metadata_b64({'filename': 'x.cfg'})}\r\n"
        cases = [
            ("transfer-encoding", self._announce_upload_request(extra="Content-Type: application/octet-stream\r\n" + meta + "Content-Length: 16\r\nTransfer-Encoding: chunked\r\n")),
            ("duplicate lengths", self._announce_upload_request(extra="Content-Type: application/octet-stream\r\n" + meta + "Content-Length: 16\r\nContent-Length: 16\r\n")),
            ("nondecimal length", self._announce_upload_request(extra="Content-Type: application/octet-stream\r\n" + meta + "Content-Length: 4x\r\n")),
            ("hex length", self._announce_upload_request(extra="Content-Type: application/octet-stream\r\n" + meta + "Content-Length: 0x10\r\n")),
            ("plus-signed length", self._announce_upload_request(extra="Content-Type: application/octet-stream\r\n" + meta + "Content-Length: +5\r\n")),
        ]
        for label, request in cases:
            with self.subTest(label):
                sock = self._open_connection()
                try:
                    head, body = self._exchange(sock, request)
                    self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.0 400 Bad Request")
                    json.loads(body)
                    self.assertEqual(self.staged_bytes(), 0, label)
                    # The framing was untrustworthy: this connection ends
                    # without any second response.
                    self.assertIsNone(self._exchange(sock, request))
                finally:
                    sock.close()

    def test_single_round_trip_per_connection_closed_after_response(self):
        """Exactly one valid HTTP round trip per connection: after any terminal
        manual-transfer response (202 accepted, 200 export) the connection is
        closed and can serve no second request."""
        # A 202 submission is followed by a closed connection.
        body = b"abcd"
        upload_request = (
            f"POST {self.upload_path()} HTTP/1.1\r\nHost: localhost\r\n"
            f"Cookie: {self.cookies['operator1']}\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"{METADATA_HEADER}: {metadata_b64({'filename': 'rt.cfg', 'note': 'round trip snapshot'})}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        get_keep = b"GET /api/v1/targets HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
        sock = self._open_connection()
        try:
            head, response_body = self._exchange(sock, upload_request)
            self.assertIsNotNone(head)
            self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.0 202 Accepted")
            job_id = json.loads(response_body)["job_id"]
            self.assertIsNone(self._exchange(sock, get_keep))
        finally:
            sock.close()
        # A 200 export is followed by a closed connection.
        # The unclaimed job from the first round trip occupies the durable
        # fetch; consume it so the second upload can be claimed.
        self.claim()
        job_id2, claimed = self.upload_and_claim()
        lease_body = json.dumps({"lease_token": claimed["lease_token"]}).encode()
        path = self.export_path(job_id2)
        ts, nonce = str(int(time.time())), f"nonce-{uuid.uuid4().hex}"
        signature = sign_request(
            digest_secret(WORKER_SECRET), "POST", path, lease_body, ts, nonce, WORKER_ID, "1"
        )
        export_request = (
            f"POST {path} HTTP/1.1\r\nHost: localhost\r\n"
            f"X-Worker-ID: {WORKER_ID}\r\nX-Worker-Credential-Version: 1\r\n"
            f"X-Worker-Timestamp: {ts}\r\nX-Worker-Nonce: {nonce}\r\n"
            f"X-Worker-Signature: {signature}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(lease_body)}\r\n\r\n"
        ).encode() + lease_body
        sock = self._open_connection()
        try:
            head, response_body = self._exchange(sock, export_request)
            self.assertIsNotNone(head)
            self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.0 200 OK")
            self.assertEqual(response_body, CONTENTS)
            self.assertIsNone(self._exchange(sock, get_keep))
        finally:
            sock.close()
        # The first job's staged data stays untouched by both round trips.
        self.assertEqual(self.staged_bytes(), 2)

    def test_legacy_post_paths_stay_generic_and_no_prefix_shadowing(self):
        """Only the exact manual submission shape is intercepted; every legacy
        POST path (targets, targets/{id}, prefix-sharing variants and any
        shallower or deeper path) keeps the generic dispatcher's exact
        baseline status/body, with zero manual side effects."""
        valid = b'{"name": "x"}'
        malformed = b"not-json"
        json_headers = {"Content-Type": "application/json"}
        cases = [
            ("legacy targets valid operator", "/api/v1/targets", valid, "operator1", json_headers, 403, {"error": "forbidden"}),
            ("legacy targets malformed operator", "/api/v1/targets", malformed, "operator1", json_headers, 413, {"error": "request body is invalid or exceeds the permitted bound"}),
            ("legacy targets missing session", "/api/v1/targets", valid, None, json_headers, 401, {"error": "authentication required"}),
            ("legacy targets/{id} valid operator", "/api/v1/targets/tg-123", valid, "operator1", json_headers, 404, {"error": "not found"}),
            ("legacy targets/{id} malformed operator", "/api/v1/targets/tg-123", malformed, "operator1", json_headers, 413, {"error": "request body is invalid or exceeds the permitted bound"}),
            ("legacy targets/{id}/submissions operator", "/api/v1/targets/tg-123/submissions", valid, "operator1", json_headers, 404, {"error": "not found"}),
            ("prefix-sharing target list", "/api/v1/manual-backup-targets-other", valid, "operator1", json_headers, 404, {"error": "not found"}),
            ("id-variant with submissions suffix", "/api/v1/manual-backup-targets123/submissions", valid, "operator1", json_headers, 404, {"error": "not found"}),
            ("manual id invalid body", "/api/v1/manual-backup-targets/tg-123", malformed, "operator1", json_headers, 413, {"error": "request body is invalid or exceeds the permitted bound"}),
            ("manual submissions malformed body", "/api/v1/manual-backup-targets/tg-123/submissions", malformed, "operator1", {"Content-Type": "application/json", "Content-Length": str(len(malformed))}, 404, {"error": "manual backup target not found"}),
            ("manual submissions extra depth", "/api/v1/manual-backup-targets/tg-123/submissions/extra", valid, "operator1", json_headers, 404, {"error": "not found"}),
        ]
        for label, path, body, actor, headers, expected_status, expected_body in cases:
            with self.subTest(label):
                status, raw, _ = self.request_with_headers("POST", path, body, actor=actor, extra_headers=headers)
                self.assertEqual(status, expected_status, label)
                self.assertEqual(json.loads(raw), expected_body, label)
        # The interception is exact: no legacy or shadowed path ever consumed
        # announced bytes for staging, registered metadata or a slot.
        self.assertEqual(self.staged_bytes(), 0)
        self.assertEqual(list(self.versions._items), [])
        self.assertEqual(self._upload_slots_held(), 0)

    def test_manual_transfer_error_bodies_are_stable(self):
        job_id, claimed = self.upload_and_claim()
        body = json.dumps({"lease_token": claimed["lease_token"]}).encode()
        # The transport identity failure keeps the exact shared signed-worker
        # shape with its fixed code (never an input echo).
        status, raw, _ = self.signed_worker_request("POST", self.export_path(job_id), body, signature="bad")
        self.assertEqual(status, 401)
        identity = json.loads(raw)
        self.assertEqual(sorted(identity), ["code", "error"])
        self.assertEqual(identity["code"], "worker_auth_failed")
        # The uniform post-identity miss carries its single fixed body.
        status, raw, _ = self.signed_worker_request("POST", self.export_path("missing-job"), body)
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(raw), {"error": "manual backup export not available"})
        # The submission uniform miss and the accepted submission bodies.
        status, raw, _ = self.upload(b"x", target="absent")
        self.assertEqual((status, json.loads(raw)), (404, {"error": "manual backup target not found"}))
        status, raw, _ = self.upload(b"x")
        self.assertEqual(status, 202, raw)
        self.assertEqual(list(json.loads(raw)), ["job_id"])

    def test_legacy_routes_unchanged(self):
        status, raw, _ = self.request_with_headers("GET", "/api/v1/manual-backup-targets", actor="admin1")
        self.assertEqual(status, 200)
        items = json.loads(raw)["items"]
        self.assertEqual([item["name"] for item in items], ["edge-router", "other-router"])
        status, _, _ = self.request_with_headers("GET", "/healthz")
        self.assertEqual(status, 200)
        # The shared POST dispatch is untouched: it parses its own JSON body.
        status, raw, _ = self.request_with_headers(
            "POST", "/api/v1/manual-backup-targets", json.dumps({"name": "x"}).encode(),
            actor="admin1", extra_headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(raw))
        # Wrong-shaped transfer paths fall through to the generic dispatcher.
        status, raw, _ = self.signed_worker_request(
            "POST", f"/api/v1/workers/{WORKER_ID}/manual-backup-submissions", b"{}"
        )
        self.assertEqual(status, 404)
        status, _, _ = self.request_with_headers(
            "GET", self.export_path("any"), body=None, actor="admin1"
        )
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
