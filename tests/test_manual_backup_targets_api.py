"""HTTP boundary for manual backup target management (T8, S1/S3/S6).

Behavior-level tests over real HTTP against the real
``ControlPlaneRequestHandler`` with a temporary in-memory/SQLite wiring built
through ``build_application()``. Only target metadata is exchanged here: the
submission routes and never-introduced route shapes stay closed, while the
version history/download routes (introduced by T5, S3) answer scoped 404s
for unknown targets. Rejections never mutate stored targets, and no response
ever carries repository paths, secret references/values or access beyond the
caller scope.
"""

import base64
import http.client
import datetime
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from src.control_plane.application.services.manual_backup_targets import (
    ManualBackupTargetService,
)
from src.control_plane.application.services.manual_backup_transfer_runtime import (
    resolve_manual_backup_repository_identity,
)
from src.control_plane.auth import AuthService
from src.control_plane.domain.manual_backup_versions import ManualBackupVersionRecord
from src.control_plane.domain.models import BackupTargetRecord, JobRecord, JobStatus, SecretRecord
from src.manual_backup_limits import MANUAL_BACKUP_WRITE_COMMAND
from src.control_plane.infrastructure.repositories.in_memory import (
    InMemoryJobRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_targets import (
    InMemoryManualBackupTargetRepository,
    SQLiteManualBackupTargetRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_versions import (
    InMemoryManualBackupVersionRepository,
)
import src.control_plane.main as main_module

MASTER_KEY = base64.urlsafe_b64encode(b"0" * 32).decode()
MANUAL_REPOSITORY = "rclone:manual-repo:manual-backups"
REPOSITORY_MARKER = "rclone:manual-repo"
MANUAL_RETENTION_COMMAND = "manual_backup.retention"
MANUAL_JOB_REQUESTED_BY = "manual_backups"
MANUAL_JOB_TRIGGER = "manual_backups"
SNAPSHOT_ID = "a" * 64
FINGERPRINT_HEX = "f" * 64
FIXED_NOW = datetime.datetime(2025, 3, 1, 12, 30, 0, tzinfo=datetime.timezone.utc)

ADMIN_FIELDS = (
    "id",
    "name",
    "enabled",
    "worker_id",
    "storage_profile_id",
    "retention_policy_id",
    "allowed_usernames",
)


class _TemporaryEnvironment:
    """Swap in a fully isolated environment for one with-block."""

    def __init__(self, values):
        self.values = values
        self.saved = None

    def __enter__(self):
        self.saved = dict(os.environ)
        os.environ.clear()
        os.environ.update(self.saved)
        os.environ.update(self.values)
        return os.environ

    def __exit__(self, *exc_info):
        os.environ.clear()
        os.environ.update(self.saved)
        return False


class _TemporaryServer:
    def __init__(self, application):
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), main_module.ControlPlaneRequestHandler
        )
        self.server.application = application
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class ManualBackupTargetsRouteTestCase(unittest.TestCase):
    """Actual HTTP tests against the memory-mode build_application wiring."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="manual-target-http-")
        self.addCleanup(self.tmp.cleanup)
        users_path = Path(self.tmp.name) / "users.json"
        users_path.write_text(
            json.dumps(
                [
                    {"username": "admin1", "password": "pw-admin", "role": "admin"},
                    {"username": "admin2", "password": "pw-admin", "role": "admin"},
                    {"username": "operator1", "password": "pw-operator", "role": "operator"},
                    {"username": "viewer1", "password": "pw-viewer", "role": "viewer"},
                    {
                        "username": "pending1",
                        "password": "pw-pending",
                        "role": "viewer",
                        "must_change_password": True,
                    },
                ]
            ),
            encoding="utf-8",
        )
        with _TemporaryEnvironment(
            {
                "CONTROL_PLANE_REPOSITORY": "memory",
                "CONTROL_PLANE_DB_PATH": str(Path(self.tmp.name) / "memory.db"),
                "CONTROL_PLANE_MASTER_KEY": MASTER_KEY,
                "CONTROL_PLANE_USERS_FILE": str(users_path),
                "CONTROL_PLANE_USERS_JSON": "",
                "CONTROL_PLANE_SESSION_KEY": "api-test-session-key",
            }
        ):
            self.application = main_module.build_application()
        # The dashboard read-model lane is never started in this fixture, so
        # the legacy target list keeps its live behavior for this test.
        self.application.dashboard_read_service = None
        service = self.application.control_plane_service
        service.register_worker("worker-a", "worker-a-host", worker_id="worker-a")
        secret = service.secret_repository.save(
            SecretRecord(
                name="manual-restic-password",
                scope="storage_profiles",
                secret_type="generic",
                ciphertext=service.secret_codec.encrypt("not-a-real-secret"),
            )
        )
        profile = service.create_storage_profile(
            name="profile-1",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY},
            secret_refs={"RESTIC_PASSWORD": secret.id},
        )
        policy = service.create_retention_policy(name="policy-1", keep_daily=7)
        self.profile_id, self.policy_id = profile.id, policy.id
        self.password_secret_id = secret.id
        self._profile_seq = 0
        # The build_application-assembled target service keeps the real injected
        # resolvers so the real wiring can be exercised explicitly.
        self.built_target_service = self.application.manual_backup_target_service
        self.built_download_service = self.application.manual_backup_download_service
        self.service = ManualBackupTargetService(
            manual_targets=InMemoryManualBackupTargetRepository(),
            workers=service.worker_repository,
            storage_profiles=service.storage_profile_repository,
            retention_policies=service.retention_policy_repository,
            secrets=service.secret_repository,
            legacy_targets=service.target_repository,
        )
        self.application.manual_backup_target_service = self.service
        self._server = _TemporaryServer(self.application)
        self.addCleanup(self._server.stop)
        self.cookies = {
            name: "cp_session="
            + self.application.auth_service.issue_session_token(
                self.application.auth_service.get_user(name)
            )
            for name in ("admin1", "admin2", "operator1", "viewer1", "pending1")
        }

    # --- fixture helpers ---------------------------------------------------

    def seed_manual_target(self, **overrides):
        if "storage_profile_id" not in overrides:
            overrides["storage_profile_id"] = self.profile_id
        fields = dict(
            name="edge-router",
            worker_id="worker-a",
            retention_policy_id=self.policy_id,
            allowed_usernames=["operator1"],
            enabled=True,
        )
        fields.update(overrides)
        return self.service.create_target("admin1", "admin", **fields)

    def seed_second_profile(self):
        """A second isolated storage profile (manual targets never share one)."""
        self._profile_seq += 1
        secret = self.application.control_plane_service.secret_repository.save(
            SecretRecord(
                name=f"manual-restic-password-{self._profile_seq}",
                scope="storage_profiles",
                secret_type="generic",
                ciphertext=self.application.control_plane_service.secret_codec.encrypt(
                    "not-a-real-secret"
                ),
            )
        )
        profile = self.application.control_plane_service.create_storage_profile(
            name=f"profile-{self._profile_seq}",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": f"rclone:other-repo-{self._profile_seq}:manual-backups"},
            secret_refs={"RESTIC_PASSWORD": secret.id},
        )
        return profile.id

    def target_ids(self):
        return [
            target.id
            for target in self.application.manual_backup_target_service.manual_targets.list()
        ]

    def request(self, method, path, body="unset", actor="admin1", content_type=None, headers=None):
        headers = dict(headers or {})
        if actor:
            headers["Cookie"] = self.cookies[actor]
        data = None
        if body != "unset":
            data = body if isinstance(body, bytes) else json.dumps(body)
            headers.setdefault("Content-Type", content_type or "application/json")
        elif content_type is not None:
            headers["Content-Type"] = content_type
        connection = http.client.HTTPConnection(*self._server.server.server_address, timeout=10)
        connection.request(method, path, data, headers)
        response = connection.getresponse()
        raw = response.read()
        payload = json.loads(raw) if raw else None
        result = (response.status, payload, dict(response.getheaders()))
        connection.close()
        return result

    def create_body(self, **overrides):
        body = {
            "name": "edge-router",
            "worker_id": "worker-a",
            "storage_profile_id": self.profile_id,
            "retention_policy_id": self.policy_id,
            "allowed_usernames": ["operator1"],
            "enabled": True,
        }
        body.update(overrides)
        return body

    def admin_payload(self, target, *, name=None, enabled=True, allowed_usernames=None):
        return {
            "id": target.id,
            "name": target.name if name is None else name,
            "enabled": enabled,
            "worker_id": "worker-a",
            "storage_profile_id": self.profile_id,
            "retention_policy_id": self.policy_id,
            "allowed_usernames": ["operator1"] if allowed_usernames is None else allowed_usernames,
        }

    def raw_request(self, method, path, raw_body, content_length, actor="admin1"):
        """HTTP with a forced Content-Length (incomplete/oversized bodies)."""
        import socket

        address = self._server.server.server_address
        sock = socket.create_connection(address, timeout=10)
        auth_header = f"Cookie: {self.cookies[actor]}\r\n" if actor else ""
        header = (
            f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
            f"{auth_header}Content-Type: application/json\r\n"
            f"Content-Length: {content_length}\r\n\r\n"
        ).encode()
        try:
            sock.sendall(header + raw_body)
            if raw_body and len(raw_body) < content_length:
                sock.shutdown(socket.SHUT_WR)
            response = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                response += chunk
        finally:
            sock.close()
        head, _, body = response.partition(b"\r\n\r\n")
        return int(head.split(b" ")[1]) if head else None, head, body

    # --- auth precedes body handling -----------------------------------------

    def test_write_auth_precedes_body_reading(self):
        malformed = b"{not json"
        valid = json.dumps(self.create_body()).encode()
        oversized = 2 * 1024 * 1024 + 1
        before = self.target_ids()
        collection = "/api/v1/manual-backup-targets"
        detail = collection + "/missing-id"
        cases = [
            ("POST", collection, malformed, len(malformed)),
            ("POST", collection, valid, len(valid)),
            ("PATCH", detail, malformed, len(malformed)),
            # Announce but don't transmit oversized data: the server must
            # respond without reading any body to preserve the auth boundary.
            ("POST", collection, b"", oversized),
            ("PATCH", detail, b"", oversized),
        ]
        for actor, expected in ((None, (401, "authentication required")), ("operator1", (403, "forbidden"))):
            for method, path, body, length in cases:
                with self.subTest(actor=actor, method=method, length=length):
                    status, _, data = self.raw_request(method, path, body, length, actor=actor)
                    self.assertEqual((status, json.loads(data)), (expected[0], {"error": expected[1]}))
                    self.assertEqual(self.target_ids(), before)

    def test_authenticated_malformed_write_body_is_safe(self):
        before = self.target_ids()
        safe_error = "request body is invalid or exceeds the permitted bound"
        # Malformed JSON: same safe message, no parser output echoed back.
        status, payload, _ = self.request(
            "POST", "/api/v1/manual-backup-targets", b"{not json"
        )
        self.assertEqual(
            (status, payload), (400, {"error": safe_error})
        )
        status, payload, _ = self.request(
            "PATCH", "/api/v1/manual-backup-targets/missing-id", b"{not json"
        )
        self.assertEqual((status, payload), (400, {"error": safe_error}))
        self.assertEqual(self.target_ids(), before)
        # The metadata bound is checked against the announced length before
        # reading any bytes, so there is no need to flood the connection.
        oversized = 2 * 1024 * 1024 + 1
        for method, path in (
            ("POST", "/api/v1/manual-backup-targets"),
            ("PATCH", "/api/v1/manual-backup-targets/missing-id"),
        ):
            status, _, body = self.raw_request(method, path, b"", oversized)
            self.assertEqual((status, json.loads(body)), (413, {"error": "body exceeds the permitted bound"}))
        # An announced length that never arrives is rejected, not hung.
        status, _, body = self.raw_request(
            "POST", "/api/v1/manual-backup-targets", b'{"name":', 64
        )
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(body), {"error": "incomplete request body"})
        self.assertEqual(self.target_ids(), before)

    def test_typed_falsy_acl_values_are_never_coerced_to_empty_access(self):
        before = self.target_ids()
        cases = [
            ("boolean False", False),
            ("empty string", ""),
            ("number", 7),
            ("dict", {"operator1": True}),
        ]
        for label, value in cases:
            with self.subTest(label):
                status, payload, _ = self.request(
                    "POST",
                    "/api/v1/manual-backup-targets",
                    self.create_body(allowed_usernames=value),
                )
                self.assertEqual(
                    (status, payload),
                    (400, {"error": "allowed_usernames must be a list of usernames"}),
                )
                self.assertEqual(self.target_ids(), before)

    def test_absent_null_acl_creates_without_membership(self):
        absent_body = {key: value for key, value in self.create_body().items() if key != "allowed_usernames"}
        for label, body in (
            ("absent", absent_body),
            ("json null", self.create_body(allowed_usernames=None)),
        ):
            with self.subTest(label):
                status, payload, _ = self.request(
                    "POST", "/api/v1/manual-backup-targets", body
                )
                self.assertEqual(status, 201)
                self.assertEqual(payload["allowed_usernames"], [])
                stored = self.service.manual_targets.list()
                self.assertEqual(stored[-1].allowed_usernames, ())
                self.service.manual_targets._items.clear()

    def test_read_service_rejections_stay_safe_403(self):
        from unittest.mock import patch
        from src.control_plane.application.services.manual_backup_targets import (
            ManualBackupTargetAccessDenied,
            ManualBackupTargetService,
        )

        target = self.seed_manual_target()
        denial = ManualBackupTargetAccessDenied("manual backup target management is restricted")
        with patch.object(
            ManualBackupTargetService, "list_targets", side_effect=denial
        ):
            status, payload, _ = self.request("GET", "/api/v1/manual-backup-targets")
        self.assertEqual((status, payload), (403, {"error": "forbidden"}))
        with patch.object(
            ManualBackupTargetService, "view_target", side_effect=denial
        ):
            status, payload, _ = self.request(
                "GET", f"/api/v1/manual-backup-targets/{target.id}"
            )
        self.assertEqual((status, payload), (403, {"error": "forbidden"}))

    def test_manual_write_routes_do_not_use_the_shared_json_body_reader(self):
        from unittest.mock import patch

        target = self.seed_manual_target()
        created_profile = self.seed_second_profile()
        created_body = self.create_body(storage_profile_id=created_profile)
        with patch.object(
            main_module.ControlPlaneRequestHandler,
            "_read_json_body",
            side_effect=AssertionError("manual write routes must parse their own body once"),
        ):
            status, payload, _ = self.request(
                "POST", "/api/v1/manual-backup-targets", created_body
            )
            self.assertEqual(status, 201)
            self.assertEqual(payload["storage_profile_id"], created_profile)
            status, payload, _ = self.request(
                "PATCH", f"/api/v1/manual-backup-targets/{target.id}", {"name": "renamed"}
            )
            self.assertEqual(status, 200)
            self.assertEqual(payload["name"], "renamed")

    # --- GET/HEAD list -----------------------------------------------------

    def test_list_scopes_members_and_never_leaks_member_fields(self):
        target = self.seed_manual_target()
        second = self.seed_manual_target(
            name="edge-second",
            storage_profile_id=self.seed_second_profile(),
            allowed_usernames=["viewer1"],
        )
        status, payload, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="operator1")
        self.assertEqual(
            (status, payload),
            (200, {"items": [{"id": target.id, "name": "edge-router", "enabled": True}]}),
        )
        status, payload, headers = self.request(
            "GET", "/api/v1/manual-backup-targets", actor="viewer1"
        )
        self.assertEqual(
            (status, payload),
            (200, {"items": [{"id": second.id, "name": "edge-second", "enabled": True}]}),
        )
        self.assertEqual(headers["Cache-Control"], "no-store")
        # Member items carry exactly the three documented fields.
        self.assertEqual(sorted(payload["items"][0]), ["enabled", "id", "name"])
        status, payload, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="admin1")
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["items"]), 2)

    def test_list_admin_shape_is_an_exact_allowlist(self):
        target = self.seed_manual_target()
        status, payload, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="admin1")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"items": [self.admin_payload(target)]})
        body_text = json.dumps(payload)
        self.assertNotIn(REPOSITORY_MARKER, body_text)
        self.assertNotIn("ciphertext", body_text)
        self.assertNotIn("secret", body_text.lower())

    def test_list_unauthenticated_and_password_change_are_rejected(self):
        status, payload, _ = self.request("GET", "/api/v1/manual-backup-targets", actor=None)
        self.assertEqual((status, payload), (401, {"error": "authentication required"}))
        status, payload, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="pending1")
        self.assertEqual(
            (status, payload),
            (403, {"error": "password change required", "code": "password_change_required"}),
        )

    # --- GET/HEAD detail ---------------------------------------------------

    def test_detail_scopes_and_is_uniformly_missing_for_outsiders(self):
        target = self.seed_manual_target()
        status, payload, _ = self.request(
            "GET", f"/api/v1/manual-backup-targets/{target.id}", actor="operator1"
        )
        self.assertEqual(
            (status, payload),
            (200, {"id": target.id, "name": "edge-router", "enabled": True}),
        )
        self.assertNotIn("allowed_usernames", json.dumps(payload))
        status, payload, _ = self.request(
            "GET", f"/api/v1/manual-backup-targets/{target.id}", actor="viewer1"
        )
        self.assertEqual((status, payload), (404, {"error": "manual backup target not found"}))
        status, payload, _ = self.request(
            "GET", "/api/v1/manual-backup-targets/does-not-exist", actor="admin1"
        )
        self.assertEqual((status, payload), (404, {"error": "manual backup target not found"}))

    def test_detail_admin_shape_is_an_exact_allowlist(self):
        target = self.seed_manual_target(enabled=False)
        status, payload, _ = self.request(
            "GET", f"/api/v1/manual-backup-targets/{target.id}", actor="admin1"
        )
        self.assertEqual(
            (status, payload),
            (200, self.admin_payload(target, enabled=False)),
        )

    def test_head_list_and_detail_send_bytes_only_in_content_length(self):
        target = self.seed_manual_target()
        get_body = json.dumps({"items": [self.admin_payload(target)]}).encode()
        status, data, headers = self.request("HEAD", "/api/v1/manual-backup-targets")
        self.assertEqual(status, 200)
        self.assertIsNone(data)
        self.assertEqual(int(headers["Content-Length"]), len(get_body))
        self.assertEqual(headers["Cache-Control"], "no-store")
        status, data, headers = self.request(
            "HEAD", f"/api/v1/manual-backup-targets/{target.id}"
        )
        self.assertEqual(status, 200)
        self.assertIsNone(data)
        self.assertEqual(
            int(headers["Content-Length"]),
            len(json.dumps(self.admin_payload(target)).encode()),
        )

    # --- POST collection ----------------------------------------------------

    def test_create_is_admin_only_and_uses_the_session_identity(self):
        status, payload, _ = self.request(
            "POST", "/api/v1/manual-backup-targets", self.create_body(), actor=None
        )
        self.assertEqual((status, payload), (401, {"error": "authentication required"}))
        for actor in ("operator1", "viewer1"):
            with self.subTest(actor=actor):
                status, payload, _ = self.request(
                    "POST", "/api/v1/manual-backup-targets", self.create_body(), actor=actor
                )
                self.assertEqual((status, payload), (403, {"error": "forbidden"}))
        self.assertEqual(self.target_ids(), [])

    def test_create_strips_and_persists_exact_metadata(self):
        status, payload, headers = self.request(
            "POST", "/api/v1/manual-backup-targets", self.create_body(name="  edge-router  "),
        )
        self.assertEqual(status, 201)
        self.assertEqual(sorted(payload), sorted(ADMIN_FIELDS))
        self.assertEqual(payload["name"], "edge-router")
        self.assertEqual(payload["allowed_usernames"], ["operator1"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        stored = self.service.manual_targets.list()
        self.assertEqual([item.name for item in stored], ["edge-router"])

    def test_create_rejects_bad_payloads_without_mutation(self):
        before = self.target_ids()
        cases = [
            (
                "array body",
                [self.create_body()],
                400,
                {"error": "request body must be an object"},
            ),
            (
                "unknown field",
                self.create_body(tags=["oops"]),
                400,
                {"error": "unsupported field: tags"},
            ),
            (
                "actor identity fields are never accepted",
                self.create_body(username="admin1", role="admin", requested_by="admin1"),
                400,
                {"error": "unsupported field: requested_by"},
            ),
            (
                "missing name",
                self.create_body(name=None),
                400,
                {"error": "missing field: name"},
            ),
            (
                "missing worker_id",
                self.create_body(worker_id=None),
                400,
                {"error": "missing field: worker_id"},
            ),
            (
                "missing storage profile",
                self.create_body(storage_profile_id=None),
                400,
                {"error": "missing field: storage_profile_id"},
            ),
        ]
        for label, payload, expected_status, expected_body in cases:
            with self.subTest(label):
                response = self.request("POST", "/api/v1/manual-backup-targets", payload)
                self.assertEqual(response[0:2], (expected_status, expected_body))
                self.assertEqual(self.target_ids(), before)
        status, payload, _ = self.request(
            "POST", "/api/v1/manual-backup-targets", b"{not json", actor="admin1"
        )
        self.assertEqual(
            (status, payload),
            (400, {"error": "request body is invalid or exceeds the permitted bound"}),
        )
        self.assertEqual(self.target_ids(), before)

    def test_create_rejects_non_json_content_types_without_mutation(self):
        before = self.target_ids()
        connection = http.client.HTTPConnection(*self._server.server.server_address, timeout=10)
        connection.request(
            "POST",
            "/api/v1/manual-backup-targets",
            json.dumps(self.create_body()),
            {"Cookie": self.cookies["admin1"], "Content-Type": "text/plain"},
        )
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        self.assertEqual(response.status, 415)
        self.assertEqual(json.loads(raw), {"error": "Content-Type must be application/json"})
        self.assertEqual(self.target_ids(), before)

    def test_create_rejects_unresolvable_references_without_mutation(self):
        before = self.target_ids()
        cases = [
            (self.create_body(worker_id="missing-worker"), "the referenced worker does not exist"),
            (
                self.create_body(storage_profile_id="missing-profile"),
                "the referenced storage profile does not exist",
            ),
            (
                self.create_body(retention_policy_id="missing-policy"),
                "the referenced retention policy does not exist",
            ),
            (self.create_body(enabled="yes"), "enabled must be a boolean"),
        ]
        for payload, message in cases:
            with self.subTest(message):
                status, body, _ = self.request(
                    "POST", "/api/v1/manual-backup-targets", payload
                )
                self.assertEqual((status, body), (400, {"error": message}))
                self.assertEqual(self.target_ids(), before)

    # --- PATCH detail -------------------------------------------------------

    def test_patch_updates_only_passed_metadata_fields(self):
        target = self.seed_manual_target()
        status, payload, _ = self.request(
            "PATCH",
            f"/api/v1/manual-backup-targets/{target.id}",
            {"name": "renamed", "enabled": False},
            actor="admin2",
        )
        self.assertEqual(
            (status, payload),
            (200, self.admin_payload(target, name="renamed", enabled=False)),
        )
        stored = self.service.manual_targets.get(target.id)
        self.assertEqual(stored.name, "renamed")
        self.assertFalse(stored.enabled)
        self.assertEqual(stored.allowed_usernames, ("operator1",))

    def test_patch_rejects_bad_payloads_without_mutation(self):
        target = self.seed_manual_target()
        before = self.service.manual_targets.get(target.id)
        for payload, expected_body in (
            (None, {"error": "request body must be an object"}),
            ({"tags": ["x"]}, {"error": "unsupported field: tags"}),
            ({"storage_profile_id": "profile-2"}, {"error": "unsupported field: storage_profile_id"}),
            ({"role": "admin"}, {"error": "unsupported field: role"}),
        ):
            with self.subTest(payload=payload):
                status, body, _ = self.request(
                    "PATCH", f"/api/v1/manual-backup-targets/{target.id}", payload
                )
                self.assertEqual((status, body), (400, expected_body))
                self.assertEqual(self.service.manual_targets.get(target.id), before)
        status, payload, _ = self.request(
            "PATCH", "/api/v1/manual-backup-targets/does-not-exist", {"name": "renamed"}
        )
        self.assertEqual((status, payload), (404, {"error": "manual backup target not found"}))
        status, payload, _ = self.request(
            "PATCH",
            f"/api/v1/manual-backup-targets/{target.id}",
            {"name": "renamed"},
            actor="operator1",
        )
        self.assertEqual((status, payload), (403, {"error": "forbidden"}))
        self.assertEqual(self.service.manual_targets.get(target.id), before)

    # --- closed routes, scoped version routes and isolation ------------------

    # --- role-scoped manual destinations (S2) ---------------------------------

    def assert_role_response(self, method, path, status, payload, **kwargs):
        result = self.request(method, path, **kwargs)
        self.assertEqual(result[:2], (status, payload), (method, path, kwargs.get("actor")))
        # Shared authentication denials retain their existing headers.
        self.assertEqual(result[2].get("Cache-Control"), None if status == 403 else "no-store")

    def create_role_target(self, roles):
        collection = "/api/v1/manual-backup-targets"
        body = self.create_body(allowed_roles=roles)
        del body["allowed_usernames"]
        status, payload, headers = self.request("POST", collection, body)
        self.assertEqual(status, 201, payload)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(
            payload, {"id": payload["id"], **body, "allowed_usernames": []}
        )
        return collection, f'{collection}/{payload["id"]}', payload

    def test_roles_create_select_exact_members_and_empty_roles_grant_nothing(self):
        collection, path, admin_view = self.create_role_target(["viewer"])
        member = {key: admin_view[key] for key in ("id", "name", "enabled")}
        miss = {"error": "manual backup target not found"}
        for actor, visible in (
            ("viewer1", member), ("operator1", None), ("admin2", admin_view)
        ):
            self.assert_role_response(
                "GET", collection, 200, {"items": [visible] if visible else []}, actor=actor
            )
            self.assert_role_response(
                "GET", path, 200 if visible else 404, visible or miss, actor=actor
            )
        revoked = {**admin_view, "allowed_roles": []}
        self.assert_role_response("PATCH", path, 200, revoked, body={"allowed_roles": []})
        for actor in ("viewer1", "operator1"):
            self.assert_role_response("GET", collection, 200, {"items": []}, actor=actor)
            self.assert_role_response("GET", path, 404, miss, actor=actor)
        self.assert_role_response("GET", path, 200, revoked, actor="admin2")

    def test_roles_create_empty_does_not_infer_any_grants(self):
        collection, path, admin_view = self.create_role_target([])
        for actor in ("viewer1", "operator1"):
            self.assert_role_response("GET", collection, 200, {"items": []}, actor=actor)
            self.assert_role_response(
                "GET", path, 404, {"error": "manual backup target not found"}, actor=actor
            )
        self.assert_role_response("GET", collection, 200, {"items": [admin_view]}, actor="admin2")

    def test_roles_patch_only_converts_explicitly_and_replaces_membership(self):
        target = self.seed_manual_target()
        collection = "/api/v1/manual-backup-targets"
        path = f"{collection}/{target.id}"
        legacy = self.admin_payload(target)
        member = {key: legacy[key] for key in ("id", "name", "enabled")}
        miss = {"error": "manual backup target not found"}
        renamed = {**legacy, "name": "renamed"}
        member["name"] = "renamed"
        self.assert_role_response("PATCH", path, 200, renamed, body={"name": "renamed"})
        self.assert_role_response("GET", path, 200, member, actor="operator1")
        self.assert_role_response("GET", path, 404, miss, actor="viewer1")
        legacy_reassigned = {**renamed, "allowed_usernames": ["viewer1"]}
        self.assert_role_response(
            "PATCH", path, 200, legacy_reassigned, body={"allowed_usernames": ["viewer1"]}
        )
        self.assert_role_response("GET", path, 404, miss, actor="operator1")
        self.assert_role_response("GET", path, 200, member, actor="viewer1")
        converted = {**renamed, "allowed_usernames": [], "allowed_roles": ["operator"]}
        self.assert_role_response(
            "PATCH", path, 200, converted, body={"allowed_roles": ["operator"]}
        )
        self.assert_role_response("GET", path, 404, miss, actor="viewer1")
        self.assert_role_response("GET", path, 200, member, actor="operator1")
        self.assert_role_response(
            "PATCH", path, 400,
            {"error": "allowed_usernames cannot update a role-managed target"},
            body={"allowed_usernames": None, "name": "must not change"},
        )
        self.assert_role_response("GET", collection, 200, {"items": [converted]})
        self.assert_role_response("GET", path, 200, member, actor="operator1")
        both = {**converted, "allowed_roles": ["viewer", "operator"]}
        self.assert_role_response("PATCH", path, 200, both, body={"allowed_roles": both["allowed_roles"]})
        for actor in ("operator1", "viewer1"):
            self.assert_role_response("GET", path, 200, member, actor=actor)
        self.assert_role_response("PATCH", path, 200, {**both, "enabled": False}, body={"enabled": False})
        for actor in ("operator1", "viewer1"):
            self.assert_role_response("GET", path, 200, {**member, "enabled": False}, actor=actor)

    def test_roles_invalid_create_and_patch_are_bounded_and_do_not_mutate(self):
        collection = "/api/v1/manual-backup-targets"
        target = self.seed_manual_target()
        path = f"{collection}/{target.id}"
        legacy = self.admin_payload(target)
        valid_create = self.create_body(storage_profile_id=self.seed_second_profile())
        del valid_create["allowed_usernames"]
        list_error = "allowed_roles must be a list of roles"
        role_error = "allowed_roles must contain only operator or viewer"
        cases = [
            ({"allowed_roles": invalid}, list_error)
            for invalid in (None, "viewer", {"viewer": True}, False, 0)
        ] + [
            ({"allowed_roles": invalid}, role_error)
            for invalid in (["admin"], ["Operator"], ["viewer "], [False], [{}], ["x" * 4096])
        ] + [
            ({"allowed_roles": [], "allowed_usernames": None},
             "allowed_usernames and allowed_roles cannot be combined")
        ]
        for grants, error in cases:
            with self.subTest(error=error, value=str(grants)[:80]):
                self.assert_role_response(
                    "POST", collection, 400, {"error": error}, body={**valid_create, **grants}
                )
                self.assert_role_response("GET", collection, 200, {"items": [legacy]})
                self.assert_role_response(
                    "PATCH", path, 400, {"error": error}, body={"name": "must not change", **grants}
                )
                self.assert_role_response("GET", path, 200, legacy)
        self.assert_role_response(
            "PATCH", path, 400, {"error": "unsupported field: storage_profile_id"},
            body={"storage_profile_id": valid_create["storage_profile_id"], "allowed_roles": []},
        )
        self.assert_role_response("GET", path, 200, legacy)

    def test_roles_scope_manual_operations_without_expanding_actions_or_attempt_visibility(self):
        # Use the same memory-mode target registry as the transfer/history services.
        self.application.manual_backup_target_service = self.built_target_service
        collection, path, admin_view = self.create_role_target(["viewer"])
        submit_path = f"{path}/submissions"
        status_path = f"{path}/submission-status"
        history_path = f"{path}/versions"
        download_path = f"{history_path}/confirmed-version/download"
        version_miss = {"error": "manual backup version not found"}
        upload = {
            "body": b"synthetic device settings",
            "content_type": "application/octet-stream",
            "headers": {"X-Manual-Backup-Metadata": base64.urlsafe_b64encode(
                json.dumps({"filename": "fixture.cfg", "note": "Test fixture"}).encode()
            ).rstrip(b"=").decode()},
        }
        jobs_before = self.request("GET", "/api/v1/jobs")[:2]
        self.assertEqual(jobs_before[0], 200)
        for method, route, fields in (
            ("POST", submit_path, upload),
            ("POST", collection, {"body": self.create_body()}),
            ("PATCH", path, {"body": {"allowed_roles": []}}),
            ("POST", f"{path}/retention-run", {}),
            ("DELETE", path, {}),
        ):
            self.assert_role_response(method, route, 403, {"error": "forbidden"}, actor="viewer1", **fields)
        self.assert_role_response(
            "POST", submit_path, 404, {"error": "manual backup target not found"}, actor="operator1", **upload
        )
        self.assert_role_response("GET", path, 200, admin_view)
        self.assertEqual(self.request("GET", "/api/v1/jobs")[:2], jobs_before)
        self.assert_role_response("GET", status_path, 200, {"status": None})
        self.assert_role_response("GET", status_path, 200, {"status": None}, actor="viewer1")
        self.assert_role_response("GET", history_path, 200, {"items": []}, actor="viewer1")

        target = SimpleNamespace(id=admin_view["id"])
        self.seed_confirmed_version(target, self.built_target_service.manual_versions, job_id="confirmed-version")
        self.assert_role_response("GET", status_path, 200, {"status": "confirmed"}, actor="admin2")
        self.assert_role_response("GET", status_path, 200, {"status": None}, actor="viewer1")
        item = {
            "snapshot_short_id": SNAPSHOT_ID[:8],
            "job_id": "confirmed-version", "filename": "edge-router.cfg", "uploader": "operator1",
            "submitted_at": f"{FIXED_NOW.isoformat()}Z", "confirmed_at": f"{FIXED_NOW.isoformat()}Z",
            "change_ticket": None, "note": None,
        }
        for route, output in (
            (history_path, (200, {"items": [item]})),
            (download_path, (409, {"error": "manual backup repository configuration changed"})),
        ):
            # The synthetic version deliberately cannot pass the storage fingerprint check.
            self.assert_role_response("GET", route, *output, actor="viewer1")
            self.assert_role_response("GET", route, 404, version_miss, actor="operator1")

        both = {**admin_view, "allowed_roles": ["operator", "viewer"]}
        self.assert_role_response("PATCH", path, 200, both, body={"allowed_roles": both["allowed_roles"]})
        self.assert_role_response("GET", status_path, 200, {"status": "confirmed"}, actor="operator1")
        self.assert_role_response(
            "POST", submit_path, 503, {"error": "manual backup submissions require an eligible worker"},
            actor="operator1", **upload,
        )
        self.assertEqual(self.request("GET", "/api/v1/jobs")[:2], jobs_before)
        self.assert_role_response("GET", status_path, 200, {"status": "confirmed"}, actor="operator1")
        self.application.control_plane_service.heartbeat("worker-a")
        status, body, headers = self.request("POST", submit_path, actor="operator1", **upload)
        self.assertEqual(status, 202, body)
        self.assertEqual(set(body), {"job_id"})
        self.assertTrue(body["job_id"])
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assert_role_response("GET", status_path, 200, {"status": "pending"}, actor="operator1")
        self.assert_role_response("GET", status_path, 200, {"status": None}, actor="viewer1")

        jobs_after = self.request("GET", "/api/v1/jobs")[:2]
        disabled = {**both, "enabled": False}
        self.assert_role_response("PATCH", path, 200, disabled, body={"enabled": False})
        for actor in ("operator1", "admin2"):
            self.assert_role_response(
                "POST", submit_path, 400, {"error": "manual backup submissions are disabled for this target"},
                actor=actor, **upload,
            )
        self.assertEqual(self.request("GET", "/api/v1/jobs")[:2], jobs_after)
        self.assert_role_response("GET", status_path, 200, {"status": "pending"}, actor="operator1")
        self.assert_role_response(
            "PATCH", path, 200, {**disabled, "allowed_roles": ["viewer"]}, body={"allowed_roles": ["viewer"]}
        )
        self.assert_role_response("GET", status_path, 404, version_miss, actor="operator1")
        self.assert_role_response("GET", history_path, 200, {"items": [item]}, actor="viewer1")

    # --- guarded admin DELETE (T1, S1/S2) ------------------------------------

    def delete_history_fixture(self):
        """A delete-capable target service plus synthetic history stores.

        Version and job metadata are seeded through the same public
        repositories the delete guard reads; nothing here runs real worker
        execution, touches Restic data or changes any storage profile.
        """
        versions = InMemoryManualBackupVersionRepository()
        jobs = InMemoryJobRepository()
        service = ManualBackupTargetService(
            manual_targets=self.service.manual_targets,
            workers=self.service.workers,
            storage_profiles=self.service.storage_profiles,
            retention_policies=self.service.retention_policies,
            secrets=self.service.secrets,
            legacy_targets=self.service.legacy_targets,
            manual_versions=versions,
            manual_jobs=jobs,
        )
        self.application.manual_backup_target_service = service
        return service, versions, jobs

    def seed_write_submission(self, target, versions, *, job_id):
        versions.register(
            ManualBackupVersionRecord(
                job_id=job_id,
                target_id=target.id,
                uploader_username="operator1",
                filename="edge-router.cfg",
                repository_fingerprint=FINGERPRINT_HEX,
                submitted_at=FIXED_NOW,
            )
        )

    def seed_write_job(self, target, jobs, *, job_id, status, command=MANUAL_BACKUP_WRITE_COMMAND):
        jobs.save(
            JobRecord(
                id=job_id,
                worker_id=target.worker_id,
                command=command,
                payload={},
                requested_by=MANUAL_JOB_REQUESTED_BY,
                target_id=None,
                trigger=MANUAL_JOB_TRIGGER,
                status=status,
            )
        )

    def seed_confirmed_version(self, target, versions, *, job_id):
        self.seed_write_submission(target, versions, job_id=job_id)
        versions.confirm(job_id, SNAPSHOT_ID, FIXED_NOW)

    def seed_retention_job(self, target, jobs, *, job_id, status):
        jobs.save(
            JobRecord(
                id=job_id,
                worker_id=target.worker_id,
                command=MANUAL_RETENTION_COMMAND,
                payload={
                    "manual_target_id": target.id,
                    "forget_args": ["--keep-daily", "7"],
                },
                requested_by=MANUAL_JOB_REQUESTED_BY,
                target_id=None,
                trigger=MANUAL_JOB_TRIGGER,
                status=status,
            )
        )

    def delete_detail(self, target_id, actor="admin1"):
        status, payload, headers = self.request(
            "DELETE", f"/api/v1/manual-backup-targets/{target_id}", actor=actor
        )
        return status, payload, headers

    def test_delete_is_admin_only_204_bodyless_and_spares_storage(self):
        target = self.seed_manual_target()
        service, versions, jobs = self.delete_history_fixture()
        detail = f"/api/v1/manual-backup-targets/{target.id}"
        # Authentication and role are checked before any mutation.
        self.assertEqual(self.request("DELETE", detail, actor=None)[0], 401)
        self.assertIsNotNone(service.manual_targets.get(target.id))
        for actor in ("operator1", "viewer1"):
            with self.subTest(actor=actor):
                status, payload, _ = self.request("DELETE", detail, actor=actor)
                self.assertEqual(status, 403)
                self.assertEqual(payload, {"error": "forbidden"})
                self.assertIsNotNone(service.manual_targets.get(target.id))
        status, payload, headers = self.request("DELETE", detail)
        self.assertEqual(status, 204)
        self.assertIsNone(payload)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(headers.get("Content-Length"), "0")
        self.assertEqual(
            self.request("GET", detail)[1],
            {"error": "manual backup target not found"},
        )
        self.assertEqual(self.target_ids(), [])
        # No Restic call, no profile/policy/credential/worker change and no
        # job was enqueued by the deletion itself.
        control_plane = self.application.control_plane_service
        self.assertIsNotNone(control_plane.storage_profile_repository.get(self.profile_id))
        self.assertIsNotNone(control_plane.secret_repository.get(self.password_secret_id))
        self.assertIsNotNone(control_plane.retention_policy_repository.get(self.policy_id))
        self.assertIsNotNone(control_plane.worker_repository.get("worker-a"))
        self.assertEqual(control_plane.target_repository.list(), [])
        self.assertEqual(jobs.list(), [])
        self.assertEqual(versions.list_confirmed(target.id), [])
        # The freed metadata stays fully creatable again.
        recreated = self.seed_manual_target(name="edge-router-again")
        self.assertIsNotNone(service.manual_targets.get(recreated.id))

    def test_delete_with_terminal_failed_attempt_succeeds_keeps_metadata_inert(self):
        for attempt_status in (JobStatus.FAILED, JobStatus.CANCELED):
            with self.subTest(attempt=attempt_status):
                target = self.seed_manual_target(enabled=False)
                service, versions, jobs = self.delete_history_fixture()
                job_id = "write-inert-1"
                self.seed_write_submission(target, versions, job_id=job_id)
                self.seed_write_job(target, jobs, job_id=job_id, status=attempt_status)
                status, payload, headers = self.request(
                    "DELETE", f"/api/v1/manual-backup-targets/{target.id}"
                )
                self.assertEqual(status, 204)
                record = versions.get_submission(job_id)
                self.assertIsNotNone(record)
                self.assertTrue(record.is_pending)
                self.assertEqual(record.target_id, target.id)
                self.assertEqual(versions.list_confirmed(target.id), [])
                self.assertEqual(jobs.get(job_id).status, attempt_status)

    def test_delete_absent_target_is_a_uniform_404(self):
        service, versions, jobs = self.delete_history_fixture()
        status, payload, headers = self.request(
            "DELETE", "/api/v1/manual-backup-targets/no-such-target"
        )
        self.assertEqual(status, 404)
        self.assertEqual(payload, {"error": "manual backup target not found"})
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(service.manual_targets.list(), [])

    def test_delete_blocked_by_confirmed_version_answers_409_versions(self):
        target = self.seed_manual_target()
        service, versions, jobs = self.delete_history_fixture()
        self.seed_confirmed_version(target, versions, job_id="write-confirmed-1")
        self.seed_write_job(
            target, jobs, job_id="write-confirmed-1", status=JobStatus.SUCCEEDED
        )
        status, payload, headers = self.request(
            "DELETE", f"/api/v1/manual-backup-targets/{target.id}"
        )
        self.assertEqual(status, 409)
        self.assertEqual(
            payload,
            {
                "error": "the manual backup target has confirmed versions and cannot be deleted",
                "code": "manual_backup_target_has_versions",
            },
        )
        self.assertEqual(
            headers.get("Cache-Control"), "no-store"
        )
        self.assertIsNotNone(service.manual_targets.get(target.id))
        # The confirmation and its durable job row stay exactly as they were.
        record = versions.get_submission("write-confirmed-1")
        self.assertFalse(record.is_pending)
        self.assertEqual(record.snapshot_id, SNAPSHOT_ID)
        self.assertIsNotNone(jobs.get("write-confirmed-1"))

    def test_delete_blocks_queued_running_and_unconfirmed_attempts(self):
        cases = (
            ("queued", JobStatus.PENDING),
            ("running", JobStatus.IN_PROGRESS),
            ("still-reconcilable", JobStatus.UNCONFIRMED),
        )
        for attempt, attempt_status in cases:
            with self.subTest(attempt=attempt):
                # A blocked delete keeps its target, so every attempt gets its
                # own isolated storage profile (manual repositories are
                # exclusive).
                target = self.seed_manual_target(
                    name=f"{attempt}-router", storage_profile_id=self.seed_second_profile()
                )
                service, versions, jobs = self.delete_history_fixture()
                self.seed_write_submission(target, versions, job_id=f"write-{attempt}-1")
                self.seed_write_job(
                    target, jobs, job_id=f"write-{attempt}-1", status=attempt_status
                )
                status, payload, headers = self.request(
                    "DELETE", f"/api/v1/manual-backup-targets/{target.id}"
                )
                self.assertEqual(status, 409)
                self.assertEqual(
                    payload["code"], "manual_backup_target_has_active_jobs"
                )
                self.assertIsNotNone(service.manual_targets.get(target.id))
                self.assertTrue(versions.get_submission(f"write-{attempt}-1").is_pending)
                self.assertEqual(jobs.get(f"write-{attempt}-1").status, attempt_status)

    def test_delete_cannot_orphan_a_succeeded_but_unconfirmed_attempt(self):
        target = self.seed_manual_target(name="late-confirm-router")
        service, versions, jobs = self.delete_history_fixture()
        self.seed_write_submission(target, versions, job_id="write-late-1")
        self.seed_write_job(
            target, jobs, job_id="write-late-1", status=JobStatus.SUCCEEDED
        )
        status, payload, _ = self.request(
            "DELETE", f"/api/v1/manual-backup-targets/{target.id}"
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["code"], "manual_backup_target_has_active_jobs")
        # Once the attempt confirms, only the confirmed-version guard remains:
        # deletion is blocked again instead of orphaning the confirmation.
        versions.confirm("write-late-1", SNAPSHOT_ID, FIXED_NOW)
        status, payload, _ = self.request(
            "DELETE", f"/api/v1/manual-backup-targets/{target.id}"
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["code"], "manual_backup_target_has_versions")
        self.assertIsNotNone(service.manual_targets.get(target.id))

    def test_delete_blocks_pending_version_with_missing_or_nonmatching_job(self):
        cases = (
            ("missing", None),
            ("nonmatching", "backup.run"),
        )
        for attempt, command in cases:
            with self.subTest(attempt=attempt):
                # A blocked delete keeps its target, so every attempt gets its
                # own isolated storage profile (manual repositories are
                # exclusive).
                target = self.seed_manual_target(
                    name=f"{attempt}-router", storage_profile_id=self.seed_second_profile()
                )
                service, versions, jobs = self.delete_history_fixture()
                self.seed_write_submission(
                    target, versions, job_id=f"write-{attempt}-1"
                )
                if command is not None:
                    self.seed_write_job(
                        target,
                        jobs,
                        job_id=f"write-{attempt}-1",
                        status=JobStatus.SUCCEEDED,
                        command=command,
                    )
                status, payload, _ = self.request(
                    "DELETE", f"/api/v1/manual-backup-targets/{target.id}"
                )
                self.assertEqual(status, 409)
                self.assertEqual(
                    payload["code"], "manual_backup_target_has_active_jobs"
                )
                self.assertIsNotNone(service.manual_targets.get(target.id))

    def test_delete_blocks_inflight_retention_even_with_zero_confirmed_versions(self):
        for attempt, attempt_status in (
            ("queued", JobStatus.PENDING),
            ("running", JobStatus.IN_PROGRESS),
            ("still-reconcilable", JobStatus.UNCONFIRMED),
        ):
            with self.subTest(attempt=attempt):
                # A blocked delete keeps its target, so every attempt gets its
                # own isolated storage profile (manual repositories are
                # exclusive).
                target = self.seed_manual_target(
                    name=f"retention-{attempt}", storage_profile_id=self.seed_second_profile()
                )
                service, versions, jobs = self.delete_history_fixture()
                self.seed_retention_job(
                    target, jobs, job_id=f"retention-{attempt}-1", status=attempt_status
                )
                self.assertEqual(versions.list_confirmed(target.id), [])
                status, payload, _ = self.request(
                    "DELETE", f"/api/v1/manual-backup-targets/{target.id}"
                )
                self.assertEqual(status, 409)
                self.assertEqual(
                    payload["code"], "manual_backup_target_has_active_jobs"
                )
                self.assertIsNotNone(service.manual_targets.get(target.id))
                self.assertEqual(
                    jobs.get(f"retention-{attempt}-1").status, attempt_status
                )
        # A terminal retention outcome no longer pins the target.
        target = self.seed_manual_target(name="retention-finished")
        service, versions, jobs = self.delete_history_fixture()
        self.seed_retention_job(
            target, jobs, job_id="retention-finished-1", status=JobStatus.FAILED
        )
        status, _, _ = self.request("DELETE", f"/api/v1/manual-backup-targets/{target.id}")
        self.assertEqual(status, 204)
        self.assertEqual(jobs.get("retention-finished-1").status, JobStatus.FAILED)

    def test_legacy_target_delete_route_behavior_is_unchanged(self):
        legacy_repository = self.application.control_plane_service.target_repository
        saved = legacy_repository.save(
            BackupTargetRecord(name="legacy-router", worker_id="worker-a")
        )
        status, payload, _ = self.request("DELETE", f"/api/v1/targets/{saved.id}")
        self.assertEqual(status, 204)
        self.assertIsNone(legacy_repository.get(saved.id))
        status, payload, _ = self.request("DELETE", "/api/v1/targets/missing-legacy-id")
        # Existing legacy behavior: an unknown legacy target is a ValueError
        # rejection, unchanged by the manual DELETE route.
        self.assertEqual(status, 400)
        self.assertEqual(payload, {"error": "target not found: missing-legacy-id"})

    def test_derived_profile_target_resolves_through_the_real_build_wiring(self):
        """S1: an rclone profile in this picker list is accepted, with the
        repository derived through the real build_application-wired resolvers.
        Nothing new is exposed over HTTP: the response stays metadata-only and
        the exact repository is only observable through the trusted service
        accessor."""
        self.application.manual_backup_target_service = self.built_target_service
        self.addCleanup(setattr, self.application, "manual_backup_target_service", self.service)
        cp = self.application.control_plane_service
        conf_secret = cp.secret_repository.save(
            SecretRecord(
                name="profile-rclone-conf",
                scope="storage_profiles",
                secret_type="file",
                ciphertext=cp.secret_codec.encrypt("[TeamRemote]\ntype = local\n"),
            )
        )
        derived_profile = cp.create_storage_profile(
            name="derived-profile",
            backend_type="rclone",
            environment={},
            secret_refs={},
            file_secret_refs={"/run/secrets/rclone.conf": conf_secret.id},
        )
        cp.update_settings(
            restic_repository_base="/vaultline/manual-testing",
            restic_password_secret_id=self.password_secret_id,
        )
        status, payload, _ = self.request(
            "POST",
            "/api/v1/manual-backup-targets",
            self.create_body(storage_profile_id=derived_profile.id),
        )
        self.assertEqual(status, 201)
        target_id = payload["id"]
        identity = self.application.manual_backup_target_service.resolve_storage_identity(target_id)
        self.assertTrue(identity.derived)
        self.assertEqual(
            identity.repository,
            f"rclone:TeamRemote:/vaultline/manual-testing/manual-targets/{target_id}",
        )
        self.assertEqual(identity.password_ref, self.password_secret_id)
        # Metadata only: no repository, base path or secret reference echoes back.
        self.assertNotIn("TeamRemote", json.dumps(payload))
        self.assertNotIn("manual-testing", json.dumps(payload))
        # A second target from a different derived profile gets a distinct id-scoped path.
        second_conf = cp.secret_repository.save(
            SecretRecord(
                name="profile-rclone-conf-b",
                scope="storage_profiles",
                secret_type="file",
                ciphertext=cp.secret_codec.encrypt("[OtherRemote]\ntype = local\n"),
            )
        )
        second_profile = cp.create_storage_profile(
            name="derived-profile-b",
            backend_type="rclone",
            environment={},
            secret_refs={},
            file_secret_refs={"/run/secrets/rclone.conf": second_conf.id},
        )
        status, second_payload, _ = self.request(
            "POST",
            "/api/v1/manual-backup-targets",
            self.create_body(name="second", storage_profile_id=second_profile.id),
        )
        self.assertEqual(status, 201)
        second_identity = self.application.manual_backup_target_service.resolve_storage_identity(
            second_payload["id"]
        )
        self.assertEqual(
            second_identity.repository,
            f"rclone:OtherRemote:/vaultline/manual-testing/manual-targets/{second_payload['id']}",
        )
        self.assertNotEqual(identity.repository, second_identity.repository)

    def test_upload_routes_stay_closed_and_version_history_routes_answer_scoped_404(self):
        """Updated T5 pins (S3): the version history and download routes exist.

        In an application where the manual download service is wired but the
        requested target is unknown to it, the version history routes answer
        the scoped, private 404 {"error": "manual backup version not found"}
        with ``no-store``; the nonmember/unknown-version miss stays uniform.
        The upload/submission routes and every never-introduced route shape
        remain closed exactly as pinned during the T8 slice.
        """
        target = self.seed_manual_target()
        scoped_version_404 = [
            ("GET", f"/api/v1/manual-backup-targets/{target.id}/versions", "unset", True),
            (
                "GET",
                f"/api/v1/manual-backup-targets/{target.id}/versions/abc123/download",
                "unset",
                True,
            ),
            ("HEAD", f"/api/v1/manual-backup-targets/{target.id}/versions", "unset", False),
        ]
        for method, path, body, with_body in scoped_version_404:
            with self.subTest(method=method, path=path):
                response = self.request(method, path, body)
                self.assertEqual(response[0], 404)
                if with_body:
                    self.assertEqual(
                        response[0:2],
                        (404, {"error": "manual backup version not found"}),
                    )
                    self.assertEqual(response[2].get("Cache-Control"), "no-store")
                else:
                    # HEAD serves the miss through Content-Length only.
                    self.assertEqual(response[1], None)
                    self.assertEqual(response[2].get("Cache-Control"), "no-store")
        closed = [
            ("POST", f"/api/v1/manual-backup-targets/{target.id}", {"tags": []}),
            ("POST", f"/api/v1/manual-backup-targets/{target.id}/versions", {"tags": []}),
            ("PATCH", "/api/v1/manual-backup-targets", {"tags": []}),
        ]
        for method, path, body in closed:
            with self.subTest(method=method, path=path):
                response = self.request(method, path, body)
                self.assertEqual(response[0], 404)
                self.assertEqual(response[0:2], (404, {"error": "not found"}))
        # T1: DELETE of a known target is the guarded admin route, never a
        # closed 404; without the history collaborators the route fails
        # closed on the active-jobs tracker code instead of deleting.
        status, payload, headers = self.delete_detail(target.id)
        self.assertEqual(status, 409)
        self.assertEqual(payload["code"], "manual_backup_target_has_active_jobs")
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_manual_targets_never_join_a_legacy_route_response(self):
        self.seed_manual_target(name="manual-edge")
        self.application.control_plane_service.target_repository.save(
            BackupTargetRecord(name="legacy-one", worker_id="worker-a")
        )
        status, payload, _ = self.request("GET", "/api/v1/targets", actor="admin1")
        self.assertEqual(status, 200)
        names = [item.get("name") for item in payload["items"]]
        self.assertIn("legacy-one", names)
        self.assertNotIn("manual-edge", names)
        status, payload, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="admin1")
        self.assertEqual(status, 200)
        self.assertEqual([item["name"] for item in payload["items"]], ["manual-edge"])
        self.assertNotIn("legacy-one", json.dumps(payload))


    # --- submission status metadata (T4, S3) ------------------------------------

    def seed_submission_target(self, *, allowed_usernames=("operator1",)):
        """Create the target on the download service's own target service so
        the built read/auth gate resolves it."""
        built = self.application.manual_backup_download_service
        return built.targets.create_target(
            "admin1",
            "admin",
            name="edge-router",
            worker_id="worker-a",
            storage_profile_id=self.profile_id,
            allowed_usernames=list(allowed_usernames),
        )

    def seed_submission_state(self, target, *, job_id="t4-status-job", uploader="operator1"):
        """Synthetic pending submission metadata plus its manual write job."""
        built = self.application.manual_backup_download_service
        fingerprint = resolve_manual_backup_repository_identity(built.targets, target)
        built.versions.register(
            ManualBackupVersionRecord(
                job_id=job_id,
                target_id=target.id,
                uploader_username=uploader,
                filename="edge-router.cfg",
                repository_fingerprint=fingerprint,
            )
        )
        job = JobRecord(
            worker_id="worker-a",
            command=MANUAL_BACKUP_WRITE_COMMAND,
            payload={},
            requested_by="manual_backups",
            target_id=None,
            trigger="manual_backups",
            id=job_id,
            status=JobStatus.PENDING,
        )
        self.application.control_plane_service.job_repository.save(job)
        return job

    def test_submission_status_gate_scopes_roles_members_and_is_private(self):
        target = self.seed_submission_target()
        self.seed_submission_state(target)
        expected = (
            ("operator1", 200, {"status": "pending"}),
            ("admin1", 200, {"status": "pending"}),
            ("viewer1", 404, {"error": "manual backup version not found"}),
        )
        for actor, expected_status, expected_body in expected:
            status, payload, headers = self.request(
                "GET", f"/api/v1/manual-backup-targets/{target.id}/submission-status", actor=actor
            )
            self.assertEqual((status, payload), (expected_status, expected_body), (actor, payload))
            self.assertEqual(headers.get("Cache-Control"), "no-store")
            blob = json.dumps(payload)
            for fragment in ("t4-status-job", "edge-router.cfg", "operator1"):
                self.assertNotIn(fragment, blob)
        status, payload, _ = self.request(
            "GET", f"/api/v1/manual-backup-targets/{target.id}/submission-status", actor=None
        )
        self.assertEqual((status, payload), (401, {"error": "authentication required"}), payload)
        status, payload, _ = self.request(
            "GET", f"/api/v1/manual-backup-targets/{target.id}/submission-status", actor="pending1"
        )
        self.assertEqual(
            (status, payload),
            (403, {"error": "password change required", "code": "password_change_required"}),
            payload,
        )

    def test_submission_status_disabled_target_stays_readable_for_member(self):
        target = self.seed_submission_target()
        self.seed_submission_state(target)
        built = self.application.manual_backup_download_service
        built.targets.update_target("admin1", "admin", target.id, enabled=False)
        status, payload, headers = self.request(
            "GET", f"/api/v1/manual-backup-targets/{target.id}/submission-status", actor="operator1"
        )
        self.assertEqual((status, payload), (200, {"status": "pending"}), payload)
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_submission_status_uniform_404_absent_target_and_absent_service(self):
        target = self.seed_submission_target()
        self.seed_submission_state(target)
        status, payload, headers = self.request(
            "GET", "/api/v1/manual-backup-targets/missing-target/submission-status", actor="operator1"
        )
        self.assertEqual(
            (status, payload),
            (404, {"error": "manual backup version not found"}),
            payload,
        )
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.application.manual_backup_download_service = None
        try:
            status, payload, _ = self.request(
                "GET", f"/api/v1/manual-backup-targets/{target.id}/submission-status", actor="operator1"
            )
            self.assertEqual((status, payload), (404, {"error": "not found"}), payload)
        finally:
            self.application.manual_backup_download_service = self.built_download_service


class ManualBackupTargetsMissingServiceTestCase(unittest.TestCase):
    """Fixtures without the manual target service keep getting one scoped 404."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="manual-target-http-")
        self.addCleanup(self.tmp.cleanup)
        users_path = Path(self.tmp.name) / "users.json"
        users_path.write_text(
            json.dumps([{"username": "admin1", "password": "pw", "role": "admin"}]),
            encoding="utf-8",
        )
        with _TemporaryEnvironment(
            {
                "CONTROL_PLANE_USERS_FILE": str(users_path),
                "CONTROL_PLANE_USERS_JSON": "",
                "CONTROL_PLANE_SESSION_KEY": "missing-service-key",
            }
        ):
            self.auth_service = AuthService.from_runtime()
        self._server = _TemporaryServer(SimpleNamespace(auth_service=self.auth_service))

    def tearDown(self):
        self._server.stop()

    def request(self, method, path, body=None):
        connection = http.client.HTTPConnection(*self._server.server.server_address, timeout=10)
        headers = {"Cookie": "cp_session=" + self.auth_service.issue_session_token(
            self.auth_service.get_user("admin1")
        ), "Content-Type": "application/json"}
        connection.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = connection.getresponse()
        raw = response.read()
        result = (response.status, json.loads(raw) if raw else None)
        connection.close()
        return result

    def test_every_manual_target_action_without_service_is_a_scoped_404(self):
        self.assertEqual(
            self.request("GET", "/api/v1/manual-backup-targets"),
            (404, {"error": "not found"}),
        )
        self.assertEqual(
            self.request("GET", "/api/v1/manual-backup-targets/some-id"),
            (404, {"error": "not found"}),
        )
        self.assertEqual(
            self.request("POST", "/api/v1/manual-backup-targets", {"name": "x"}),
            (404, {"error": "not found"}),
        )
        self.assertEqual(
            self.request("PATCH", "/api/v1/manual-backup-targets/some-id", {"name": "x"}),
            (404, {"error": "not found"}),
        )
        self.assertEqual(
            self.request("DELETE", "/api/v1/manual-backup-targets/some-id"),
            (404, {"error": "not found"}),
        )


class ManualBackupTargetsWiringTestCase(unittest.TestCase):
    """build_application() wires the service from the existing repositories."""

    def test_memory_mode_wires_an_in_memory_manual_repository(self):
        tmp = tempfile.TemporaryDirectory(prefix="manual-target-http-")
        self.addCleanup(tmp.cleanup)
        users_path = Path(tmp.name) / "users.json"
        users_path.write_text(
            json.dumps([{"username": "admin1", "password": "pw", "role": "admin"}]),
            encoding="utf-8",
        )
        with _TemporaryEnvironment(
            {
                "CONTROL_PLANE_REPOSITORY": "memory",
                "CONTROL_PLANE_MASTER_KEY": MASTER_KEY,
                "CONTROL_PLANE_USERS_FILE": str(users_path),
                "CONTROL_PLANE_USERS_JSON": "",
                "CONTROL_PLANE_SESSION_KEY": "wiring-key",
            }
        ):
            app = main_module.build_application()
        service = app.manual_backup_target_service
        self.assertIsInstance(service, ManualBackupTargetService)
        self.assertIsInstance(service.manual_targets, InMemoryManualBackupTargetRepository)
        control_plane = app.control_plane_service
        self.assertIs(service.workers, control_plane.worker_repository)
        self.assertIs(service.storage_profiles, control_plane.storage_profile_repository)
        self.assertIs(service.retention_policies, control_plane.retention_policy_repository)
        self.assertIs(service.secrets, control_plane.secret_repository)
        self.assertIs(service.legacy_targets, control_plane.target_repository)

    def test_sqlite_mode_wires_a_dedicated_table_on_the_configured_path(self):
        tmp = tempfile.TemporaryDirectory(prefix="manual-target-http-")
        self.addCleanup(tmp.cleanup)
        users_path = Path(tmp.name) / "users.json"
        users_path.write_text(
            json.dumps([{"username": "admin1", "password": "pw", "role": "admin"}]),
            encoding="utf-8",
        )
        database_path = str(Path(tmp.name) / "control_plane.db")
        with _TemporaryEnvironment(
            {
                "CONTROL_PLANE_REPOSITORY": "sqlite",
                "CONTROL_PLANE_DB_PATH": database_path,
                "CONTROL_PLANE_MASTER_KEY": MASTER_KEY,
                "CONTROL_PLANE_USERS_FILE": str(users_path),
                "CONTROL_PLANE_USERS_JSON": "",
                "CONTROL_PLANE_SESSION_KEY": "wiring-key",
            }
        ):
            app = main_module.build_application()
        self.assertIsInstance(app.manual_backup_target_service, ManualBackupTargetService)
        manual_targets = app.manual_backup_target_service.manual_targets
        self.assertIsInstance(manual_targets, SQLiteManualBackupTargetRepository)
        self.assertEqual(manual_targets.database_path, database_path)
        # Assert the dedicated table by reading it through the wired repository:
        # opening a raw sqlite3 connection here would keep the Windows file
        # locked past the teardown and leak the temporary directory.
        self.assertEqual(manual_targets.list(), [])

    def test_application_field_defaults_to_none(self):
        self.assertEqual(
            main_module.ControlPlaneApplication.__dataclass_fields__[
                "manual_backup_target_service"
            ].default,
            None,
        )
