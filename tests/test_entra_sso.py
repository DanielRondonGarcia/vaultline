import os
import socket
import tempfile
from pathlib import Path
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import patch, Mock
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa

from src.control_plane.auth import AuthService, AuthUser
from src.control_plane.infrastructure.repositories.sqlite import SQLiteSettingsRepository
from src.control_plane.infrastructure.security.secret_codec import SecretCodec
from src.control_plane.main import ControlPlaneRequestHandler
from src.control_plane.application.services.manual_backup_targets import ManualBackupTargetService

TENANT, CLIENT, USER, GROUP = [str(uuid4()) for _ in range(4)]
ROOT = "/api/v1/auth/entra"


class EntraTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {
            "CONTROL_PLANE_ENTRA_ENABLED": "true", "CONTROL_PLANE_PUBLIC_URL": "https://vault.example",
            "CONTROL_PLANE_ENTRA_TENANT_ID": TENANT, "CONTROL_PLANE_ENTRA_CLIENT_ID": CLIENT,
            "CONTROL_PLANE_ENTRA_CLIENT_SECRET": "test-credential",
        })
        self.env.start()
        os.environ.pop("CONTROL_PLANE_ENTRA_GROUPS", None)
        self.addCleanup(self.env.stop)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), ControlPlaneRequestHandler)
        self.auth = AuthService({"rescue": AuthUser("rescue", "testpw", "admin")}, b"test")
        self.server.application = SimpleNamespace(auth_service=self.auth)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = "http://127.0.0.1:" + str(self.server.server_port)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def get(self, path, cookie=""):
        return requests.get(self.base + path, headers={"Cookie": cookie}, allow_redirects=False, timeout=5)

    def test_local_with_and_without_sso(self):
        for enabled in ("true", "false"):
            os.environ["CONTROL_PLANE_ENTRA_ENABLED"] = enabled
            self.server.application.auth_service = AuthService(self.auth.users, b"test")
            self.assertEqual(self.get(ROOT).json(), {"enabled": enabled == "true"})
            result = requests.post(self.base + "/api/v1/auth/login", json={"username": "rescue", "password": "testpw"}, timeout=5)
            self.assertEqual(result.json()["role"], "admin")
            self.assertEqual(self.get("/api/v1/auth/me", "cp_session=" + result.cookies["cp_session"]).json()["username"], "rescue")

    def login(self, invalid_signature=False, **changes):
        start = self.get(ROOT + "/login")
        self.assertEqual(start.status_code, 303)
        params = parse_qs(urlsplit(start.headers["Location"]).query)
        self.assertEqual(params["code_challenge_method"], ["S256"])
        now = int(time.time())
        claims = dict(iss=f"https://login.microsoftonline.com/{TENANT}/v2.0", aud=CLIENT, tid=TENANT,
                      oid=USER, sub="subject", nonce=params["nonce"][0], roles=["Vaultline.Operator"], preferred_username="rescue",
                      exp=now + 300, iat=now, nbf=now - 1, ver="2.0")
        claims.update(changes)
        token = jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "test"})
        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if invalid_signature else self.key
        key = jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key(), as_dict=True)
        path = ROOT + "/callback?code=sensitive-code&state=" + params["state"][0]
        cookie = start.headers["Set-Cookie"].split(";")[0]
        self.assertIn("Secure", start.headers["Set-Cookie"])
        with patch("src.control_plane.entra.requests") as provider:
            post, get = provider.post, provider.get
            post.return_value = Mock(status_code=200, json=lambda: {"id_token": token})
            get.return_value = Mock(status_code=200, json=lambda: {"keys": [dict(key, kid="test", use="sig")]})
            with patch("src.control_plane.main.logger.info") as logs:
                self.assertNotEqual(self.get(path).headers.get("Location"), "/")
                result = self.get(path, cookie)
                self.assertNotEqual(self.get(path, cookie).headers.get("Location"), "/")
            self.assertTrue(logs.called)
            self.assertNotIn("sensitive-code", str(logs.call_args_list))
            post.assert_called_once()
            self.assertIn("code_verifier", post.call_args.kwargs["data"])
            return result

    def test_mapped_identity_preserves_target_scope_and_logout(self):
        result = self.login()
        self.assertEqual(result.headers.get("Location"), "/")
        cookie = "cp_session=" + result.cookies["cp_session"]
        me = self.get("/api/v1/auth/me", cookie).json()
        self.assertEqual(me["role"], "operator")
        self.assertFalse(me.get("email"))
        self.assertNotEqual(me["username"], "rescue")
        target = SimpleNamespace(allowed_roles=None, allowed_usernames=["rescue"])
        self.assertFalse(ManualBackupTargetService._is_member(target, me["username"], me["role"]))
        target.allowed_roles = ["operator"]
        self.assertTrue(ManualBackupTargetService._is_member(target, me["username"], me["role"]))
        self.assertEqual(self.get("/api/v1/admin/users", cookie).status_code, 403)
        requests.post(self.base + "/api/v1/auth/logout", headers={"Cookie": cookie}, json={}, timeout=5)
        self.assertEqual(self.get("/api/v1/auth/me", cookie).status_code, 401)

    def test_entra_profile_in_session_logs_and_job_request(self):
        service = self.server.application.control_plane_service = Mock()
        service.public_job_view.return_value = {"id": "job"}
        with patch("src.control_plane.main.logger.info") as logs:
            result = self.login(name="Ana\r\nPérez", email="ana@example.org")
            cookie = "cp_session=" + result.cookies["cp_session"]
            me = self.get("/api/v1/auth/me", cookie).json()
            self.assertEqual(me["username"], f"entra:{TENANT}:{USER}")
            self.assertEqual(me["display_name"], "Ana Pérez")
            self.assertEqual(me["email"], "ana@example.org")
            response = requests.post(self.base + "/api/v1/workers/worker-a/jobs",
                                     headers={"Cookie": cookie}, json={"command": "backup.run", "requested_by": "fake"}, timeout=5)
            self.assertEqual(response.status_code, 202)
        self.assertEqual(service.dispatch_job.call_args.kwargs["requested_by"], "Entra: Ana Pérez <ana@example.org>")
        self.assertIn("ana@example.org", str(logs.call_args_list))
        self.assertIn("Ana Pérez", str(logs.call_args_list))
        self.assertNotIn("sensitive-code", str(logs.call_args_list))

    def test_entra_profile_falls_back_to_email_shaped_login(self):
        result = self.login(preferred_username="ana@example.org", name=None)
        me = self.get("/api/v1/auth/me", "cp_session=" + result.cookies["cp_session"]).json()
        self.assertEqual(me["email"], "ana@example.org")
        self.assertEqual(me["username"], f"entra:{TENANT}:{USER}")

    def test_parser_error_redacts_callback_before_path_is_set(self):
        with patch("src.control_plane.main.logger.info") as logs:
            with socket.create_connection(self.server.server_address, timeout=5) as client:
                client.sendall(b"GET /api/v1/auth/entra/callback?code=private-code&state=private-state HTTP/9.9\r\n\r\n")
                with client.makefile("rb") as response:
                    self.assertIn(b"505", response.read())
            self.assertTrue(logs.called)
            self.assertNotIn("private-code", str(logs.call_args_list))
            self.assertNotIn("private-state", str(logs.call_args_list))

    def test_settings_admin_round_trip_and_role_assignment(self):
        from src.control_plane.entra_settings import EntraSettings
        with tempfile.TemporaryDirectory() as folder:
            repo = SQLiteSettingsRepository(str(Path(folder) / "test.db"))
            codec = SecretCodec.from_runtime(str(Path(folder) / "key"))
            self.auth.sso_settings = EntraSettings(self.auth, repo, codec)
            url = "/api/v1/settings/entra"
            self.assertEqual(self.get(url).status_code, 401)
            self.auth.users["reader"] = AuthUser("reader", "pw", "viewer")
            def headers(name):
                return {"Cookie": "cp_session=" + self.auth.issue_session_token(self.auth.users[name])}
            admin = headers("rescue")
            reader = headers("reader")
            def save(payload, actor=admin):
                return requests.patch(self.base + url, json=payload, headers=actor, timeout=5)
            self.assertEqual(self.get(url, reader["Cookie"]).status_code, 403)
            config = self.get(url, admin["Cookie"]).json()
            self.assertNotIn("secret", config)
            self.assertNotIn("groups", config)
            self.assertEqual(config["app_roles"], {"Vaultline.Reader": "viewer", "Vaultline.Operator": "operator", "Vaultline.Admin": "admin"})
            config.pop("app_roles")
            config.update(secret="lab-secret")
            self.assertEqual(save(config, reader).status_code, 403)
            result = save(config)
            self.assertEqual(result.status_code, 200, result.text)
            saved = result.json()
            self.assertTrue(saved["has_secret"])
            self.assertNotIn("lab-secret", result.text)
            self.assertNotIn("lab-secret", repo.get_entra())
            self.assertEqual(save(config).status_code, 409)
            for bad in ({"clear_secret": True, "secret": "replacement"}, {"clear_secret": "false"},
                        {"groups": {GROUP: "admin"}}, {"app_roles": {"Vaultline.Reader": "admin"}},
                        {"origin": "http://unsafe.example"}, {"origin": "http://localhost.example:18470"},
                        {"origin": "http://localhost@unsafe.example"}, {"origin": "http://localhost:65536"},
                        {"origin": "http://localhost:8080/path"}, {"client": str(uuid4())}):
                before = repo.get_entra()
                self.assertEqual(save(dict(saved, **bad)).status_code, 400)
                self.assertEqual(repo.get_entra(), before)
            local = save(dict(saved, secret="", origin="http://localhost:18470/"))
            self.assertEqual(local.status_code, 200, local.text)
            self.assertEqual(local.json()["origin"], "http://localhost:18470")
            self.auth.sso_settings = EntraSettings(self.auth, repo, codec)
            self.assertEqual(self.auth.entra.secret, "lab-secret")
            start = self.get(ROOT + "/login")
            self.assertEqual(parse_qs(urlsplit(start.headers["Location"]).query)["redirect_uri"],
                             ["http://localhost:18470/api/v1/auth/entra/callback"])
            self.assertIn("Secure", start.headers["Set-Cookie"])
            saved = self.get(url, admin["Cookie"]).json()
            result = self.login(groups=[], roles=["Vaultline.Reader"])
            token = result.cookies["cp_session"]
            self.assertEqual(self.auth.parse_session_token(token)["role"], "viewer")
            self.assertNotIn("cp_session", self.login(groups=[GROUP], roles=[]).cookies)
            self.assertNotIn("cp_session", self.login(groups=[], roles=["Vaultline.reader"]).cookies)
            self.assertEqual(save(dict(saved, enabled=False)).status_code, 200)
            self.assertFalse(self.get(ROOT).json()["enabled"])
            self.assertIsNone(self.auth.parse_session_token(token))
            self.assertEqual(self.get("/api/v1/auth/me", admin["Cookie"]).status_code, 200)

    def test_localhost_http_environment(self):
        for origin, enabled in (("http://localhost:18470", True), ("http://localhost.example", False),
                                ("http://localhost:0", False), ("http://localhost@other.example", False)):
            with self.subTest(origin=origin), patch.dict(os.environ, CONTROL_PLANE_PUBLIC_URL=origin):
                self.server.application.auth_service = AuthService(self.auth.users, b"test")
                self.assertEqual(self.get(ROOT).json()["enabled"], enabled)
                if enabled:
                    start = self.get(ROOT + "/login")
                    self.assertEqual(parse_qs(urlsplit(start.headers["Location"]).query)["redirect_uri"],
                                     [origin + ROOT + "/callback"])

    def test_legacy_settings_require_review_before_role_change(self):
        from src.control_plane.entra_settings import EntraSettings
        repo, codec = Mock(), Mock()
        codec.decrypt.return_value = '{"enabled":true,"groups":{"old":"admin"},"app_roles":{}}'
        settings = EntraSettings(self.auth, repo, codec)
        self.assertTrue(settings.requires_review)
        self.assertFalse(self.get(ROOT).json()["enabled"])
        repo.save_entra.assert_not_called()

    def test_wrong_state_never_exchanges_code(self):
        start = self.get(ROOT + "/login")
        self.assertEqual(parse_qs(urlsplit(start.headers["Location"]).query)["scope"], ["openid profile"])
        cookie = start.headers["Set-Cookie"].split(";")[0]
        with patch("src.control_plane.entra.requests") as provider, self.assertLogs("src.control_plane.entra", level="WARNING") as captured:
            result = self.get(ROOT + "/callback?code=test&state=wrong", cookie)
            self.assertEqual(result.headers["Location"], "/login?entra=failed")
            provider.post.assert_not_called()
        self.assertIn("stage=state", captured.output[0])
        self.assertNotIn("code=test", str(captured.output))
        self.assertNotIn(cookie, str(captured.output))

    def test_callback_logs_unrecognized_roles_without_claims(self):
        with self.assertLogs("src.control_plane.entra", level="WARNING") as captured:
            result = self.login(roles=["Other.Admin"], email="private@example.org")
        self.assertNotIn("cp_session", result.cookies)
        self.assertIn("stage=no_matching_role", str(captured.output))
        for sensitive in ("private@example.org", "sensitive-code", "Other.Admin", USER):
            self.assertNotIn(sensitive, str(captured.output))

    def test_single_roles(self):
        for value, role in (("Vaultline.Reader", "viewer"), ("Vaultline.Operator", "operator"), ("Vaultline.Admin", "admin")):
            cookie = "cp_session=" + self.login(roles=[value], hasgroups=True).cookies["cp_session"]
            self.assertEqual(self.get("/api/v1/auth/me", cookie).json()["role"], role)

    def test_highest_recognized_role_wins(self):
        reader, operator, admin = "Vaultline.Reader", "Vaultline.Operator", "Vaultline.Admin"
        for roles, expected in (
            ([admin, reader], "admin"), ([reader, admin], "admin"),
            ([operator, admin, reader], "admin"), ([admin, operator], "admin"),
            ([reader, operator], "operator"), ([operator, reader], "operator"),
            (["Other.Admin", reader, reader], "viewer"),
        ):
            with self.subTest(roles=roles):
                response = self.login(roles=roles)
                self.assertEqual(response.headers["Location"], "/")
                cookie = "cp_session=" + response.cookies["cp_session"]
                self.assertEqual(self.get("/api/v1/auth/me", cookie).json()["role"], expected)

    def test_denied_claims(self):
        for changes in [{"roles": []}, {"tid": str(uuid4())}, {"aud": "other"}, {"iss": "other"},
                        {"nonce": "other"}, {"exp": 1}, {"roles": "Vaultline.Admin"}, {"roles": ["Other"], "groups": [GROUP]},
                        {"invalid_signature": True}]:
            with self.subTest(changes=changes):
                result = self.login(**changes)
                self.assertNotIn("cp_session", result.cookies)
                self.assertEqual(result.headers.get("Location"), "/login?entra=failed")
