import base64
import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from src.control_plane import main
from src.control_plane.application.services import git_backups


class AgentlessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        config = self.root / "config.json"
        self.token = self.root / "token"
        self.token.write_text("dummy-secret")
        self.config = {
            "catalog_dir": str(self.root / "catalog"),
            "credentials": {"team": {"provider": "azure", "token_file": str(self.token)}},
            "cache": str(self.root / "cache"),
            "repository": str(self.root / "backup"),
            "password_file": str(self.root / "password"),
            "sources": [
                {"id": "gh", "provider": "github", "repository": "org/repo", "cron": "* * * * *"},
                {"id": "az", "provider": "azure", "repository": "org/team/repo", "token_file": str(self.token)},
            ],
        }
        config.write_text(json.dumps(self.config))
        users = self.root / "users.json"
        users.write_text(json.dumps([{"username": r, "role": r, "password": "test-password"}
                                     for r in ("admin", "operator", "viewer")]))
        with patch.dict(os.environ, {
            "CONTROL_PLANE_GIT_CONFIG": str(config),
            "CONTROL_PLANE_REPOSITORY": "memory",
            "CONTROL_PLANE_DB_PATH": str(self.root / "db"),
            "CONTROL_PLANE_MASTER_KEY": base64.urlsafe_b64encode(b"0" * 32).decode(),
            "CONTROL_PLANE_USERS_FILE": str(users),
            "CONTROL_PLANE_USERS_JSON": "",
            "CONTROL_PLANE_SESSION_KEY": "local-test",
        }):
            self.app = main.build_application()
        self.addCleanup(self.app.git_backups.stop)
        server = ThreadingHTTPServer(("127.0.0.1", 0), main.ControlPlaneRequestHandler)
        server.application = self.app
        self.address = server.server_address
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(server.shutdown)

    def request(self, role, source=None, *, catalog=False, body=None):
        headers = {"Content-Type": "application/json"}
        auth = self.app.auth_service
        if role:
            headers["Cookie"] = "cp_session=" + auth.issue_session_token(auth.get_user(role))
        conn = http.client.HTTPConnection(*self.address, timeout=5)
        path = "/api/v1/git-backups"
        try:
            if catalog and body is not None:
                conn.request("POST", path + "/catalog", json.dumps(body), headers)
            elif catalog:
                conn.request("GET", path + "/catalog", headers=headers)
            elif source:
                conn.request("POST", path + "/" + source + "/run", "{}", headers)
            else:
                conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_zero_workers_manual_cron_permissions_and_overlap(self):
        entered, release = threading.Event(), threading.Event()
        seen = []
        def fake(source, token, budget, destination):
            seen.append((source.url, token))
            entered.set()
            release.wait(5)
            return "a" * 64

        self.assertEqual(self.request(None)[0], 401)
        self.assertEqual(self.request("viewer", "az")[0], 403)
        self.assertEqual(self.request("operator", "unknown")[0], 404)
        with patch.object(git_backups, "snapshot", fake), patch.object(
                self.app.control_plane_service, "dispatch_backup_for_target") as dispatch:
            try:
                self.assertEqual(self.request("operator", "az")[0], 202)
                self.assertTrue(entered.wait(2))
                self.assertEqual(self.request("operator", "az")[0], 409)
                self.app.scheduler._tick()
                self.app.scheduler._tick()
                self.assertEqual(len(seen), 1)
            finally:
                release.set()
            self.app.git_backups.stop()
            dispatch.assert_not_called()
        self.assertEqual(seen, [("https://dev.azure.com/org/team/_git/repo", "dummy-secret"),
                                ("https://github.com/org/repo.git", "")])
        status, data = self.request("viewer")
        self.assertEqual(status, 200)
        self.assertEqual([item["state"] for item in data], ["success", "success"])
        self.assertNotIn("dummy-secret", str(data))
        self.assertNotIn(str(self.root), str(data))

    def test_catalog_crud_restart_and_role_boundaries(self):
        item = {"id": "team-api", "provider": "azure", "repository": "org/Team Project/api",
                "credential": "team", "cron": "0 1 * * *"}
        def change(action, data, role="admin"):
            return self.request(role, catalog=True, body={"action": action, **data})

        for role in ("operator", "viewer"):
            self.assertEqual(self.request(role, catalog=True)[0], 403)
            self.assertEqual(change("create", item, role)[0], 403)
        self.assertEqual(change("create", item)[0], 200)
        code, catalog = self.request("admin", catalog=True)
        self.assertEqual(code, 200)
        self.assertEqual(catalog["items"], [item])
        self.assertNotIn(str(self.root), str(catalog))
        self.assertNotIn("dummy-secret", str(catalog))
        self.assertNotIn("credential", str(self.request("viewer")[1]))
        persisted = self.root / "catalog" / "git-sources.json"
        before = persisted.read_bytes()
        self.assertNotIn(b"token_file", before)
        for bad in [dict(item, cron="bad"), dict(item, token_file="x"),
                    dict(item, provider="github", repository="org/site"), dict(item, credential="bad")]:
            self.assertEqual(change("update", bad)[0], 400)
        self.assertEqual(change("create", item)[0], 409)
        self.assertEqual(change("delete", {"id": "gh"})[0], 409)
        with patch.object(git_backups.os, "replace", side_effect=OSError("private path")):
            self.assertEqual(change("delete", {"id": "team-api"})[0], 503)
        self.assertEqual(self.request("admin", catalog=True)[1]["items"], [item])
        self.assertEqual(persisted.read_bytes(), before)
        self.assertEqual(change("update", dict(item, cron=None))[0], 200)
        reloaded = git_backups.GitBackups(self.config)
        self.addCleanup(reloaded.stop)
        self.assertIsNone(reloaded.sources["team-api"][2])
        self.assertEqual(reloaded.sources["team-api"][1], self.token.resolve())
        self.assertEqual(change("delete", {"id": "team-api"})[0], 200)
        self.assertEqual(json.loads(persisted.read_text()), [])
        self.assertEqual(self.request("operator", "team-api")[0], 404)

    def test_failure_is_sanitized(self):
        with patch.object(git_backups, "snapshot", side_effect=OSError("dummy-secret")):
            self.assertEqual(self.request("admin", "az")[0], 202)
            self.app.git_backups.stop()
        _, data = self.request("viewer")
        self.assertEqual(data[1]["state"], "failed")
        self.assertNotIn("dummy-secret", str(data))

    def test_bad_config(self):
        for key, value in [("max_cache_bytes", 0), ("timeout_seconds", -1),
                           ("sources", self.config["sources"] * 2), ("repository", self.config["cache"])]:
            with self.assertRaises(ValueError):
                git_backups.GitBackups({**self.config, key: value})
