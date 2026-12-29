import base64
import http.client
import io
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
import zipfile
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
        self.env = {
            "CONTROL_PLANE_GIT_CONFIG": str(config),
            "CONTROL_PLANE_REPOSITORY": "memory",
            "CONTROL_PLANE_DB_PATH": str(self.root / "db"),
            "CONTROL_PLANE_MASTER_KEY": base64.urlsafe_b64encode(b"0" * 32).decode(),
            "CONTROL_PLANE_USERS_FILE": str(users),
            "CONTROL_PLANE_USERS_JSON": "",
            "CONTROL_PLANE_SESSION_KEY": "local-test",
        }
        with patch.dict(os.environ, self.env):
            self.app = main.build_application()
        self.addCleanup(self.app.git_backups.stop)
        server = ThreadingHTTPServer(("127.0.0.1", 0), main.ControlPlaneRequestHandler)
        server.application = self.app
        self.server = server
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
            if source == "check":
                conn.request("POST", path + "/check", json.dumps(body), headers)
            elif catalog and body is not None:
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

    def test_clean_sqlite_catalog_without_git_config_survives_recreation(self):
        def boot():
            with patch.dict(os.environ, dict(self.env, CONTROL_PLANE_REPOSITORY="sqlite")):
                os.environ.pop("CONTROL_PLANE_GIT_CONFIG", None)
                self.server.application = self.app = main.build_application()
            if self.app.git_backups:
                self.addCleanup(self.app.git_backups.stop)

        boot()
        status, catalog = self.request("admin", catalog=True)
        self.assertEqual(status, 200)
        self.assertTrue(catalog["enabled"])
        self.assertEqual(catalog["items"], [])
        self.assertFalse(catalog["legacy"])
        lane = self.app.git_backups
        self.assertTrue(lane.catalog_path.is_relative_to(self.root.resolve()), lane.catalog_path)
        self.assertTrue(lane.cache.is_relative_to(self.root.resolve()))
        self.assertFalse(lane.cache.exists())
        item = self.profile_item()
        create = dict(item, action="create")
        for role in ("viewer", "operator"):
            self.assertEqual(self.request(role, catalog=True, body=create)[0], 403)
        self.assertEqual(self.request("admin", catalog=True, body=create)[0], 200)
        self.assertNotIn("lab-secret", lane.catalog_path.read_text())
        lane.stop()
        boot()
        self.assertEqual(self.request("admin", catalog=True)[1]["items"], [item])
        changed = dict(item, repository="org/other")
        self.assertEqual(self.request("admin", catalog=True, body=dict(changed, action="update"))[0], 200)
        self.assertEqual(self.request("admin", catalog=True)[1]["items"], [changed])

    def test_git_opt_out_and_memory_mode_do_not_load_disk_catalog(self):
        with patch.dict(os.environ, self.env):
            os.environ.pop("CONTROL_PLANE_GIT_CONFIG", None)
            self.assertIsNone(main._build_git_backups(self.app.control_plane_service))
            os.environ.update(CONTROL_PLANE_REPOSITORY="sqlite", CONTROL_PLANE_GIT_ENABLED="false")
            self.assertIsNone(main._build_git_backups(self.app.control_plane_service))

    def test_explicit_static_git_config_stays_read_only(self):
        config = dict(self.config)
        del config["catalog_dir"]
        path = Path(self.env["CONTROL_PLANE_GIT_CONFIG"])
        path.write_text(json.dumps(config))
        with patch.dict(os.environ, dict(self.env, CONTROL_PLANE_REPOSITORY="sqlite")):
            self.server.application = self.app = main.build_application()
        self.addCleanup(self.app.git_backups.stop)
        self.assertFalse(self.request("admin", catalog=True)[1]["enabled"])
        self.assertEqual({r["id"] for r in self.request("admin")[1]}, {"gh", "az"})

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

    def profile_item(self):
        cp = self.app.control_plane_service
        self.remote = self.root / "remote"
        password = cp.create_secret("restic", "storage_profiles", "generic", "lab-secret")
        conf = cp.create_secret("rclone.conf", "storage_profiles", "file", "[lab]\ntype = local\n")
        profile = cp.create_storage_profile(
            "Git lab", "rclone", environment={"RESTIC_REPOSITORY": "rclone:lab:" + self.remote.as_posix()},
            secret_refs={"RESTIC_PASSWORD": password.id},
            file_secret_refs={"/run/secrets/rclone.conf": conf.id})
        policy = cp.create_retention_policy("Last only", keep_last=1, prune=False)
        return dict(id="web", provider="github", repository="org/web", credential="", cron=None,
                    storage_profile_id=profile.id, retention_policy_id=policy.id)

    def test_profiles_require_valid_references_and_never_publish_secrets(self):
        item = self.profile_item()
        for key in ("storage_profile_id", "retention_policy_id"):
            bad = dict(item, action="create", **{key: "missing"})
            self.assertEqual(self.request("admin", catalog=True, body=bad)[0], 400)
        self.assertEqual(self.request("admin", catalog=True, body=dict(item, action="create"))[0], 200)
        catalog = self.request("admin", catalog=True)[1]
        self.assertEqual(catalog["storage_profiles"], [{"id": item["storage_profile_id"], "name": "Git lab"}])
        self.assertEqual(catalog["retention_policies"][0]["name"], "Last only")
        self.assertNotIn("lab-secret", str(catalog))
        self.assertNotIn("rclone:lab", str(catalog))
        self.assertEqual(self.request("viewer")[1][-1]["storage_name"], "Git lab")

    @unittest.skipUnless(shutil.which("rclone") and shutil.which("restic"), "rclone and Restic required")
    def test_real_profile_retention_is_scoped(self):
        item = self.profile_item()
        lane = self.app.git_backups
        self.assertTrue(lane.change(dict(item, action="create")))
        self.assertTrue(lane.change(dict(item, action="create", id="audit", retention_policy_id=None)))
        run = ["restic", "--no-cache", "-r", str(self.remote)]
        env = dict(os.environ, RESTIC_PASSWORD="lab-secret")
        subprocess.check_call(run + ["init"], env=env)
        for label in ("git:other", "git:other"):
            subprocess.check_call(run + ["backup", "--host", "vaultline-git", "--tag", label,
                                         str(self.token)], env=env)
        mirror = lane.cache / (lane.sources["web"][0].key + ".git")
        mirror.mkdir(parents=True)
        with patch("src.control_plane.infrastructure.git_snapshot.acquire", return_value=mirror):
            (mirror / "file").write_text("audit")
            lane._execute("audit")
            before = self.recovery(name="audit")[1]["items"]
            self.assertEqual(len(before), 1)
            self.assertEqual(self.recovery(name="web")[1]["items"], [])
            for value in ("one", "two"):
                (mirror / "file").write_text(value)
                lane._execute("web")
                self.assertEqual(lane.status["web"]["state"], "success", lane.status["web"])
        records = json.loads(subprocess.check_output(run + ["snapshots", "--json"], env=env))
        self.assertEqual(sum("git:other" in r["tags"] for r in records), 2)
        self.assertEqual(len(records), 4)
        self.assertEqual(self.recovery(name="audit")[1]["items"], before)
        self.assertEqual(len(self.recovery(name="web")[1]["items"]), 1)

    def recovery(self, suffix="", role="operator", method="GET", name="gh", body=None):
        auth = self.app.auth_service
        cookie = "cp_session=" + auth.issue_session_token(auth.get_user(role))
        conn = http.client.HTTPConnection(*self.address, timeout=60)
        try:
            conn.request(method, f"/api/v1/git-backups/{name}/snapshots{suffix}", json.dumps(body or {}) if method == "POST" else None,
                         {"Cookie": cookie, "Content-Type": "application/json"})
            response = conn.getresponse()
            data = response.read()
            return response.status, data if data.startswith(b"PK") else json.loads(data)
        finally:
            conn.close()

    @unittest.skipUnless(shutil.which("git") and shutil.which("restic"), "Git and Restic required")
    def test_scoped_history_downloads_and_isolated_restore(self):
        lane = self.app.git_backups
        source = lane.sources["gh"][0]
        mirror = lane.cache / (source.key + ".git")
        checkout = self.root / "checkout"
        checkout.mkdir()
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        def git(*args):
            subprocess.check_output(["git", *args], cwd=checkout, env=env)
        git("init", "-b", "main")
        (self.root / "password").write_text("disposable")
        subprocess.check_output(["restic", "init"], env=dict(env, **lane.destination))
        with patch("src.control_plane.infrastructure.git_snapshot.acquire", return_value=mirror):
            for text in ("initial", "updated"):
                (checkout / "README").write_text(text)
                git("add", ".")
                git("-c", "user.name=lab", "-c", "user.email=lab@example.org", "commit", "-m", text)
                if not mirror.exists():
                    git("clone", "--mirror", str(checkout), str(mirror))
                else:
                    git("-C", str(mirror), "fetch")
                lane._execute("gh")
                self.assertEqual(lane.status["gh"]["state"], "success")
        status, history = self.recovery(role="viewer")
        self.assertEqual(status, 200)
        latest, old = [row["id"] for row in history["items"]]
        self.assertNotEqual(latest, old)
        self.assertEqual(self.recovery("/latest/code", "viewer")[0], 403)
        self.assertEqual(self.recovery("/latest/restore", "viewer", "POST")[0], 403)
        self.assertEqual(self.recovery("/" + old + "/mirror", name="az")[0], 404)
        for ref, text in (("latest", b"updated"), (old, b"initial")):
            with zipfile.ZipFile(io.BytesIO(self.recovery("/" + ref + "/code")[1])) as archive:
                self.assertEqual(archive.read("README"), text)
                self.assertNotIn(".git/config", archive.namelist())
            code, download = self.recovery("/" + ref + "/mirror")
            self.assertEqual(code, 200, download if code != 200 else "")
            with zipfile.ZipFile(io.BytesIO(download)) as archive:
                self.assertIn("gh.git/HEAD", archive.namelist())
        code, restored = self.recovery("/" + old + "/restore", method="POST")
        self.assertEqual(code, 200)
        path = lane.cache / "restored" / restored["directory"]
        self.assertEqual(subprocess.check_output(["git", "-C", str(path), "show", "HEAD:README"]), b"initial")
        self.assertEqual(subprocess.check_output(["git", "-C", str(mirror), "show", "HEAD:README"]), b"updated")
        self.assertFalse(list(lane.cache.glob("export-*")))

    def test_admin_connection_probe_does_not_save_or_expose_tokens(self):
        cp, lane = self.app.control_plane_service, self.app.git_backups
        key = cp.create_secret("Az", "git:azure", "generic", "test-private")
        body = dict(repository="https://org@dev.azure.com/org/proj/_git/app",
                    provider="azure", credential="secret:" + key.id)
        def probe(role, **changes):
            return self.request(role, "check", body=dict(body, **changes))
        with patch.object(git_backups.Budget, "run", return_value=b"") as run:
            for role in ("viewer", "operator"):
                self.assertEqual(probe(role)[0], 403)
            self.assertEqual(probe("admin", credential="")[0], 400)
            self.assertEqual(probe("admin", repository="https://other.invalid/org/p/_git/app")[0], 400)
            self.assertEqual(probe("admin", token="inline")[0], 400)
            run.assert_not_called()
            self.assertEqual(probe("admin"), (200, {"repository": "org/proj/app"}))
            self.assertEqual(run.call_args.args[0], ["git", "ls-remote", "--", "https://dev.azure.com/org/proj/_git/app", "HEAD"])
            self.assertIn("Authorization: Basic " + base64.b64encode(b"vaultline:test-private").decode(),
                          run.call_args.args[1].values())
            run.side_effect = git_backups.BackupError("test-private")
            status, result = probe("admin")
            self.assertEqual(status, 502)
            self.assertNotIn("test-private", str(result))
            self.assertFalse(lane.catalog_path.exists())
            self.assertFalse(lane.cache.exists())

    def test_cloud_secrets_and_clone_urls(self):
        cp, lane = self.app.control_plane_service, self.app.git_backups
        for provider, url, slug in [
            ("azure", "https://Team@dev.azure.com/Team/My%20Project/_git/app", "Team/My Project/app"),
            ("github", "https://github.com/team/site.git", "team/site"),
        ]:
            for scope in ("git:", "git-restore:"):
                secret = cp.create_secret(scope + provider, scope + provider, "generic", "fixture-pat")
                catalog = lane.catalog()
                alias = next(c["alias"] for c in catalog["credentials"] if c.get("name") == secret.name)
                self.assertIn(secret.id, [c["id"] for c in catalog["restore_credentials"]])
                item = dict(id=secret.id, provider=provider, repository=url, credential=alias, cron=None)
                self.assertEqual(self.request("admin", catalog=True, body=dict(item, action="create"))[0], 200)
                self.assertEqual(lane.managed[secret.id]["repository"], slug)
                self.assertNotIn("fixture-pat", lane.catalog_path.read_text())
                with patch.object(git_backups, "snapshot", return_value="abcdef12") as backup:
                    lane._execute(secret.id)
                    self.assertEqual(backup.call_args.args[1], "fixture-pat")
                other = dict(item, action="update", provider="github" if provider == "azure" else "azure",
                             repository="team/site" if provider == "azure" else "team/proj/app")
                self.assertEqual(self.request("admin", catalog=True, body=other)[0], 400)
        reboot = git_backups.GitBackups(self.config, cp)
        self.addCleanup(reboot.stop)
        self.assertEqual(lane.managed, reboot.managed)

    def test_generic_git_scoped_catalog_backup_and_restore(self):
        from src.control_plane.application.services import git_cross_restore as cross
        from src.control_plane.infrastructure.git_recovery import GitRecovery
        cp, lane = self.app.control_plane_service, self.app.git_backups
        for index, url in enumerate(("https://scm.example.org/scm/repo/org/site.git",
                                     "ssh://git@scm.example.org:2222/org/site.git")):
            fields = (dict(private_key="-----BEGIN OPENSSH PRIVATE KEY-----dummy-key", host_key="ssh-ed25519 AAAA")
                      if index else dict(username="bot", password="dummy-key"))
            value = json.dumps(dict(url=url, **fields))
            name = "site" + str(index)
            read = cp.create_secret(name, "git-read:generic", "generic", value)
            write = cp.create_secret(name + "-write", "git-restore:generic", "generic", value)
            body = dict(action="create", id=name, provider="generic", repository=url, credential=read.id, cron=None)
            for bad in (dict(body, credential=write.id), dict(body, repository=url + "2")):
                self.assertEqual(self.request("admin", catalog=True, body=bad)[0], 400)
            self.assertEqual(self.request("admin", catalog=True, body=body)[0], 200)
            catalog = lane.catalog()
            self.assertNotIn("dummy-key", str(catalog) + lane.catalog_path.read_text())
            self.assertIn(read.id, [entry["alias"] for entry in catalog["credentials"]])
            self.assertIn(write.id, [entry["id"] for entry in catalog["restore_credentials"]])
            with patch.object(git_backups, "snapshot", return_value="abc12345") as backup:
                lane._execute(name)
                self.assertEqual(backup.call_args.args[1], value)
                cp.update_secret(read.id, plaintext=json.dumps(dict(url=url + "2", **fields)))
                lane._execute(name)
                self.assertEqual(lane.status[name]["state"], "failed")
                backup.assert_called_once()
            with patch.object(GitRecovery, "restore", return_value=("a"*64, self.root)), \
                    patch.object(cross, "GitTransfer") as transfer:
                transfer.return_value.validate.return_value = {"branches": 1, "tags": 0, "branch": "main"}
                target = dict(provider="generic", repository=url, secret_id=write.id)
                for bad in (dict(target, secret_id=read.id), dict(target, repository=url + "2")):
                    self.assertEqual(self.recovery("/latest/cross-check", "admin", "POST", body=bad)[0], 400)
                self.assertFalse(transfer.called)
                status, plan = self.recovery("/latest/cross-check", "admin", "POST", body=target)
                self.assertEqual(status, 200, plan)
                status, _ = self.recovery("/" + plan["snapshot_id"] + "/cross-restore", "admin", "POST",
                                          body=dict(ticket=plan["ticket"], confirm=url))
                self.assertEqual(status, 200)
                transfer.return_value.publish.assert_called_once()

    def test_cross_restore_admin_scope_confirmation_and_recheck(self):
        cp = self.app.control_plane_service
        secret = cp.create_secret("Azure backup", "git-restore:azure", "generic", "dummy-write")
        wrong = cp.create_secret("GitHub backup", "git-restore:github", "generic", "other-token")
        catalog = self.request("admin", catalog=True)[1]
        self.assertEqual({s["id"] for s in catalog["restore_credentials"]}, {secret.id, wrong.id})
        self.assertNotIn("dummy-write", str(catalog))
        target = dict(provider="azure", repository="org/team/recovered", secret_id=secret.id)
        def check(data, actor="admin"):
            return self.recovery("/latest/cross-check", actor, "POST", body=data)

        def publish(ticket, ref="a"*64, actor="admin"):
            return self.recovery("/" + ref + "/cross-restore", actor, "POST",
                                 body={"ticket": ticket, "confirm": target["repository"]})

        from src.control_plane.application.services import git_cross_restore as cross
        from src.control_plane.infrastructure.git_recovery import GitRecovery
        with patch.object(GitRecovery, "restore", return_value=("a"*64, self.root)) as restore, \
                patch.object(cross, "GitTransfer") as transfer:
            transfer.return_value.validate.return_value = {"branches": 2, "tags": 1, "branch": "main"}
            for role in ("viewer", "operator"):
                self.assertEqual(check(target, role)[0], 403)
                self.assertEqual(publish("invalid", actor=role)[0], 403)
            for bad in (dict(target, secret_id=wrong.id), dict(target, provider="github"),
                        dict(target, repository="https://bad"), dict(target, token="raw")):
                self.assertEqual(check(bad)[0], 400)
            self.assertFalse(transfer.called)
            self.assertEqual(publish("invalid")[0], 409)
            code, preview = check(target)
            self.assertEqual(code, 200)
            self.assertEqual(preview["snapshot_id"], "a"*64)
            self.assertNotIn("dummy-write", str(preview))
            transfer.return_value.publish.assert_not_called()
            self.assertEqual(publish(preview["ticket"], "b"*64)[0], 409)
            ticket = check(target)[1]["ticket"]
            self.assertEqual(publish(ticket)[0], 200)
            self.assertEqual(restore.call_args.args[0], "a"*64)
            self.assertEqual(publish(ticket)[0], 409)
            transfer.return_value.publish.assert_called_once()
            ticket = check(target)[1]["ticket"]
            transfer.return_value.validate.side_effect = cross.Occupied("nonempty")
            self.assertEqual(publish(ticket)[0], 409)
            transfer.return_value.publish.assert_called_once()
            self.assertFalse(list(self.app.git_backups.cache.glob("cross-*")))

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("git", "git-lfs", "restic")), "Git, LFS and Restic required")
    def test_cross_restore_from_restic_both_ways_without_workers(self):
        from src.control_plane.application.services import git_cross_restore as cross
        cp = self.app.control_plane_service
        lane = self.app.git_backups
        (self.root / "password").write_text("disposable")
        subprocess.check_output(["restic", "init"], env=dict(os.environ, **lane.destination))
        checkout = self.root / "fixture"
        checkout.mkdir()
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="file")
        def git(*args, cwd=checkout):
            return subprocess.check_output(["git", *args], cwd=cwd, env=env).strip()

        git("init", "-b", "main")
        (checkout / "README").write_text("from snapshot")
        git("add", ".")
        git("-c", "user.name=lab", "-c", "user.email=lab@example.org", "commit", "-m", "snapshot")
        git("tag", "release")
        git("update-ref", "refs/pull/7/head", "HEAD")
        expected = git("rev-parse", "HEAD")
        generic = "https://scm.example.org/org/source.git"
        read = cp.create_secret("reader", "git-read:generic", "generic",
                                json.dumps(dict(url=generic, username="reader", password="fixture")))
        lane.change(dict(action="create", id="other", repository=generic, provider="generic",
                         credential=read.id, cron=None))
        new_target = cross.destination
        def local_destination(*args):
            target = new_target(*args)
            if target.provider == "generic":
                original = target.environment
                def local_env(*args, **kwargs):
                    settings = original(*args, **kwargs)
                    target.url = remote.as_uri()
                    settings.update(GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_COUNT="0")
                    settings.pop("GIT_SSH_COMMAND", None)
                    return settings
                target.environment = local_env
                return target
            target.url = remote.as_uri()
            settings = target.environment("")
            settings.update(GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_COUNT="0")
            target.environment = lambda _: settings
            return target

        with patch.object(cp, "dispatch_backup_for_target") as dispatch, \
                patch.object(cross, "destination", side_effect=local_destination):
            for name in ("gh", "az", "other"):
                mirror = lane.cache / (lane.sources[name][0].key + ".git")
                git("clone", "--mirror", str(checkout), str(mirror))
                git("remote", "set-url", "origin", "https://offline.invalid", cwd=mirror)
                with patch("src.control_plane.infrastructure.git_snapshot.acquire", return_value=mirror):
                    lane._execute(name)
                mirror.rename(self.root / (name + ".offline"))
                targets = [("azure", "org/team/recovered"), ("github", "org/recovered")]
                if name == "other":
                    targets = [("generic", "https://scm.example.org/org/recovered.git")]
                for provider, repository in targets:
                    remote = self.root / (name + provider + ".git")
                    git("init", "--bare", str(remote))
                    value = (json.dumps(dict(url=repository, username="writer", password="fixture"))
                             if provider == "generic" else "lab-token")
                    secret = cp.create_secret(name + provider, "git:" + provider, "generic", value)
                    request = dict(provider=provider, repository=repository, secret_id=secret.id)
                    status, plan = self.recovery("/latest/cross-check", "admin", "POST", name, request)
                    self.assertEqual(status, 200, plan)
                    self.assertEqual(git("ls-remote", remote.as_uri()), b"")
                    status, result = self.recovery("/" + plan["snapshot_id"] + "/cross-restore", "admin",
                                                   "POST", name, dict(ticket=plan["ticket"], confirm=repository))
                    self.assertEqual(status, 200, result)
                    self.assertEqual(git("rev-parse", "refs/heads/main", cwd=remote), expected)
                    self.assertEqual(git("rev-parse", "refs/tags/release", cwd=remote), expected)
                    self.assertNotIn(b"refs/pull", git("show-ref", cwd=remote))
                    self.assertFalse(list(lane.cache.glob("cross-*")))
            dispatch.assert_not_called()

    def test_bad_config(self):
        for key, value in [("max_cache_bytes", 0), ("timeout_seconds", -1),
                           ("sources", self.config["sources"] * 2), ("repository", self.config["cache"])]:
            with self.assertRaises(ValueError):
                git_backups.GitBackups({**self.config, key: value})
