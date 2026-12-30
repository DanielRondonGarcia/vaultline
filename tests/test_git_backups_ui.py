"""Offline browser test of the real SPA; optional Playwright + Chromium."""
import json
import unittest
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipUnless(sync_playwright, "Playwright is not installed")
class GitView(unittest.TestCase):
    def test_management_and_roles(self):
        ui = Path(__file__).resolve().parents[1] / "src/control_plane/ui"
        self.assertTrue('id: "gitbackups"' in (ui / "index.html").read_text(encoding="utf-8"))
        with sync_playwright() as pw:
            if not Path(pw.chromium.executable_path).exists():
                self.skipTest("Chromium is not installed")
            browser = pw.chromium.launch()
            page = browser.new_page()
            page.set_default_timeout(4000)
            errors, posts, items, transfers, secrets = [], [], [], [], []
            page.on("pageerror", lambda error: errors.append(str(error)))
            role = "admin"
            state = "idle"
            configured = False

            def respond(route):
                nonlocal state
                request = route.request
                path = request.url.split("?", 1)[0].removeprefix("http://vaultline.test")
                if path == "/":
                    return route.fulfill(path=ui / "index.html", content_type="text/html; charset=utf-8")
                if path.startswith("/styles/") and (ui / path[1:]).is_file():
                    return route.fulfill(path=ui / path[1:], content_type="text/css")
                data = {"items": []}
                if path == "/api/v1/auth/me":
                    data = {"username": role, "role": role}
                elif path == "/api/v1/secrets" and request.method == "POST":
                    secrets.append(request.post_data_json)
                    data = {"id": "new-" + str(len(secrets)), "name": request.post_data_json["name"]}
                elif path == "/api/v1/git-backups/check":
                    self.assertEqual(request.post_data_json["credential"], "secret:new-1")
                    data = {"repository": "org/Team Project/api"}
                elif path == "/api/v1/git-backups/catalog":
                    self.assertEqual(role, "admin")
                    if request.method == "POST":
                        body = request.post_data_json
                        posts.append(body.copy())
                        action = body.pop("action")
                        items[:] = [] if action == "delete" else [body]
                    data = {"enabled": True, "items": items, "credentials": [
                             {"alias": "secret:gh-write", "provider": "github", "name": "GitHub DR"},
                             {"alias": "team", "provider": "azure"},
                             {"alias": "other", "provider": "azure"},
                             {"alias": "read", "provider": "generic", "name": "SCM read"}] if configured else [],
                            "restore_credentials": [{"id": "gh-write", "provider": "github", "name": "GitHub DR"},
                                                    {"id": "az-write", "provider": "azure", "name": "Azure DR"},
                                                    {"id": "write", "provider": "generic", "name": "SCM write"}],
                            "storage_profiles": [{"id": "cloud", "name": "Cloud Store"}],
                            "retention_policies": [{"id": "daily", "name": "Daily"}], "legacy": True}
                elif path.endswith("/snapshots"):
                    start = 25 if "offset=25" in request.url else 0
                    data = {"total": 26, "items": [{"id": f"{i:064x}", "time": "2026-12-22T00:00:00Z"}
                                                  for i in range(start, min(start + 25, 26))]}
                elif path.endswith("/cross-check"):
                    self.assertEqual(request.method, "POST")
                    transfers.append(request.post_data_json)
                    data = {"ticket": "once", "snapshot_id": "a" * 64, "branches": 3, "tags": 2,
                            "branch": "main", "repository": request.post_data_json["repository"]}
                elif path.endswith("/cross-restore"):
                    self.assertIn("a" * 64, path)
                    transfers.append(request.post_data_json)
                    data = {"branches": 3, "tags": 2}
                elif path == "/api/v1/git-backups":
                    data = [{**item, "state": state} for item in items]
                elif path == "/api/v1/git-backups/api/run":
                    self.assertEqual(request.method, "POST")
                    state = "running"
                    data = {"state": "queued"}
                return route.fulfill(json=data)

            page.route("**/*", respond)
            page.goto("http://vaultline.test/#/gitbackups")
            page.locator("#gitAdd").click()
            self.assertFalse(page.locator("#gitCredential").is_visible())
            self.assertEqual(page.locator("#gitCredential").input_value(), "")
            self.assertTrue(page.locator("#gitSave").is_enabled())
            page.locator("#gitProvider").select_option("azure")
            self.assertTrue(page.locator("#gitSave").is_disabled())
            self.assertTrue(page.locator("#gitCheck").is_disabled())
            self.assertTrue(page.locator("#gitCreateSecret").is_visible())
            configured = True
            page.reload()
            page.locator("#gitAdd").click()
            page.locator("#gitId").fill("api")
            self.assertFalse(page.locator("#gitCredential").is_visible())
            self.assertEqual(page.locator("#gitCredential").input_value(), "secret:gh-write")
            self.assertFalse(page.locator("#gitCreateSecret").is_visible())
            page.locator("#gitPublic").check()
            self.assertEqual(page.locator("#gitCredential").input_value(), "")
            page.locator("#gitProvider").select_option("azure")
            self.assertTrue(page.locator("#gitCredential").is_visible())
            self.assertEqual(page.locator("#gitCredential").input_value(), "")
            page.locator("#gitRepository").fill("https://org@dev.azure.com/org/Team%20Project/_git/api")
            page.locator("#gitCreateSecret").click()
            page.locator("#inlineName").fill("Azure")
            page.locator("#inlineToken").fill("test-private")
            page.locator("#inlineSave").click()
            page.locator("#gitCheck").click()
            page.get_by_text("Lectura verificada: org/Team Project/api", exact=True).wait_for()
            self.assertEqual(secrets[0]["scope"], "git:azure")
            self.assertEqual(page.locator("#gitId").input_value(), "api")
            page.locator("#gitCredential").select_option("team")
            page.locator("#gitStorage").select_option("cloud")
            page.locator("#gitPolicy").select_option("daily")
            page.locator("#gitSave").click()
            page.locator('[data-git="edit"]').click()
            page.locator("#gitCron").fill("0 2 * * *")
            page.locator("#gitSave").click()
            page.get_by_text("0 2 * * *", exact=True).wait_for()
            self.assertEqual(posts[-1]["credential"], "team")
            self.assertEqual(posts[-1]["storage_profile_id"], "cloud")
            self.assertEqual(posts[-1]["retention_policy_id"], "daily")
            self.assertNotIn("token", json.dumps(posts))
            role = "viewer"
            page.set_viewport_size({"width": 390, "height": 844})
            page.reload()
            page.get_by_text("org/Team Project/api", exact=True).wait_for()
            self.assertEqual(page.locator("#gitAdd,[data-git]").count(), 0)
            page.locator("[data-history]").click()
            page.locator("#gitVersions").get_by_text("Siguiente").wait_for()
            self.assertEqual(page.locator("#gitSnapshot").get_attribute("title"), f"{0:064x}")
            page.locator("#gitSnapshot").select_option(f"{3:064x}")
            page.get_by_text("Ver ID completo", exact=True).click()
            self.assertEqual(page.locator("#gitSnapshotId code").inner_text(), f"{3:064x}")
            self.assertEqual(page.locator("#gitHistory a").count(), 0)
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
            role = "operator"
            page.reload()
            page.locator('[data-git="run"]').click()
            page.get_by_text("En curso", exact=True).wait_for()
            self.assertTrue(page.locator('[data-git="run"]').is_disabled())
            self.assertEqual(page.locator('[data-git="edit"]').count(), 0)
            page.locator("[data-history]").click()
            page.locator('#gitHistory a[href*="/latest/code"]').wait_for()
            self.assertEqual(page.locator("[data-restore]").count(), 0)
            role, state = "admin", "success"
            page.reload()
            page.on("dialog", lambda dialog: dialog.accept())
            page.locator("[data-history]").click()
            page.locator('#gitHistory a[href*="/latest/code"]').wait_for()
            self.assertEqual(page.locator("[data-restore]").count(), 1)
            self.assertEqual(page.locator("#gitHistory a").count(), 2)
            page.locator("#gitSnapshot").select_option(f"{9:064x}")
            page.locator('#gitHistory a[href*="/' + f"{9:064x}" + '/code"]').wait_for()
            self.assertEqual(page.locator("[data-restore]").get_attribute("data-restore"), f"{9:064x}")
            page.get_by_role("button", name="Siguiente", exact=True).click()
            page.locator('#gitHistory a[href*="/' + f"{25:064x}" + '/mirror"]').wait_for()
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
            page.get_by_role("button", name="Anterior", exact=True).click()
            page.locator('#gitHistory a[href*="/latest/code"]').wait_for()
            page.locator("#gitHistory [data-restore]").first.click()
            page.locator("#scmProvider").select_option("azure")
            self.assertFalse(page.locator("#scmSecret").is_visible())
            self.assertEqual(page.locator("#scmSecret").input_value(), "az-write")
            page.locator("#scmProvider").select_option("github")
            self.assertEqual(page.locator("#scmSecret").input_value(), "gh-write")
            self.assertFalse(page.locator("#scmSecret").is_visible())
            page.locator("#scmRepo").fill("example/api-backup")
            self.assertEqual(page.locator("#scmProject").count(), 0)
            self.assertEqual(page.locator("#scmSecret option").count(), 2)
            page.locator("#scmValidate").click()
            page.locator("#scmConfirm").wait_for()
            self.assertTrue(page.locator("#scmPublish").is_disabled())
            page.locator("#scmConfirm").fill("example/api-backup")
            page.locator("#scmPublish").click()
            page.get_by_text("Restauración verificada", exact=False).wait_for()
            self.assertEqual(transfers, [{"secret_id": "gh-write", "provider": "github",
                                          "repository": "example/api-backup"},
                                         {"ticket": "once", "confirm": "example/api-backup"}])
            page.locator("#scmClose").click()
            page.locator('[data-git="delete"]').click()
            page.get_by_text("No hay repositorios configurados.", exact=True).wait_for()
            self.assertEqual([post["action"] for post in posts], ["create", "update", "delete"])
            page.locator("#gitAdd").click()
            page.locator("#gitId").fill("web-site")
            page.locator("#gitPublic").check()
            page.locator("#gitRepository").fill("example/web")
            page.locator("#gitSave").click()
            page.get_by_text("example/web", exact=True).wait_for()
            self.assertEqual(posts[-1]["provider"], "github")
            self.assertEqual(posts[-1]["credential"], "")
            page.locator('[data-git="edit"]').click()
            self.assertTrue(page.locator("#gitPublic").is_checked())
            self.assertEqual(page.locator("#gitCredential").input_value(), "")
            page.locator("#gitProvider").select_option("azure")
            page.locator("#gitProvider").select_option("github")
            with page.expect_request(lambda r: r.url.endswith("/catalog") and r.method == "POST") as update:
                page.locator("#gitSave").click()
            self.assertEqual(update.value.post_data_json["credential"], "")
            page.locator("#gitForm").wait_for(state="detached")
            page.locator("#gitFilter").select_option("azure")
            page.get_by_text("No hay coincidencias.", exact=True).wait_for()
            page.locator("#gitFilter").select_option("")
            page.locator("#gitSearch").fill("WEB-SITE")
            page.get_by_text("example/web", exact=True).wait_for()
            page.locator("[data-history]").click()
            page.locator("#gitHistory [data-restore]").last.click()
            page.locator("#scmProvider").select_option("github")
            page.locator("#scmRepo").fill("EXAMPLE/web")
            page.locator("#scmValidate").click()
            page.get_by_text("Elige un repositorio distinto del origen.").wait_for()
            page.locator("#scmProvider").select_option("azure")
            page.locator("#scmRepo").fill("org/New Project/api")
            page.locator("#scmClose").click()
            self.assertEqual(len(transfers), 2)
            page.locator("#gitSearch").fill("")
            page.locator("#gitAdd").click()
            page.locator("#gitId").fill("scm")
            page.locator("#gitProvider").select_option("generic")
            url = "https://scm.example.org/scm/repo/team/site.git"
            page.locator("#gitRepository").fill(url)
            page.locator("#gitCredential").select_option("read")
            page.locator("#gitSave").click()
            page.get_by_text(url, exact=True).wait_for()
            self.assertEqual(posts[-1]["credential"], "read")
            page.locator("#gitFilter").select_option("generic")
            page.locator("[data-history]").click()
            page.locator("[data-restore]").click()
            page.locator("#scmProvider").select_option("generic")
            self.assertEqual(page.locator("#scmOwner").count(), 0)
            target = url.replace("site.git", "Site.git")
            page.locator("#scmRepo").fill(target)
            page.locator("#scmCreateSecret").click()
            page.locator("#inlineName").fill("Generic")
            page.locator("#inlineGitUser").fill("bot")
            page.locator("#inlineGitPassword").fill("fixture")
            page.locator("#inlineSave").click()
            page.locator("#scmSecret option[value=new-2]").wait_for(state="attached")
            self.assertEqual(page.locator("#scmSecret").input_value(), "new-2")
            page.locator("#scmSecret").select_option("write")
            page.locator("#scmValidate").click()
            page.locator("#scmConfirm").wait_for()
            self.assertEqual(transfers[-1], dict(provider="generic", repository=target, secret_id="write"))
            page.locator("#scmClose").click()
            page.goto("http://vaultline.test/#/secrets")
            page.get_by_text("Crear secreto", exact=True).first.click()
            page.locator("#secName").fill("SCM reader")
            page.locator("#secType").select_option("git:generic")
            self.assertFalse(page.locator("#secPlaintext").is_visible())
            page.locator("#secGitUrl").fill(url)
            page.locator("#secGitUser").fill("bot")
            page.locator("#secGitPassword").fill("fixture")
            page.locator("#createSecretForm button").click()
            page.wait_for_function("!document.querySelector('#secName').value")
            self.assertEqual(secrets[-1]["scope"], "git:generic")
            self.assertEqual(json.loads(secrets[-1]["plaintext"]), dict(url=url, username="bot", password="fixture"))
            if not page.locator("#secType").is_visible():
                page.get_by_text("Crear secreto", exact=True).first.click()
            page.locator("#secName").fill("SCM writer")
            page.locator("#secType").select_option("git:generic")
            page.locator("#secGitUrl").fill("ssh://git@scm.example.org:2222/team/recovered.git")
            page.locator("#secGitHost").fill("ssh-ed25519 AAAA")
            page.locator("#secGitKey").fill("-----BEGIN OPENSSH PRIVATE KEY-----fixture")
            page.locator("#createSecretForm button").click()
            page.wait_for_function("!document.querySelector('#secName').value")
            self.assertEqual(secrets[-1]["scope"], "git:generic")
            self.assertEqual(json.loads(secrets[-1]["plaintext"])["host_key"], "ssh-ed25519 AAAA")
            self.assertEqual(errors, [])
            browser.close()
