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
            errors, posts, items, transfers = [], [], [], []
            page.on("pageerror", lambda error: errors.append(str(error)))
            role = "admin"
            state = "idle"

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
                elif path == "/api/v1/git-backups/catalog":
                    self.assertEqual(role, "admin")
                    if request.method == "POST":
                        body = request.post_data_json
                        posts.append(body.copy())
                        action = body.pop("action")
                        items[:] = [] if action == "delete" else [body]
                    data = {"enabled": True, "items": items, "credentials": [{"alias": "team", "provider": "azure"}],
                            "restore_credentials": [{"id": "gh-write", "provider": "github", "name": "GitHub DR"},
                                                    {"id": "az-write", "provider": "azure", "name": "Azure DR"}],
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
            page.locator("#gitId").fill("api")
            page.locator("#gitProvider").select_option("azure")
            page.locator("#gitRepository").fill("org/Team Project/api")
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
            page.locator("#scmSecret").select_option("az-write")
            page.locator("#scmProvider").select_option("github")
            self.assertEqual(page.locator("#scmSecret").input_value(), "")
            page.locator("#scmOwner").fill("example")
            page.locator("#scmRepo").fill("api-backup")
            self.assertEqual(page.locator("#scmProject").count(), 0)
            self.assertEqual(page.locator("#scmSecret option").count(), 2)
            page.locator("#scmSecret").select_option("gh-write")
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
            page.locator("#gitRepository").fill("example/web")
            page.locator("#gitSave").click()
            page.get_by_text("example/web", exact=True).wait_for()
            self.assertEqual(posts[-1]["provider"], "github")
            self.assertEqual(posts[-1]["credential"], "")
            page.locator("#gitFilter").select_option("azure")
            page.get_by_text("No hay coincidencias.", exact=True).wait_for()
            page.locator("#gitFilter").select_option("")
            page.locator("#gitSearch").fill("WEB-SITE")
            page.get_by_text("example/web", exact=True).wait_for()
            page.locator("[data-history]").click()
            page.locator("#gitHistory [data-restore]").last.click()
            page.locator("#scmProvider").select_option("github")
            page.locator("#scmSecret").select_option("gh-write")
            page.locator("#scmOwner").fill("EXAMPLE")
            page.locator("#scmRepo").fill("web")
            page.locator("#scmValidate").click()
            page.get_by_text("Elige un repositorio distinto del origen.").wait_for()
            page.locator("#scmProvider").select_option("azure")
            page.locator("#scmProject").fill("New Project")
            page.locator("#scmSecret").select_option("az-write")
            page.locator("#scmClose").click()
            self.assertEqual(len(transfers), 2)
            self.assertEqual(errors, [])
            browser.close()
