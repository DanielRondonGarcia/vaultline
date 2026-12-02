"""Control Plane UI surface for manual backup versions (T6, S1/S3-S6).

The acceptance runs the real Control Plane (memory-mode ``build_application``
wiring) over real HTTP, requests the real shipped ``index.html`` from the
running server and asserts the manual backups contract:

- the "Backups manuales" menu item is present for admin/operator and filtered
  out for viewers (the served ``NAV_ITEMS`` entries are rendered through the
  shipped ``renderSidebar``/``renderTopbar`` evaluated in Node against the
  served source);
- the upload form posts ``application/octet-stream`` with the canonical
  base64url ``X-Manual-Backup-Metadata`` header, enforces the 16 MiB ceiling
  client-side with a clear message, and shows the server's 202 queued
  ``job_id`` state;
- version history rows render filename, uploader, timestamp, ticket, note and
  the correct download link from a real API response, newest first;
- disabled targets render read-only, admin management posts create/PATCH
  payloads with exactly the documented fields, and the retention-run button
  calls the admin-only dispatch route;
- no configuration content, snapshot identities or job log lines are ever
  rendered by the manual backups block.
"""

import base64
import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from src.control_plane.application.services.manual_backup_transfer_runtime import (
    resolve_manual_backup_repository_identity,
)
from src.control_plane.domain.manual_backup_versions import ManualBackupVersionRecord
from src.control_plane.domain.models import SecretRecord

import src.control_plane.main as main_module

MASTER_KEY = base64.urlsafe_b64encode(b"0" * 32).decode()
MANUAL_REPOSITORY = "rclone:manual-repo:manual-backups"
MANUAL_REPOSITORY_ALT = "rclone:manual-repo-alt:manual-backups"
SNAPSHOT_A = "a" * 64
SNAPSHOT_B = "b" * 64
SNAPSHOT_C = "c" * 64
MANUAL_MAX_BYTES = 16 * 1024 * 1024

# --- served UI extraction (Node evaluation of the shipped source only) -------

UI_EXTRACTS = {
    "icons": r"const ICONS = \{.*?\n    \};",
    "nav": r"const NAV_ITEMS = \[.*?\n    \];",
    "escape_html": r"function escapeHtml\(str\) \{.*?\n    \}",
    "fmt_date": r"function fmtDate\(ts\) \{.*?\n    \}",
    "empty_to_null": r"function emptyToNull\(v\) \{.*?\}",
    "with_btn_loading": r"async function withBtnLoading\(btn, asyncFn, loadingText\) \{.*?\n    \}",
    "route_view": r"function currentRouteView\(\) \{.*?\n    \}",
    "render_sidebar": r"function renderSidebar\(\) \{.*?\n    \}",
    "render_topbar": r"function renderTopbar\(\) \{.*?\n    \}",
    "manual_block": r"// === Manual backups \(T6\) ===.*?// === End manual backups \(T6\) ===",
}

HARNESS_PRELUDE = r'''
"use strict";
const fakeElement = (props = {}) => Object.assign({
  disabled: false,
  innerHTML: "",
  textContent: "",
  value: "",
  checked: false,
  files: [],
  style: {},
  addEventListener() {},
  reset() {},
  querySelectorAll: () => [],
  querySelector: () => null,
}, props);
const state = {
  currentView: "manualbackups",
  currentRole: "admin",
  currentUser: "admin1",
  manualTargets: [],
  workers: [],
  storageProfiles: [],
  retentionPolicies: [],
  systemVersion: "dev",
};
const apiRouterRegistry = {};
let apiRouter = () => ({ items: [] });
const apiGet = async path => {
  const response = apiRouter(path);
  if (response && response.error) throw Object.assign(new Error(response.error), { status: 400 });
  return response;
};
const apiPost = async (path, payload) => {
  const response = apiRouter(path, payload);
  if (response === undefined) throw new Error("no POST response for " + path);
  if (response && response.error) throw new Error(response.error);
  return response;
};
const apiPatch = async (path, payload) => {
  const response = apiRouter(path, payload);
  if (response === undefined) throw new Error("no PATCH response for " + path);
  if (response && response.error) throw new Error(response.error);
  return response;
};
const apiCalls = [];
'''


def extract(pattern, label, source):
    match = re.search(pattern, source, re.S)
    if match is None:
        raise AssertionError(f"UI source missing {label}: {pattern}")
    return match.group(0)


def run_node(script):
    return subprocess.run(
        ["node", "--input-type=commonjs", "--eval", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=40,
    )


def run_node_json(script):
    result = run_node(script)
    if result.returncode != 0:
        raise AssertionError(
            f"Node evaluation failed ({result.returncode}):\n{result.stderr}\n--- script ---\n{script}"
        )
    line = (result.stdout or "").strip()
    if not line:
        raise AssertionError(f"Node evaluation produced no output:\n{script}")
    return json.loads(line.splitlines()[-1])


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


class ManualBackupUIFixture(unittest.TestCase):
    """Real HTTP fixture against the memory-mode build_application wiring."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="manual-ui-http-")
        self.addCleanup(self.tmp.cleanup)
        users_path = Path(self.tmp.name) / "users.json"
        users_path.write_text(
            json.dumps(
                [
                    {"username": "admin1", "password": "pw-admin", "role": "admin"},
                    {"username": "operator1", "password": "pw-operator", "role": "operator"},
                    {"username": "viewer1", "password": "pw-viewer", "role": "viewer"},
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
                "CONTROL_PLANE_SESSION_KEY": "ui-test-session-key",
            }
        ):
            self.application = main_module.build_application()
        # The dashboard read-model lane is never started in this fixture, so
        # the legacy target list keeps its live behavior for this test.
        self.application.dashboard_read_service = None
        service = self.application.control_plane_service
        service.register_worker("worker-a", "worker-a-host", worker_id="worker-a")
        service.heartbeat("worker-a")
        secret = service.secret_repository.save(
            SecretRecord(
                name="manual-restic-password",
                scope="storage_profiles",
                secret_type="generic",
                ciphertext=service.secret_codec.encrypt("not-a-real-secret"),
            )
        )
        self.profile_id = service.create_storage_profile(
            name="profile-1",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY},
            secret_refs={"RESTIC_PASSWORD": secret.id},
        ).id
        alt_secret = service.secret_repository.save(
            SecretRecord(
                name="manual-restic-password-2",
                scope="storage_profiles",
                secret_type="generic",
                ciphertext=service.secret_codec.encrypt("not-a-real-secret"),
            )
        )
        self.alt_profile_id = service.create_storage_profile(
            name="profile-2",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": MANUAL_REPOSITORY_ALT},
            secret_refs={"RESTIC_PASSWORD": alt_secret.id},
        ).id
        self.policy_id = service.create_retention_policy(name="policy-1", keep_daily=7).id
        self.targets_service = self.application.manual_backup_target_service
        self.versions = self.application.manual_backup_download_service.versions
        self.target = self.targets_service.create_target(
            "admin1",
            "admin",
            name="edge-router",
            worker_id="worker-a",
            storage_profile_id=self.profile_id,
            retention_policy_id=self.policy_id,
            allowed_usernames=["operator1"],
            enabled=True,
        )
        self.disabled_target = self.targets_service.create_target(
            "admin1",
            "admin",
            name="legacy-router",
            worker_id="worker-a",
            storage_profile_id=self.alt_profile_id,
            retention_policy_id=None,
            allowed_usernames=["operator1"],
            enabled=False,
        )
        self._server = _TemporaryServer(self.application)
        self.addCleanup(self._server.stop)
        self.cookies = {
            name: "cp_session="
            + self.application.auth_service.issue_session_token(
                self.application.auth_service.get_user(name)
            )
            for name in ("admin1", "operator1", "viewer1")
        }
        self._ui_pages = {}

    # --- HTTP helpers ---------------------------------------------------------

    def request(self, method, path, body="unset", actor="admin1", content_type=None, headers=None):
        request_headers = dict(headers or {})
        if actor:
            request_headers["Cookie"] = self.cookies[actor]
        data = None
        if body != "unset":
            data = body if isinstance(body, bytes) else json.dumps(body)
            request_headers.setdefault("Content-Type", content_type or "application/json")
        elif content_type is not None:
            request_headers["Content-Type"] = content_type
        connection = http.client.HTTPConnection(*self._server.server.server_address, timeout=10)
        connection.request(method, path, data, request_headers)
        response = connection.getresponse()
        raw = response.read()
        payload = json.loads(raw) if raw.startswith(b"{") else raw.decode("utf-8", "replace")
        result = (response.status, payload, dict(response.getheaders()))
        connection.close()
        return result

    def raw_upload(self, target_id, actor, metadata, content_length, body=b""):
        """Submissions POST with a forced Content-Length (announced bounds)."""
        request_headers = {
            "Cookie": self.cookies[actor],
            "Content-Type": "application/octet-stream",
            "X-Manual-Backup-Metadata": self.metadata_header(metadata),
            "Content-Length": str(content_length),
        }
        connection = http.client.HTTPConnection(*self._server.server.server_address, timeout=10)
        connection.request(
            "POST", f"/api/v1/manual-backup-targets/{target_id}/submissions", body, request_headers
        )
        response = connection.getresponse()
        raw = response.read()
        status = response.status
        connection.close()
        return status, raw

    def ui_page(self, actor="admin1"):
        if actor not in self._ui_pages:
            status, page, _headers = self.request("GET", "/", actor=actor)
            self.assertEqual(status, 200)
            self._ui_pages[actor] = page
        return self._ui_pages[actor]

    # --- fixture helpers ------------------------------------------------------

    @staticmethod
    def metadata_header(payload):
        return base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")

    def confirm_submission(self, job_id, snapshot_id, moment):
        """Confirm one real HTTP submission through the shared repository."""
        stored = self.versions.get_submission(job_id)
        self.assertIsNotNone(stored)
        self.versions.confirm(job_id, snapshot_id, moment)

    def seed_disabled_version(self):
        record = ManualBackupVersionRecord(
            job_id="ui-disabled-job-1",
            target_id=self.disabled_target.id,
            uploader_username="operator1",
            filename="legacy.cfg",
            repository_fingerprint=resolve_manual_backup_repository_identity(
                self.targets_service, self.disabled_target
            ),
            submitted_at=datetime.now(timezone.utc) - timedelta(seconds=30),
            change_ticket="CHG-99",
            note="congelado",
        )
        self.versions.register(record)
        self.versions.confirm(
            record.job_id,
            SNAPSHOT_C,
            datetime.now(timezone.utc) - timedelta(seconds=20),
        )

    def history_for(self, target_id, actor="admin1"):
        """Real history response from the running server (asserted 200)."""
        status, history, headers = self.request(
            "GET", f"/api/v1/manual-backup-targets/{target_id}/versions", actor=actor
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        return history

    # --- served-UI (Node) helpers ----------------------------------------------

    def require_node(self):
        if not shutil.which("node"):
            self.skipTest("Node.js is not installed")

    def ui_script(self, page_html, body):
        """Assemble one Node script evaluated against the served index.html."""
        snippets = [
            extract(UI_EXTRACTS["escape_html"], "escapeHtml", page_html),
            extract(UI_EXTRACTS["empty_to_null"], "emptyToNull", page_html),
            extract(UI_EXTRACTS["fmt_date"], "fmtDate", page_html),
            extract(UI_EXTRACTS["with_btn_loading"], "withBtnLoading", page_html),
            extract(UI_EXTRACTS["manual_block"], "manual backups block", page_html),
        ]
        return (
            HARNESS_PRELUDE
            + "\n"
            + "\n".join(snippets)
            + "\nconst elementsRegistry = {};\n"
            + "const contentElement = fakeElement();\n"
            + "const document = { getElementById: id => (id === \"content\" ? contentElement : elementsRegistry[id] || null) };\n"
            + "elementsRegistry['manualTargetDetailHistory'] = fakeElement();\n"
            + "const window = { location: { href: \"\", hash: \"\" } };\n"
            + "const alert = () => {};\n"
            + "void apiRouterRegistry;\n"
            + "(async () => {\n"
            + "  const __result = await (async () => {\n"
            + body
            + "\n  })();\n"
            + "  console.log(JSON.stringify(\n    __result === undefined ? null : __result\n  ));\n"
            + "})();"
        )

    def manual_detail_script(self, page_html, targets, histories, extra_body=None):
        """Render manualDetailMarkup per target with real API-shaped inputs."""



class ManualBackupUIMenuTests(ManualBackupUIFixture):
    """Menu presence, role scoping and served-surface declarations."""

    def test_menu_present_for_admin_and_operator_hidden_for_viewer(self):
        self.require_node()
        page = self.ui_page("admin1")
        nav = extract(UI_EXTRACTS["nav"], "NAV_ITEMS", page)
        icons = extract(UI_EXTRACTS["icons"], "ICONS", page)
        sidebar_fn = extract(UI_EXTRACTS["render_sidebar"], "renderSidebar", page)
        topbar_fn = extract(UI_EXTRACTS["render_topbar"], "renderTopbar", page)
        script = (
            r'''
"use strict";
const fakeElement = (props = {}) => Object.assign({
  innerHTML: "", addEventListener() {}, querySelector: () => ({ addEventListener() {} }),
}, props);
const escapeHtml = value => String(value).replace(/[&<>"']/g, ch => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
'''
            + "\nconst state = { currentView: " + json.dumps("manualbackups") + ", currentRole: "
            + json.dumps("admin") + ", currentUser: " + json.dumps("admin1") + ", systemVersion: 'dev' };\n"
            + nav
            + "\n"
            + icons
            + "\n"
            + sidebar_fn
            + "\n"
            + topbar_fn
            + r'''
const sidebarElement = fakeElement();
const topbarElement = fakeElement();
let document = { getElementById: () => null };
const setDocument = () => {
  document = { getElementById: id => (id === "sidebar" ? sidebarElement : topbarElement) };
};
const renderSidebarFor = (role, view) => {
  state.currentRole = role;
  state.currentView = view;
  setDocument();
  sidebarElement.innerHTML = "";
  renderSidebar();
  return sidebarElement.innerHTML;
};
const sidebarAdmin = renderSidebarFor("admin", "manualbackups");
const sidebarOperator = renderSidebarFor("operator", "manualbackups");
const sidebarViewer = renderSidebarFor("viewer", "dashboard");
state.currentRole = "admin";
state.currentView = "manualbackups";
setDocument();
topbarElement.innerHTML = "";
renderTopbar();
const result = {
  manualItem: NAV_ITEMS.find(item => item.id === "manualbackups"),
  preservedEntries: ["dashboard", "workers", "targets", "jobs", "reports", "storage", "retention", "secrets", "users", "settings"].map(id => ({
    id,
    roles: NAV_ITEMS.find(item => item.id === id).roles,
  })),
  sidebarAdmin,
  sidebarOperator,
  sidebarViewer,
  topbarAdmin: topbarElement.innerHTML,
};
console.log(JSON.stringify(result));
'''
        )
        result = run_node_json(script)
        manual_item = result["manualItem"]
        self.assertEqual(list(manual_item["roles"]), ["admin", "operator"])
        # PRESERVE: every pre-existing entry keeps its exact earlier roles.
        roles = {entry["id"]: entry["roles"] for entry in result["preservedEntries"]}
        self.assertEqual(
            roles,
            {
                "dashboard": ["admin", "operator", "viewer"],
                "workers": ["admin", "operator", "viewer"],
                "targets": ["admin", "operator", "viewer"],
                "jobs": ["admin", "operator", "viewer"],
                "reports": ["admin", "operator", "viewer"],
                "storage": ["admin", "operator"],
                "retention": ["admin", "operator"],
                "secrets": ["admin"],
                "users": ["admin"],
                "settings": ["admin"],
            },
        )
        self.assertIn('href="#/manualbackups"', result["sidebarAdmin"])
        self.assertIn('href="#/manualbackups"', result["sidebarOperator"])
        self.assertIn("Backups manuales", result["sidebarAdmin"])
        self.assertIn("Backups manuales", result["sidebarOperator"])
        self.assertNotIn("manualbackups", result["sidebarViewer"])
        # The viewer sidebar keeps rendering every pre-existing viewer item.
        for item in ("dashboard", "workers", "targets", "jobs", "reports"):
            self.assertIn(f'href="#/{item}"', result["sidebarViewer"])
        self.assertIn("Backups manuales", result["topbarAdmin"])

    def test_served_page_carries_the_manual_ui_surface(self):
        page = self.ui_page("operator1")
        self.assertIn("manualbackups", page)
        block = extract(UI_EXTRACTS["manual_block"], "manual block", page)
        # Upload contract exactly as the accepted HTTP route expects.
        self.assertIn('id="manualUploadForm"', block)
        self.assertIn('"X-Manual-Backup-Metadata"', block)
        self.assertIn('"application/octet-stream"', block)
        self.assertIn("16 MiB", block)
        # Download links resolve to the authorized per-version route exactly.
        self.assertIn(
            "manual-backup-targets/${encodeURIComponent(targetId)}/versions/${encodeURIComponent(jobId)}/download",
            block,
        )
        # The retention-run admin button posts the dispatch route.
        self.assertIn("retention-run", block)
        # Configuration content, snapshot identities and job log lines are
        # never rendered by the manual block; the only "snapshot" mention in
        # comments is asserted precisely below.
        self.assertNotIn('"snapshot_id"', block)
        self.assertNotIn("b64_content", block)
        for forbidden in ("job-log", "joblog", "log_lines", "/logs"):
            self.assertNotIn(forbidden, block)

    def test_manual_forms_never_render_a_worker_field_and_create_auto_assigns(self):
        self.require_node()
        body = r'''
const offline = { id: "old-worker", status: "offline" };
const online = { id: "worker-a", status: "online" };
const another = { id: "worker-b", status: "online" };
const forms = [[], [online], [offline, online, another]].map(workers => {
  state.workers = workers;
  return manualCreateFormMarkup();
});
const edit = manualEditFormMarkup({id: "target-1", name: "Router", worker_id: online.id});
let submit;
let invalidRepository = true;
for (const [id, value] of Object.entries({
  manualCreateName: "Router", manualCreateStorage: "profile-1",
  manualCreateRetention: "", manualCreateUsers: "",
})) elementsRegistry[id] = fakeElement({ value });
elementsRegistry.manualTargetCreateForm = fakeElement({addEventListener: (_, handler) => { submit = handler; }});
elementsRegistry.manualCreateError = fakeElement();
elementsRegistry.manualCreateSubmit = fakeElement({textContent: "Crear target"});
elementsRegistry.manualCreateEnabled = fakeElement({checked: true});
apiRouter = (path, payload) => {
  if (payload) {
    apiCalls.push({ path, payload });
    if (invalidRepository) return {error: "the storage profile must declare RESTIC_REPOSITORY as an explicit rclone: repository"};
    return {};
  }
  return {items: []};
};
window.location.hash = '';
await renderManualBackups(contentElement);
await submit({preventDefault() {}});
const inlineError = elementsRegistry.manualCreateError.textContent;
const inlineVisible = elementsRegistry.manualCreateError.style.display !== "none";
const buttonReady = !elementsRegistry.manualCreateSubmit.disabled;
invalidRepository = false;
await submit({preventDefault() {}});
const errorCleared = elementsRegistry.manualCreateError.textContent === "";
state.workers = [offline];
await submit({preventDefault() {}});
return {forms, edit, calls: apiCalls, alerts, inlineError, inlineVisible, buttonReady, errorCleared,
  error: elementsRegistry.manualCreateError.textContent};
'''
        script = self.ui_script(self.ui_page("admin1"), body).replace(
            'const alert = () => {};', 'const alerts = []; const alert = message => alerts.push(message);', 1
        )
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        self.assertEqual(result["inlineError"], "El perfil de almacenamiento necesita un repositorio rclone. Configúralo en Storage como RESTIC_REPOSITORY, por ejemplo: rclone:remoto:ruta.")
        self.assertTrue(result["inlineVisible"])
        self.assertTrue(result["buttonReady"])
        self.assertTrue(result["errorCleared"])
        for markup in [*result["forms"], result["edit"]]:
            self.assertNotIn("manualCreateWorker", markup)
            self.assertNotIn(">Worker</label>", markup)
        self.assertIn('id="manualCreateSubmit" disabled', result["forms"][0])
        for markup in result["forms"][1:]:
            self.assertIn('id="manualCreateSubmit">', markup)
        self.assertEqual(result["calls"], [{
            "path": "/api/v1/manual-backup-targets",
            "payload": {"name": "Router", "worker_id": "worker-a", "storage_profile_id": "profile-1",
                        "retention_policy_id": None, "allowed_usernames": [], "enabled": True},
        }] * 2)
        self.assertEqual(result["error"], "No hay un ejecutor disponible para crear el destino.")

    def test_storage_profile_guidance_uses_existing_storage_and_settings(self):
        self.require_node()
        body = r'''
return {
  form: manualCreateFormMarkup(),
  missingRemote: manualTargetCreateErrorMessage(new Error("the storage profile does not provide a usable rclone remote and Settings repository base path for a manual backup target")),
  missingPassword: manualTargetCreateErrorMessage(new Error("the storage profile and Settings provide no usable RESTIC_PASSWORD secret reference")),
};
'''
        result = run_node_json(self.ui_script(self.ui_page("admin1"), body))
        self.assertIn("repositorio exclusivo", result["form"])
        self.assertIn("archivo rclone.conf", result["missingRemote"])
        self.assertIn("ruta base del repositorio en Settings", result["missingRemote"])
        self.assertIn("contraseña de Restic", result["missingPassword"])
        self.assertIn("Settings", result["missingPassword"])
        self.assertNotIn("RESTIC_PASSWORD", result["missingPassword"])

    def test_manual_surface_never_exposes_content_bytes(self):
        page = self.ui_page("admin1")
        block = extract(UI_EXTRACTS["manual_block"], "manual block", page)
        # No reader, viewer or renderer of uploaded contents exists: the only
        # byte handling is the bounded upload payload itself.
        self.assertNotIn("snapshot.content", block)
        self.assertNotIn("version_dump", block)
        self.assertNotIn("dump_result", block)


class ManualBackupUIScopeTests(ManualBackupUIFixture):
    """Scoped list serialization feeds the manual backups menu section."""

    def test_viewer_scoped_list_is_empty_and_member_view_is_limited(self):
        status, viewer_list, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="viewer1")
        self.assertEqual((status, viewer_list), (200, {"items": []}))
        status, member_list, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="operator1")
        self.assertEqual(status, 200)
        self.assertEqual(
            member_list,
            {
                "items": [
                    {"id": self.target.id, "name": "edge-router", "enabled": True},
                    {"id": self.disabled_target.id, "name": "legacy-router", "enabled": False},
                ]
            },
        )
        status, admin_list, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="admin1")
        self.assertEqual(status, 200)
        self.assertEqual(admin_list["items"][0]["allowed_usernames"], ["operator1"])
        self.assertIn("retention_policy_id", admin_list["items"][0])
        self.assertNotIn(
            "repository",
            json.dumps(admin_list),
            "scoped serialization never carries repository identities",
        )
        # A viewer still gets the app shell; menu hiding is asserted above.
        status, page, headers = self.request("GET", "/", actor="viewer1")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "text/html; charset=utf-8")


class ManualBackupUIDetailRouteTests(ManualBackupUIFixture):
    """List-first manual backups with a single-target detail hash route."""

    ALERT_COLLECTOR = "const alerts = []; const alert = message => alerts.push(message);"

    def test_detail_hash_route_resolves_for_members_and_blocks_viewers(self):
        self.require_node()
        page = self.ui_page("operator1")
        nav = extract(UI_EXTRACTS["nav"], "NAV_ITEMS", page)
        route_fn = extract(UI_EXTRACTS["route_view"], "currentRouteView", page)
        script = (
            '"use strict";\n'
            "const state = { currentRole: 'admin' };\n"
            + nav
            + "\n"
            + route_fn
            + "\n"
            + r'''const window = { location: { hash: "" } };
const viewFor = (hash, role) => { window.location.hash = hash; state.currentRole = role; return currentRouteView(); };
(async () => {
const result = {
  listAdmin: viewFor("#/manualbackups", "admin"),
  listOperator: viewFor("#/manualbackups", "operator"),
  listViewer: viewFor("#/manualbackups", "viewer"),
  detailAdmin: viewFor("#/manualbackups/target-a", "admin"),
  detailOperator: viewFor("#/manualbackups/target-a", "operator"),
  detailViewer: viewFor("#/manualbackups/target-a", "viewer"),
  deepNested: viewFor("#/manualbackups/target-a/extra/segments", "admin"),
  emptyTail: viewFor("#/manualbackups/", "admin"),
  otherView: viewFor("#/jobs", "admin"),
};
console.log(JSON.stringify(result));
})();
'''
        )
        result = run_node_json(script)
        self.assertEqual(result["listAdmin"], "manualbackups")
        self.assertEqual(result["listOperator"], "manualbackups")
        self.assertEqual(result["listViewer"], "dashboard")
        self.assertEqual(result["detailAdmin"], "manualbackups")
        self.assertEqual(result["detailOperator"], "manualbackups")
        self.assertEqual(result["deepNested"], "manualbackups")
        self.assertEqual(result["emptyTail"], "manualbackups")
        self.assertEqual(result["otherView"], "jobs")
        self.assertEqual(result["detailViewer"], "dashboard")

    def test_default_view_is_the_targets_list_only_and_rows_route_to_detail(self):
        self.require_node()
        page = self.ui_page("admin1")
        targets_json = json.dumps([
            {
                "id": self.target.id,
                "name": "edge-router",
                "enabled": True,
                "worker_id": "worker-a",
                "storage_profile_id": self.profile_id,
                "retention_policy_id": self.policy_id,
                "allowed_usernames": ["operator1"],
            },
        ])
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "window.location.hash = '';",
                    "state.currentRole = 'admin';",
                    "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                    "await renderManualBackups(contentElement);",
                    "const listMarkup = contentElement.innerHTML;",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const detailMarkup = contentElement.innerHTML;",
                    "window.location.hash = '#/manualbackups/absent-id';",
                    "await renderManualBackups(contentElement);",
                    "const adminMiss = contentElement.innerHTML;",
                    "const detailHistory = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "return { listMarkup, detailMarkup, adminMiss, detailHistory, alerts };",
                )
            ),
        ).replace("const alert = () => {};", self.ALERT_COLLECTOR, 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        # Default view: the targets list only (plus the collapsed create
        # accordion) with every row routed to the detail hash.
        list_markup = result["listMarkup"]
        self.assertIn("Targets manuales", list_markup)
        self.assertIn("Crear target manual", list_markup)
        self.assertIn(f'href="#/manualbackups/{self.target.id}"', list_markup)
        self.assertIn("data-manual-history=", list_markup)
        self.assertNotIn('id="manualUploadForm"', list_markup)
        self.assertNotIn("manualTargetDetailHistory", list_markup)
        # Detail route: only that one target, header + admin meta + upload +
        # management + history table, never the list or the create accordion.
        detail_markup = result["detailMarkup"]
        self.assertIn("edge-router", detail_markup)
        self.assertIn('href="#/manualbackups"', detail_markup)
        self.assertIn("manual-target-meta-table", detail_markup)
        self.assertIn("worker-a", detail_markup)
        self.assertIn(self.profile_id, detail_markup)
        self.assertIn(self.policy_id, detail_markup)
        self.assertIn("operator1", detail_markup)
        self.assertIn('id="manualUploadForm"', detail_markup)
        self.assertIn("manualTargetEditForm", detail_markup)
        self.assertIn("manualTargetDetailHistory", detail_markup)
        self.assertIn("Cargando historial...", detail_markup)
        self.assertIn("Sin versiones confirmadas todavia", result["detailHistory"])
        self.assertNotIn("Crear target manual", detail_markup)
        self.assertNotIn("manualTargetCreateForm", detail_markup)
        self.assertNotIn("Targets manuales", detail_markup)
        # Admin miss (absent id): scoped empty state with the back link.
        self.assertIn("Sin targets manuales", result["adminMiss"])
        self.assertIn('href="#/manualbackups"', result["adminMiss"])
        self.assertNotIn('id="manualUploadForm"', result["adminMiss"])
        self.assertNotIn("manualTargetEditForm", result["adminMiss"])

    def test_member_detail_is_limited_and_unauthorized_member_gets_scoped_empty(self):
        self.require_node()
        page = self.ui_page("operator1")
        targets_json = json.dumps([
            {"id": self.target.id, "name": "edge-router", "enabled": True},
        ])
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                    "apiRouter = () => ({ items: [] });",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const memberMarkup = contentElement.innerHTML;",
                    "window.location.hash = '#/manualbackups/absent-id';",
                    "await renderManualBackups(contentElement);",
                    "const missMarkup = contentElement.innerHTML;",
                    "return { memberMarkup, missMarkup, alerts };",
                )
            ),
        ).replace("const alert = () => {};", self.ALERT_COLLECTOR, 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        # Members never see admin management or the admin meta row.
        member_markup = result["memberMarkup"]
        self.assertIn("edge-router", member_markup)
        self.assertIn('href="#/manualbackups"', member_markup)
        self.assertIn('id="manualUploadForm"', member_markup)
        self.assertNotIn("manual-target-meta-table", member_markup)
        self.assertNotIn("manualTargetEditForm", member_markup)
        self.assertNotIn("manualTargetCreateForm", member_markup)
        # A nonmember or absent id shares the scoped uniform miss: the empty
        # state with the back link, never a raw error dump.
        miss_markup = result["missMarkup"]
        self.assertIn("Sin targets manuales asignados", miss_markup)
        self.assertIn('href="#/manualbackups"', miss_markup)
        self.assertNotIn('id="manualUploadForm"', miss_markup)
        self.assertNotIn("No se pudo cargar", miss_markup)
        self.assertNotIn("404", miss_markup)

    def test_detail_route_shows_history_rows_with_download_hrefs(self):
        record = ManualBackupVersionRecord(
            job_id="ui-detail-job-1",
            target_id=self.target.id,
            uploader_username="operator1",
            filename="detail.cfg",
            repository_fingerprint=resolve_manual_backup_repository_identity(
                self.targets_service, self.target
            ),
            submitted_at=datetime.now(timezone.utc) - timedelta(seconds=10),
            change_ticket="CHG-77",
            note="detalle",
        )
        self.versions.register(record)
        self.versions.confirm(record.job_id, SNAPSHOT_A, datetime.now(timezone.utc))
        history = self.history_for(self.target.id, actor="operator1")
        self.assertEqual([item["filename"] for item in history["items"]], ["detail.cfg"])

        self.require_node()
        page = self.ui_page("operator1")
        targets_json = json.dumps([{"id": self.target.id, "name": "edge-router", "enabled": True}])
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                    "apiRouter = () => (" + json.dumps(history) + ");",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const historyMarkup = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "return { markup: contentElement.innerHTML, historyMarkup };",
                )
            ),
        )
        result = run_node_json(script)
        markup = result["markup"]
        self.assertIn("manualTargetDetailHistory", markup)
        markup = result["historyMarkup"]
        self.assertIn("Historial de versiones", markup)
        self.assertIn("manual-version-row", markup)
        self.assertIn("detail.cfg", markup)
        self.assertIn("CHG-77", markup)
        self.assertIn("detalle", markup)
        self.assertIn(
            f'href="/api/v1/manual-backup-targets/{self.target.id}/versions/ui-detail-job-1/download"',
            markup,
        )
        self.assertNotIn("Sin versiones confirmadas", markup)
        self.assertNotIn("detail.cfg2", markup)

    def test_detail_deep_link_downloads_rows_when_rendered_fresh(self):
        """Refresh on a deep link: only that target, newest-first download rows."""
        now = datetime.now(timezone.utc)
        for seconds_ago, job_id, filename, ticket in (
            (40, "ui-deeplink-job-1", "deep-a.cfg", "CHG-701"),
            (20, "ui-deeplink-job-2", "deep-b.cfg", "CHG-702"),
        ):
            record = ManualBackupVersionRecord(
                job_id=job_id,
                target_id=self.target.id,
                uploader_username="operator1",
                filename=filename,
                repository_fingerprint=resolve_manual_backup_repository_identity(
                    self.targets_service, self.target
                ),
                submitted_at=now - timedelta(seconds=seconds_ago),
                change_ticket=ticket,
            )
            self.versions.register(record)
            self.versions.confirm(record.job_id, SNAPSHOT_A, now)
        history = self.history_for(self.target.id, actor="operator1")
        # Real spacing (15s) keeps the newest-first order independent of the
        # job id tie-breaker.
        self.assertEqual(
            [item["filename"] for item in history["items"]],
            ["deep-b.cfg", "deep-a.cfg"],
        )

        self.require_node()
        page = self.ui_page("operator1")
        targets_json = json.dumps([
            {"id": self.target.id, "name": "edge-router", "enabled": True},
            {"id": self.disabled_target.id, "name": "legacy-router", "enabled": False},
        ])
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                    "apiRouter = () => (" + json.dumps(history) + ");",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const rows = elementsRegistry['manualTargetDetailHistory'].innerHTML",
                    "  .split('<tr class=\"manual-version-row\"').slice(1);",
                    "return { markup: contentElement.innerHTML, rows, alerts };",
                )
            ),
        ).replace("const alert = () => {};", self.ALERT_COLLECTOR, 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        markup = result["markup"]
        # Deep link renders ONLY the selected target even when the scoped
        # list holds others: no sibling names, no create or manage panels.
        self.assertIn("edge-router", markup)
        self.assertNotIn("legacy-router", markup)
        self.assertNotIn("manualTargetCreateForm", markup)
        self.assertNotIn("manualTargetEditForm", markup)
        self.assertIn('href="#/manualbackups"', markup)
        # Two confirmed rows, newest first, each carrying its exact
        # authorized download href.
        self.assertEqual(len(result["rows"]), 2)
        self.assertIn("deep-b.cfg", result["rows"][0])
        self.assertIn("CHG-702", result["rows"][0])
        self.assertIn("deep-a.cfg", result["rows"][1])
        self.assertIn("CHG-701", result["rows"][1])
        for job_id in ("ui-deeplink-job-2", "ui-deeplink-job-1"):
            self.assertIn(
                f'href="/api/v1/manual-backup-targets/{self.target.id}/versions/{job_id}/download"',
                "\n".join(result["rows"]),
            )

    def test_back_from_detail_returns_to_the_list_first_default(self):
        """Back navigation: the list view is restored and detail blocks vanish."""
        self.require_node()
        page = self.ui_page("operator1")
        targets_json = json.dumps([
            {"id": self.target.id, "name": "edge-router", "enabled": True},
            {"id": self.disabled_target.id, "name": "legacy-router", "enabled": False},
        ])
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                    "apiRouter = () => ({ items: [] });",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const detailMarkup = contentElement.innerHTML;",
                    "window.location.hash = '#/manualbackups';",
                    "await renderManualBackups(contentElement);",
                    "const listMarkup = contentElement.innerHTML;",
                    "return { detailMarkup, listMarkup, alerts };",
                )
            ),
        ).replace("const alert = () => {};", self.ALERT_COLLECTOR, 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        # A member detail view first: single target, upload panel, back link.
        self.assertIn("edge-router", result["detailMarkup"])
        self.assertIn('href="#/manualbackups"', result["detailMarkup"])
        self.assertNotIn("Targets manuales", result["detailMarkup"])
        # Back restores the list-first default: both scoped targets, routed
        # rows, and no leftover detail panels or create accordion.
        list_markup = result["listMarkup"]
        self.assertIn("Targets manuales", list_markup)
        self.assertIn(f'href="#/manualbackups/{self.target.id}"', list_markup)
        self.assertIn(f'href="#/manualbackups/{self.disabled_target.id}"', list_markup)
        self.assertIn("data-manual-history=", list_markup)
        self.assertNotIn('id="manualUploadForm"', list_markup)
        self.assertNotIn("manualTargetDetailHistory", list_markup)
        self.assertNotIn('href="#/manualbackups"\u2190', list_markup)
        self.assertNotIn("manualTargetEditForm", list_markup)
        self.assertNotIn("manualTargetCreateForm", list_markup)


class ManualBackupUIUploadTests(ManualBackupUIFixture):
    """Upload form contract: headers, boundaries, queued state and errors."""

    def test_upload_posts_octet_stream_with_canonical_metadata_header(self):
        self.require_node()
        page = self.ui_page("operator1")
        body = r'''
const calls = [];
const submitImpl = async (path, init) => {
  calls.push({ path, init });
  return { ok: true, status: 202, statusText: "Accepted", json: async () => ({ job_id: "job-ui-1" }) };
};
const payload = await submitManualBackup(
  "target-1",
  new Uint8Array([104, 111, 115, 116, 61, 114, 111, 117, 116, 101, 114]),
  "router.cfg",
  "CHG-1",
  "antes del cambio",
  { fetchImpl: submitImpl }
);
const call = {
  path: calls[0].path,
  method: calls[0].init.method,
  contentType: calls[0].init.headers["Content-Type"],
  metadata: calls[0].init.headers["X-Manual-Backup-Metadata"],
  bodyLength: calls[0].init.body.length,
  bodyBytes: Array.from(calls[0].init.body),
};
return { payload, call };
'''
        result = run_node_json(self.ui_script(page, body))
        call = result["call"]
        self.assertEqual(call["path"], "/api/v1/manual-backup-targets/target-1/submissions")
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["contentType"], "application/octet-stream")
        self.assertEqual(call["bodyLength"], 11)
        self.assertEqual(bytes(call["bodyBytes"]), b"host=router")
        metadata = call["metadata"]
        # Canonical base64url only: no padding, URL-safe alphabet.
        self.assertNotIn("=", metadata)
        self.assertNotIn("+", metadata)
        self.assertNotIn("/", metadata)
        decoded = json.loads(
            base64.b64decode(metadata + "=" * (-len(metadata) % 4)).decode("utf-8")
        )
        self.assertEqual(
            decoded,
            {"filename": "router.cfg", "change_ticket": "CHG-1", "note": "antes del cambio"},
        )
        self.assertEqual(result["payload"], {"job_id": "job-ui-1"})

    def test_upload_without_optional_metadata_omits_the_keys(self):
        self.require_node()
        page = self.ui_page("operator1")
        body = r'''
const calls = [];
const submitImpl = async (path, init) => {
  calls.push({ path, init });
  return { ok: true, status: 202, statusText: "Accepted", json: async () => ({ job_id: "job-ui-2" }) };
};
await submitManualBackup(
  "target-1",
  new TextEncoder().encode("paste"),
  "pasted.cfg",
  "",
  "",
  { fetchImpl: submitImpl }
);
const metadata = calls[0].init.headers["X-Manual-Backup-Metadata"];
return atob(metadata.replace(/-/g, "+").replace(/_/g, "/"));
'''
        result = run_node_json(self.ui_script(page, body))
        self.assertEqual(json.loads(result), {"filename": "pasted.cfg"})

    def test_upload_queued_state_shows_the_202_job_id(self):
        self.require_node()
        page = self.ui_page("operator1")
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "elementsRegistry['manualUploadForm'] = fakeElement();",
                    "elementsRegistry['manualUploadError'] = fakeElement();",
                    "elementsRegistry['manualUploadStatus'] = fakeElement();",
                    "elementsRegistry['manualUploadSubmit'] = fakeElement();",
                    "elementsRegistry['manualUploadFile'] = fakeElement({ files: [] });",
                    "elementsRegistry['manualPasteText'] = fakeElement({ value: 'set service dns forwarder address 10.0.0.1' });",
                    "elementsRegistry['manualPasteFilename'] = fakeElement({ value: 'pasted.cfg' });",
                    "elementsRegistry['manualChangeTicket'] = fakeElement({ value: 'CHG-42' });",
                    "elementsRegistry['manualNote'] = fakeElement({ value: 'revisar luego' });",
                    "state.manualTargets = [{ id: %s, name: 'edge-router', enabled: true }];" % json.dumps(self.target.id),
                    "let uploadPath = null; let uploadHeaders = null; let uploadLength = null;",
                    "apiRouter = path => ({ items: [] });",
                    "globalThis.fetch = async (path, init) => {",
                    "  uploadPath = path; uploadHeaders = init.headers; uploadLength = init.body.length;",
                    "  return { ok: true, status: 202, statusText: 'Accepted', json: async () => ({ job_id: 'job-queued-7' }) };",
                    "};",
                    "await renderManualBackups(contentElement);",
                    "const detailMarkup = contentElement.innerHTML;",
                    "await handleManualUploadSubmit(state.manualTargets[0]);",
                    "return { detail: detailMarkup, status: elementsRegistry['manualUploadStatus'].innerHTML,",
                    "  errorHidden: elementsRegistry['manualUploadError'].style.display, uploadPath, uploadHeaders, uploadLength };",
                )
            ),
        )
        result = run_node_json(script)
        self.assertEqual(result["uploadPath"], f"/api/v1/manual-backup-targets/{self.target.id}/submissions")
        self.assertEqual(result["uploadHeaders"]["Content-Type"], "application/octet-stream")
        metadata = result["uploadHeaders"]["X-Manual-Backup-Metadata"]
        self.assertEqual(
            json.loads(base64.b64decode(metadata + "=" * (-len(metadata) % 4))),
            {"filename": "pasted.cfg", "change_ticket": "CHG-42", "note": "revisar luego"},
        )
        status_markup = result["status"]
        self.assertIn("En cola", status_markup)
        self.assertIn("job-queued-7", status_markup)
        self.assertIn('data-manual-job-id="job-queued-7"', status_markup)
        self.assertEqual(result["errorHidden"], "none")
        # Detail route: only this target's panel, back link, no management
        # controls for a member and no create accordion.
        self.assertIn('href="#/manualbackups"', result["detail"])
        self.assertIn('id="manualUploadForm"', result["detail"])
        self.assertNotIn("manualTargetEditForm", result["detail"])
        self.assertNotIn("manualTargetCreateForm", result["detail"])

    def test_oversized_upload_rejected_client_side_with_clear_message(self):
        self.require_node()
        page = self.ui_page("operator1")
        body = r'''
const calls = [];
const submitImpl = async (path, init) => { calls.push({ path, init }); return { ok: true, status: 202, json: async () => ({}) }; };
const oversized = new Uint8Array({ length: MANUAL_MAX_BYTES_PLACEHOLDER + 1 });
let error = null;
try {
  await submitManualBackup("target-1", oversized, "big.cfg", "", "", { fetchImpl: submitImpl });
} catch (caught) { error = caught.message; }
let empty = null;
try {
  await submitManualBackup("target-1", new Uint8Array(0), "empty.cfg", "", "", { fetchImpl: submitImpl });
} catch (caught) { empty = caught.message; }
const rejectedFetchCalls = calls.length;
let exactlyAtBound = null;
try {
  await submitManualBackup("target-1", new Uint8Array({ length: MANUAL_MAX_BYTES_PLACEHOLDER }), "big.cfg", "", "", { fetchImpl: submitImpl });
} catch (caught) { exactlyAtBound = caught.message; }
return { error, exactlyAtBound, empty, rejectedFetchCalls, totalFetchCalls: calls.length };
'''
        script = self.ui_script(page, body).replace(
            "MANUAL_MAX_BYTES_PLACEHOLDER", str(MANUAL_MAX_BYTES)
        )
        result = run_node_json(script)
        # The rejected ceiling and the empty contents never reach the wire;
        # exactly-at-the-bound is accepted client-side (single call).
        self.assertEqual(result["rejectedFetchCalls"], 0)
        self.assertEqual(result["totalFetchCalls"], 1)
        self.assertIn("16 MiB", result["error"])
        self.assertIsNone(result["exactlyAtBound"])
        self.assertTrue(result["empty"])

    def test_oversized_submission_is_rejected_by_the_real_server(self):
        status, raw = self.raw_upload(
            self.target.id, "operator1", {"filename": "huge.cfg"}, MANUAL_MAX_BYTES + 1
        )
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(raw), {"error": "the manual backup export exceeds the permitted bound"})
        # Rejected uploads never leave a trace in the version history.
        self.assertEqual(self.versions.list_confirmed(self.target.id), [])

    def test_server_400_is_surfaced_by_the_upload_helper(self):
        self.require_node()
        page = self.ui_page("operator1")
        body = r'''
const submitImpl = async () => ({
  ok: false,
  status: 400,
  statusText: "Bad Request",
  json: async () => ({ error: "manual backup target is disabled" }),
});
let error = null;
let status = null;
try {
  await submitManualBackup("target-1", new TextEncoder().encode("x"), "y.cfg", "", "", { fetchImpl: submitImpl });
} catch (caught) { error = caught.message; status = caught.status; }
return { error, status };
'''
        result = run_node_json(self.ui_script(page, body))
        self.assertEqual(result, {"error": "manual backup target is disabled", "status": 400})

    def test_disabled_target_submission_rejected_400_via_real_http(self):
        status, raw = self.raw_upload(
            self.disabled_target.id, "operator1", {"filename": "legacy.cfg"}, 12, b"legacy bytes"
        )
        self.assertEqual(status, 400)
        payload = json.loads(raw)
        self.assertEqual(list(payload), ["error"])
        # History remains readable for members (S3: disabled stays readable).
        history = self.history_for(self.disabled_target.id, actor="admin1")
        self.assertEqual([item["filename"] for item in history["items"]], [])

    def test_unauthorized_viewer_cannot_submit(self):
        status, raw = self.raw_upload(
            self.target.id, "viewer1", {"filename": "viewer.cfg"}, 12, b"viewer bytes"
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw), {"error": "forbidden"})
        self.assertEqual(list(self.versions._items), [])


class ManualBackupUIHistoryTests(ManualBackupUIFixture):
    """Real end-to-end history over two uploads plus its rendering."""

    def test_two_real_uploads_become_newest_first_history_with_download_links(self):
        status, first, _ = self.request(
            "POST",
            f"/api/v1/manual-backup-targets/{self.target.id}/submissions",
            body=b"hostname=router-1\nversion=old\n",
            actor="operator1",
            content_type="application/octet-stream",
            headers={"X-Manual-Backup-Metadata": self.metadata_header(
                {"filename": "router.cfg", "change_ticket": "CHG-1", "note": "antes del cambio"}
            )},
        )
        self.assertEqual(status, 202)
        self.assertIn("job_id", first)
        self.assertEqual(
            list(first),
            ["job_id"],
            "the queued response carries exactly the job id and never bytes",
        )
        job_a = first["job_id"]
        # Second, pasted-configuration upload (S5 shape: no ticket, no note).
        # A real spacing over the clock tick keeps submitted_at strictly
        # ordered: the newest-first history must never depend on a job ID
        # tie-breaker between back-to-back uploads.
        time.sleep(0.05)
        status, second, _ = self.request(
            "POST",
            f"/api/v1/manual-backup-targets/{self.target.id}/submissions",
            body=b"# config pegada a mano\nlinea=2\npega=3\n",
            actor="operator1",
            content_type="application/octet-stream",
            headers={"X-Manual-Backup-Metadata": self.metadata_header({"filename": "pega.txt"})},
        )
        self.assertEqual(status, 202)
        job_b = second["job_id"]
        self.assertNotEqual(job_a, job_b)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.confirm_submission(job_a, SNAPSHOT_A, now)
        self.confirm_submission(job_b, SNAPSHOT_B, now + timedelta(seconds=10))
        # A failed (never confirmed) submission is never published (S6).
        status, third, _ = self.request(
            "POST",
            f"/api/v1/manual-backup-targets/{self.target.id}/submissions",
            body=b"failed bytes",
            actor="operator1",
            content_type="application/octet-stream",
            headers={"X-Manual-Backup-Metadata": self.metadata_header({"filename": "failed.cfg"})},
        )
        self.assertEqual(status, 202)
        pending = self.versions.get_submission(third["job_id"])
        self.assertTrue(pending.is_pending)

        history = self.history_for(self.target.id, actor="operator1")
        items = history["items"]
        self.assertEqual([item["job_id"] for item in items], [job_b, job_a])
        self.assertEqual([item["filename"] for item in items], ["pega.txt", "router.cfg"])
        for item in items:
            self.assertEqual(
                sorted(item),
                [
                    "change_ticket",
                    "confirmed_at",
                    "filename",
                    "job_id",
                    "note",
                    "submitted_at",
                    "uploader",
                ],
            )
            self.assertNotIn("snapshot_id", item)
            self.assertNotIn("repository", item)
        # The admin reads the same history.
        self.assertEqual(
            [item["job_id"] for item in self.history_for(self.target.id, actor="admin1")["items"]],
            [job_b, job_a],
        )
        # A nonmember shares the uniform miss: same 404 as an absent target.
        status, miss, _ = self.request(
            "GET", "/api/v1/manual-backup-targets/absent-id/versions", actor="viewer1"
        )
        self.assertEqual((status, miss), (404, {"error": "manual backup version not found"}))

        # Render the real HTTP response with the shipped renderer.
        self.require_node()
        page = self.ui_page("operator1")
        body = (
            "const history = "
            + json.dumps(history)
            + ";\nconst targetId = "
            + json.dumps(self.target.id)
            + ";\n"
            + r'''
const markup = manualVersionRowsMarkup(targetId, history.items);
const hrefs = history.items.map(item => manualDownloadHref(targetId, item.job_id));
return {
  markup,
  hrefs,
  rows: (markup.match(/<tr class="manual-version-row"/g) || []).length,
};
'''
        )
        result = run_node_json(self.ui_script(page, body))
        self.assertEqual(result["rows"], 2)
        self.assertEqual(
            result["hrefs"],
            [
                f"/api/v1/manual-backup-targets/{self.target.id}/versions/{job_b}/download",
                f"/api/v1/manual-backup-targets/{self.target.id}/versions/{job_a}/download",
            ],
        )
        markup_rows = result["markup"].split('<tr class="manual-version-row"')
        first_row, second_row = markup_rows[1], markup_rows[2]
        # The newest confirmed upload is the first rendered row.
        self.assertIn("pega.txt", first_row)
        self.assertIn("router.cfg", second_row)
        self.assertIn("operator1", first_row)
        self.assertIn("CHG-1", second_row)
        self.assertIn("antes del cambio", second_row)
        self.assertNotIn("# config pegada a mano", result["markup"])

    def test_disabled_target_detail_is_read_only_and_keeps_history(self):
        self.seed_disabled_version()
        status, member_list, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="operator1")
        self.assertEqual(status, 200)
        self.assertEqual(member_list["items"][1]["enabled"], False)
        history = self.history_for(self.disabled_target.id, actor="admin1")
        self.assertEqual([item["filename"] for item in history["items"]], ["legacy.cfg"])

        self.require_node()
        page = self.ui_page("operator1")
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "apiRouter = () => (" + json.dumps(history) + ");",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.disabled_target.id) + ";",
                    "state.manualTargets = [",
                    "{ id: %s, name: 'legacy-router', enabled: false, worker_id: 'worker-a'," % json.dumps(self.disabled_target.id),
                    "  storage_profile_id: %s, retention_policy_id: null, allowed_usernames: ['operator1'] }" % json.dumps(self.alt_profile_id),
                    "];",
                    "state.currentRole = 'operator';",
                    "await renderManualBackups(contentElement);",
                    "const operatorMarkup = contentElement.innerHTML;",
                    "const operatorHistory = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "state.currentRole = 'admin';",
                    "await renderManualBackups(contentElement);",
                    "const adminMarkup = contentElement.innerHTML;",
                    "const adminHistory = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "// The history stays reachable for disabled targets.",
                    "const disabledRow = manualTargetRowMarkup({ id: %s, name: 'legacy-router', enabled: false });" % json.dumps(self.disabled_target.id),
                    "return { operatorMarkup, adminMarkup, operatorHistory, adminHistory, disabledRow };",
                )
            ),
        )
        result = run_node_json(script)
        operator_markup = result["operatorMarkup"]
        admin_markup = result["adminMarkup"]
        # Read-only presentation: enabled=false style, no upload form, visible
        # history inside the detail route.
        self.assertIn("Deshabilitado", operator_markup)
        self.assertIn("solo lectura", operator_markup)
        self.assertIn("manualTargetDetailHistory", operator_markup)
        operator_history = result["operatorHistory"]
        self.assertNotIn('id="manualUploadForm"', operator_markup)
        self.assertNotIn('id="manualUploadForm"', admin_markup)
        self.assertIn("legacy.cfg", operator_history)
        self.assertIn("CHG-99", operator_history)
        self.assertIn("congelado", operator_history)
        self.assertIn(
            f'href="/api/v1/manual-backup-targets/{self.disabled_target.id}/versions/ui-disabled-job-1/download"',
            operator_history,
        )
        # Operator never sees management controls anywhere.
        self.assertNotIn("manualTargetEditForm", operator_markup)
        self.assertNotIn("manualRetentionRun", operator_markup)
        # Admin keeps management controls; retention needs a policy.
        self.assertIn("manualTargetEditForm", admin_markup)
        self.assertIn("manualRetentionRun", admin_markup)
        self.assertIn(" disabled", admin_markup)
        # The disabled detail is reachable via its hash route and read-only:
        # back link to the list, no upload form (no submit), admin meta still
        # visible only for the admin role.
        self.assertIn('href="#/manualbackups"', operator_markup)
        self.assertIn("manual-target-meta-table", admin_markup)
        self.assertIn("worker-a", admin_markup)
        self.assertNotIn("manual-target-meta-table", operator_markup)
        self.assertNotIn("manualTargetCreateForm", admin_markup)
        self.assertNotIn('id="manualUploadForm"', operator_markup)
        self.assertNotIn('id="manualUploadForm"', admin_markup)
        # The history stays reachable for a disabled target: the row keeps its
        # Historial action enabled.
        self.assertIn("data-manual-history=", result["disabledRow"])
        self.assertNotIn(" disabled>Historial", result["disabledRow"])
        self.assertIn("Deshabilitado", result["disabledRow"])
        self.assertIn("manual-target-disabled", result["disabledRow"])


class ManualBackupUIAdminTests(ManualBackupUIFixture):
    """Admin-only management payloads and the retention-run call."""

    def test_admin_management_payloads_and_retention_run(self):
        self.require_node()
        page = self.ui_page("admin1")
        body = r'''
const calls = [];
const postImpl = async (path, payload) => { calls.push({ method: "POST", path, payload }); return { job_id: "ret-job-1" }; };
const patchImpl = async (path, payload) => { calls.push({ method: "PATCH", path, payload }); return { id: "target-1", name: payload.name }; };
const created = await saveManualTarget(null, {
  name: "edge-router",
  worker_id: "worker-a",
  storage_profile_id: "profile-1",
  retention_policy_id: null,
  allowed_usernames: ["operator1"],
  enabled: true,
}, { postImpl, patchImpl });
const patched = await saveManualTarget("target-1", {
  name: "edge-router-renamed",
  retention_policy_id: "policy-1",
  allowed_usernames: ["operator1", "operator2"],
  enabled: false,
}, { postImpl, patchImpl });
const jobId = await runManualRetention("target-1", { postImpl });
return { created, patched, calls: calls, jobId };
'''
        result = run_node_json(self.ui_script(page, body))
        create, patch, retention = result["calls"]
        self.assertEqual(create["path"], "/api/v1/manual-backup-targets")
        self.assertEqual(
            sorted(create["payload"]),
            ["allowed_usernames", "enabled", "name", "retention_policy_id", "storage_profile_id", "worker_id"],
        )
        # PATCH replaces only explicitly passed metadata fields: no
        # storage_profile_id and no worker_id.
        self.assertEqual(patch["path"], "/api/v1/manual-backup-targets/target-1")
        self.assertEqual(
            sorted(patch["payload"]), ["allowed_usernames", "enabled", "name", "retention_policy_id"]
        )
        self.assertEqual(result["patched"]["name"], "edge-router-renamed")
        self.assertEqual(retention["path"], "/api/v1/manual-backup-targets/target-1/retention-run")
        self.assertEqual(retention["payload"], {})
        self.assertEqual(result["jobId"], "ret-job-1")

    def test_retention_run_dispatches_a_real_admin_job(self):
        status, response, _ = self.request(
            "POST", f"/api/v1/manual-backup-targets/{self.target.id}/retention-run", actor="admin1", body={}
        )
        self.assertEqual(status, 202)
        self.assertIn("job_id", response)
        # Operator role is rejected; absent targets share the uniform miss.
        status, denied, _ = self.request(
            "POST", f"/api/v1/manual-backup-targets/{self.target.id}/retention-run", actor="operator1", body={}
        )
        self.assertEqual((status, denied), (403, {"error": "forbidden"}))
        status, miss, _ = self.request(
            "POST", "/api/v1/manual-backup-targets/absent/retention-run", actor="admin1", body={}
        )
        self.assertEqual((status, miss), (404, {"error": "manual backup version not found"}))

    def test_retention_run_requires_a_configured_policy(self):
        status, response, _ = self.request(
            "POST",
            f"/api/v1/manual-backup-targets/{self.disabled_target.id}/retention-run",
            actor="admin1",
            body={},
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            response, {"error": "manual backup target has no retention policy configured"}
        )

    def test_admin_real_create_and_metadata_patch_roundtrip(self):
        # The UI create payload exactly matches the accepted admin route body.
        service = self.application.control_plane_service
        alt_secret = service.secret_repository.save(
            SecretRecord(
                name="manual-restic-password-3",
                scope="storage_profiles",
                secret_type="generic",
                ciphertext=service.secret_codec.encrypt("not-a-real-secret"),
            )
        )
        alt_profile_id = service.create_storage_profile(
            name="profile-3",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": "rclone:manual-repo-3:manual-backups"},
            secret_refs={"RESTIC_PASSWORD": alt_secret.id},
        ).id
        payload = {
            "name": "core-router",
            "worker_id": "worker-a",
            "storage_profile_id": alt_profile_id,
            "retention_policy_id": None,
            "allowed_usernames": ["operator1"],
            "enabled": True,
        }
        status, created, _ = self.request(
            "POST", "/api/v1/manual-backup-targets", body=payload, actor="admin1"
        )
        self.assertEqual(status, 201)
        self.assertEqual(created["name"], "core-router")
        self.assertEqual(created["allowed_usernames"], ["operator1"])
        # Metadata-only PATCH through the same payload key set the UI sends.
        status, patched, _ = self.request(
            "PATCH",
            f"/api/v1/manual-backup-targets/{created['id']}",
            body={
                "name": "core-router-renamed",
                "retention_policy_id": self.policy_id,
                "allowed_usernames": [],
                "enabled": False,
            },
            actor="admin1",
        )
        self.assertEqual(status, 200)
        self.assertEqual((patched["name"], patched["enabled"]), ("core-router-renamed", False))


if __name__ == "__main__":
    unittest.main()
