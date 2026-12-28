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
- the detail route (T3 workspace) keeps one semantic breadcrumb, one heading
  with the target name and state, the upload form (with the required
  "¿Qué cambió?" note) behind a single primary ``Nueva version`` trigger, a
  snapshot-centric history (one entry link per confirmed snapshot, no
  preview/download controls in the list), the external
  ``manualTargetSubmissionStatus`` region outside the upload form, and a
  visible admin-only route-backed ``Historial``/``Configuración`` tab
  navigation under the heading; the management panel lives on the dedicated
  settings route ``#/manualbackups/:targetId/configuracion`` (no accordion);
  ``Ver contenido`` and ``Descargar`` live only in
  the scoped snapshot route ``#/manualbackups/:targetId/versions/:versionId``
  with a visible labelled indeterminate loader, and the preview always
  renders the per-version authorized download route as inert
  ``textContent`` (bounded 512 KiB stream, strict UTF-8, binary/large/error
  rejections, cleared on terminal state or navigation);
- the upload sends one POST only, with the nonblank trimmed note required
  client-side and by the posting helper, and shows the immediate indeterminate
  "Enviando archivo..." state before the POST while the single
  ``manualTargetSubmissionStatus`` region carries the real queue/writing/
  confirmation/failure states without raw job ids;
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
    "set_view": r"function setView\(view\) \{.*?\n    \}",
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


def manual_download_route(target_id, job_id):
    """The existing authorized per-version download route (same origin)."""
    return f"/api/v1/manual-backup-targets/{target_id}/versions/{job_id}/download"


def manual_submission_route(target_id):
    """Exact scoped submission status route introduced by the backend (T4)."""
    return f"/api/v1/manual-backup-targets/{target_id}/submission-status"


def run_node(script):
    """Evaluate one Node script from a temp file instead of ``--eval``.

    Windows bounds a spawned process command line to roughly 32 KiB; the
    assembled scripts carry the whole extracted manual backups block and
    grow past that bound as the workspace surface grows.  Evaluation from a
    file keeps the identical commonjs semantics (the harness prelude opens
    with ``"use strict"``) and every returned/raised outcome.
    """
    handle, script_path = tempfile.mkstemp(prefix="manual-ui-node-", suffix=".js")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as script_file:
            script_file.write(script)
        return subprocess.run(
            ["node", "--input-type=commonjs", script_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=40,
        )
    finally:
        try:
            os.unlink(script_path)
        except FileNotFoundError:
            pass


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

    def seed_confirmed_version(self):
        record = ManualBackupVersionRecord(
            job_id="ui-preview-job-1",
            target_id=self.target.id,
            uploader_username="operator1",
            filename="detail.cfg",
            repository_fingerprint=resolve_manual_backup_repository_identity(
                self.targets_service, self.target
            ),
            submitted_at=datetime.now(timezone.utc) - timedelta(seconds=10),
            change_ticket="CHG-71",
        )
        self.versions.register(record)
        self.versions.confirm(record.job_id, SNAPSHOT_A, datetime.now(timezone.utc))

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

    def snapshot_metadata_routes(self, target_id, history, job_id, *, actor):
        history_path = f"/api/v1/manual-backup-targets/{target_id}/versions"
        detail_path = f"{history_path}/{job_id}"
        status, detail, headers = self.request("GET", detail_path, actor=actor)
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        return "apiRouter = path => (" + json.dumps({history_path: history, detail_path: detail}) + ")[path];"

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

    def test_menu_present_for_admin_operator_and_viewer_with_scoped_destinations(self):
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
state.manualTargets = [{id: "target-1", name: "Router", enabled: false}];
const sidebarViewerBeforeLoad = renderSidebarFor("viewer", "dashboard");
state.pageDataLoaded = {manualTargets: true};
const sidebarViewerScoped = renderSidebarFor("viewer", "dashboard");
state.manualTargets = [];
const sidebarViewerEmpty = renderSidebarFor("viewer", "dashboard");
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
  sidebarViewer, sidebarViewerBeforeLoad, sidebarViewerScoped, sidebarViewerEmpty,
  topbarAdmin: topbarElement.innerHTML,
};
console.log(JSON.stringify(result));
'''
        )
        result = run_node_json(script)
        manual_item = result["manualItem"]
        self.assertIn('href="#/manualbackups"', result["sidebarViewerScoped"])
        self.assertNotIn("manualbackups", result["sidebarViewerBeforeLoad"])
        self.assertNotIn("manualbackups", result["sidebarViewerEmpty"])
        self.assertEqual(list(manual_item["roles"]), ["admin", "operator", "viewer"])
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
  manualCreateRetention: "",
})) elementsRegistry[id] = fakeElement({ value });
elementsRegistry.manualCreateRole_operator = fakeElement({checked: false});
elementsRegistry.manualCreateRole_viewer = fakeElement({checked: false});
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
elementsRegistry.manualCreateRole_viewer.checked = true;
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
        for markup in result["forms"]:
            self.assertIn("<legend>Perfiles autorizados</legend>", markup)
            self.assertIn('for="manualCreateRole_operator">Operador', markup)
            self.assertIn('for="manualCreateRole_viewer">Lector', markup)
            self.assertNotIn("manualCreateUsers", markup)
        self.assertEqual(result["calls"], [{
            "path": "/api/v1/manual-backup-targets",
            "payload": {"name": "Router", "worker_id": "worker-a", "storage_profile_id": "profile-1",
                        "retention_policy_id": None, "allowed_roles": roles, "enabled": True},
        } for roles in ([], ["viewer"])])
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

    def test_detail_hash_route_resolves_for_members_including_viewers(self):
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
        self.assertEqual(result["listViewer"], "manualbackups")
        self.assertEqual(result["detailAdmin"], "manualbackups")
        self.assertEqual(result["detailOperator"], "manualbackups")
        self.assertEqual(result["deepNested"], "manualbackups")
        self.assertEqual(result["emptyTail"], "manualbackups")
        self.assertEqual(result["otherView"], "jobs")
        self.assertEqual(result["detailViewer"], "manualbackups")

    def test_viewer_reads_only_scoped_history_and_snapshot(self):
        self.require_node()
        self.seed_disabled_version()
        target_id = self.disabled_target.id
        status, _, _ = self.request("PATCH", f"/api/v1/manual-backup-targets/{target_id}", {"allowed_roles": ["viewer"]})
        self.assertEqual(status, 200)
        status, scoped, _ = self.request("GET", "/api/v1/manual-backup-targets", actor="viewer1")
        self.assertEqual((status, scoped), (200, {"items": [{"id": target_id, "name": "legacy-router", "enabled": False}]}))
        history = self.history_for(target_id, actor="viewer1")
        result = run_node_json(self.ui_script(
            self.ui_page("viewer1"),
            "const key = " + json.dumps(target_id) + ";\n"
            "const foreign = " + json.dumps(self.target.id) + ";\n"
            "state.manualTargets = " + json.dumps(scoped["items"]) + ";\n"
            + self.snapshot_metadata_routes(target_id, history, "ui-disabled-job-1", actor="viewer1")
            + r'''
state.currentRole = "viewer";
const touches = [];
const routeResponse = apiRouter;
apiRouter = path => { touches.push(path); return routeResponse(path); };
globalThis.fetch = async path => { touches.push(path); throw new Error("Unexpected fetch"); };
async function view(tail) {
  window.location.hash = "#/manualbackups" + tail;
  await renderManualBackups(contentElement);
  return contentElement.innerHTML;
}
const catalog = await view("");
const historyView = await view("/" + key + "/configuracion");
const historyMarkup = elementsRegistry.manualTargetDetailHistory.innerHTML;
state.manualTargets[0].enabled = true;
const enabledHistory = await view("/" + key);
const snapshot = await view("/" + key + "/versions/ui-disabled-job-1");
const foreignTarget = await view("/" + foreign);
const missingTarget = await view("/missing/versions/unknown");
return {catalog, historyView, enabledHistory, historyMarkup, snapshot, foreignTarget, missingTarget, touches};
'''
        ))
        for markup in (result["catalog"], result["historyView"], result["enabledHistory"], result["snapshot"]):
            for control in ("manualCatalogAdd", "manualTargetConfigSection", "manualDeleteTargetButton",
                            "manualRetentionRun", "manualUploadForm", "manualNewVersionButton",
                            "manualTargetSubmissionStatus", "Perfiles autorizados", "Usuarios autorizados"):
                self.assertNotIn(control, markup)
        self.assertIn("legacy.cfg", result["historyMarkup"])
        self.assertIn(SNAPSHOT_C, result["snapshot"])
        self.assertIn("Descargar", result["snapshot"])
        self.assertEqual(result["foreignTarget"], result["missingTarget"])
        self.assertIn("Sin targets manuales asignados", result["foreignTarget"])
        path = f"/api/v1/manual-backup-targets/{target_id}/versions"
        self.assertEqual(result["touches"], [path, path, path + "/ui-disabled-job-1"])

    def test_default_view_is_the_destination_catalog_and_cards_link_to_detail(self):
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
                    "const cardRoute = listMarkup.match(/<a class=\"card manual-target-card\" href=\"([^\"]+)\"/);",
                    "window.location.hash = cardRoute ? cardRoute[1] : '';",
                    "const cardHash = window.location.hash;",
                    "await renderManualBackups(contentElement);",
                    "const detailMarkup = contentElement.innerHTML;",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/configuracion';",
                    "await renderManualBackups(contentElement);",
                    "const settingsMarkup = contentElement.innerHTML;",
                    "const settingsHashAfterRender = window.location.hash;",
                    "window.location.hash = '#/manualbackups/absent-id';",
                    "await renderManualBackups(contentElement);",
                    "const adminMiss = contentElement.innerHTML;",
                    "const detailHistory = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "return { listMarkup, detailMarkup, settingsMarkup, settingsHashAfterRender, adminMiss, detailHistory, cardHash, alerts, hash: window.location.hash };",
                )
            ),
        ).replace("const alert = () => {};", self.ALERT_COLLECTOR, 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        list_markup = result["listMarkup"]
        self.assertEqual(re.findall(r"<h2\b[^>]*>([^<]*)</h2>", list_markup), ["Targets manuales"])
        self.assertNotIn("<table", list_markup)
        self.assertIn(f'<a class="card manual-target-card" href="#/manualbackups/{self.target.id}">', list_markup)
        self.assertEqual(result["cardHash"], f"#/manualbackups/{self.target.id}")
        self.assertNotIn("data-manual-history=", list_markup)
        self.assertNotIn("<th>Versiones</th>", list_markup)
        self.assertNotIn('id="manualUploadForm"', list_markup)
        self.assertNotIn("manualTargetDetailHistory", list_markup)
        # Detail route: only that one target, header + admin meta + upload +
        # management + snapshot history, never the list or the create accordion.
        detail_markup = result["detailMarkup"]
        self.assertIn("edge-router", detail_markup)
        self.assertIn('class="manual-detail-crumb" href="#/manualbackups"', detail_markup)
        self.assertIn("manual-detail-head", detail_markup)
        # Exactly one heading carries the target name next to its state pill.
        self.assertEqual(detail_markup.count("<h2"), 1)
        self.assertIn("Habilitado", detail_markup)
        self.assertIn('id="manualNewVersionButton"', detail_markup)
        self.assertIn("+ Nueva versión", detail_markup)
        self.assertIn('id="manualTargetSubmissionStatus"', detail_markup)
        self.assertIn('<section class="manual-upload-details form-section" id="manualUploadDetails" hidden>', detail_markup)
        self.assertNotIn('id="manualUploadDetails" hidden="false"', detail_markup)
        self.assertIn("Subir nueva versión", detail_markup)
        # A single focusable entry control wired to the hidden panel.
        self.assertEqual(detail_markup.count('id="manualNewVersionButton"'), 1)
        self.assertIn('aria-expanded="false"', detail_markup)
        self.assertIn('aria-controls="manualUploadDetails"', detail_markup)
        upload_panel = detail_markup[detail_markup.find('id="manualUploadDetails"'):detail_markup.find('id="manualTargetDetailHistory"')]
        self.assertNotIn("<summary", upload_panel)
        self.assertIn('id="manualSourceFile" checked', upload_panel)
        self.assertIn('id="manualSourceText"', upload_panel)
        self.assertIn('id="manualTicketField" hidden', upload_panel)
        self.assertIn('aria-controls="manualTicketField"', upload_panel)
        self.assertIn('id="manualUploadForm"', detail_markup)
        # Visible route-backed tab navigation under the heading (S1): the
        # default detail keeps Historial selected exclusively, and the white
        # Configuración control targets the settings route unselected.
        self.assertIn('<nav class="manual-detail-tabs" aria-label="Secciones del destino">', detail_markup)
        settings_hash = f"#/manualbackups/{self.target.id}/configuracion"
        self.assertEqual(detail_markup.count('aria-current="page"'), 1)
        self.assertIn(
            f'<a class="manual-detail-tab" href="#/manualbackups/{self.target.id}" aria-current="page">Historial</a>',
            detail_markup,
        )
        self.assertIn(
            f'<a class="manual-detail-tab manual-detail-tab-settings" href="{settings_hash}">Configuración</a>',
            detail_markup,
        )
        # Workspace order: the tabs sit between the heading and the version
        # workspace; the admin settings live on the dedicated route, not
        # collapsed in the history (no preview surface outside the snapshot
        # route either).
        history_index = detail_markup.find('class="manual-detail-tabs"')
        self.assertTrue(0 <= history_index)
        self.assertTrue(history_index < detail_markup.find('id="manualTargetDetailHistory"'))
        self.assertNotIn('id="manualTargetConfigSection"', detail_markup)
        self.assertNotIn("manual-target-meta-table", detail_markup)
        self.assertNotIn('id="manualPreviewDialog"', detail_markup)
        self.assertNotIn('id="manualSnapshotPreview"', detail_markup)
        self.assertIn('id="manualUploadForm"', detail_markup)
        self.assertIn("manualTargetDetailHistory", detail_markup)
        self.assertIn("Cargando historial...", detail_markup)
        self.assertNotIn('id="manualSnapshotShowButton"', detail_markup)
        self.assertIn("Sin versiones confirmadas todavia", result["detailHistory"])
        self.assertNotIn("+ Agregar destino", detail_markup)
        self.assertNotIn("manualTargetCreateForm", detail_markup)
        self.assertNotIn("Targets manuales", detail_markup)
        self.assertNotIn("Detalle del target manual", detail_markup)
        # Settings route: only the admin management panel, with the readable
        # storage/retention labels and the edit form; no accordion, no
        # history, no upload and no submission region there.
        settings_markup = result["settingsMarkup"]
        self.assertEqual(result["settingsHashAfterRender"], settings_hash)
        self.assertEqual(settings_markup.count("<h2"), 1)
        self.assertEqual(settings_markup.count('aria-current="page"'), 1)
        self.assertIn(
            f'<a class="manual-detail-tab manual-detail-tab-settings" href="{settings_hash}" aria-current="page">Configuración</a>',
            settings_markup,
        )
        self.assertNotIn(f'href="#/manualbackups/{self.target.id}" aria-current="page"', settings_markup)
        self.assertTrue(settings_markup.startswith('<div class="manual-settings-workspace">'))
        self.assertNotIn("manual-settings-workspace", detail_markup)
        self.assertIn('<section class="form-section manual-config-panel" id="manualTargetConfigSection"', settings_markup)
        self.assertIn("Configuración del destino", settings_markup)
        self.assertNotIn("<details", settings_markup)
        self.assertNotIn("<summary", settings_markup)
        self.assertIn("Almacenamiento", settings_markup)
        self.assertIn("Retención", settings_markup)
        self.assertIn("manualTargetEditForm", settings_markup)
        with self.subTest("accessible enable switch"):
            self.assertRegex(settings_markup, r'<label class="manual-config-enabled" for="manualEditEnabled">\s*Habilitado\s*<input id="manualEditEnabled" type="checkbox" role="switch"[^>]*>')
        with self.subTest("enable switch explains new submissions and saving"):
            availability = re.search(r'<div class="manual-config-availability">(.*?)</div>', settings_markup, re.S)
            self.assertIsNotNone(availability)
            self.assertRegex(availability.group(1), r'<input id="manualEditEnabled"[^>]*aria-describedby="manualEditEnabledHint"')
            self.assertIn(
                '<p class="helper" id="manualEditEnabledHint">Permite subir archivos o pegar configuraciones para crear nuevas versiones. El cambio se aplica al guardar.</p>',
                availability.group(1),
            )
        with self.subTest("settings saves from its header without changing history actions"):
            heading = settings_markup.split('<div class="manual-detail-head">', 1)[1].split('<nav class="manual-detail-tabs"', 1)[0]
            self.assertIn(
                '<button type="submit" class="btn primary" id="manualEditSubmit" form="manualTargetEditForm">Guardar cambios</button>',
                heading,
            )
            self.assertEqual(settings_markup.count('id="manualEditSubmit"'), 1)
            self.assertNotIn('id="manualEditSubmit"', detail_markup)
            self.assertIn('id="manualNewVersionButton"', detail_markup)
        with self.subTest("help and actions stay with their controls"):
            self.assertRegex(settings_markup, r'id="manualEditStorage"[^>]*aria-describedby="manualEditStorageHint"[^>]*>\s*<[^>]+id="manualEditStorageHint"[^>]*>El perfil de almacenamiento')
            form = re.search(r'<form id="manualTargetEditForm"[^>]*>(.*?)</form>', settings_markup, re.S)
            self.assertIsNotNone(form)
            self.assertIn('id="manualEditStatus"', form.group(1))
            self.assertNotIn('id="manualEditSubmit"', form.group(1))
            retention = re.search(r'<section class="manual-config-retention"[^>]*>(.*?)</section>', settings_markup, re.S)
            self.assertIsNotNone(retention)
            self.assertIn('id="manualRetentionHelp"', retention.group(1))
            self.assertRegex(retention.group(1), r'id="manualRetentionRun" aria-describedby="manualRetentionHelp"')
        for absent in (
            'id="manualUploadForm"',
            'id="manualUploadDetails"',
            'id="manualTargetSubmissionStatus"',
            'id="manualTargetDetailHistory"',
            'id="manualNewVersionButton"',
            "Cargando historial",
            'id="manualSnapshotShowButton"',
        ):
            self.assertNotIn(absent, settings_markup)
        self.assertNotIn('id="manualPreviewDialog"', settings_markup)
        self.assertNotIn('id="manualSnapshotPreview"', settings_markup)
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

    def test_detail_route_shows_history_snapshot_links_without_row_actions(self):
        """S4: the history carries one entry link per confirmed snapshot.

        Preview and download controls live only inside the snapshot route;
        the list itself never renders them.
        """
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
        self.assertIn("Historial de snapshots", markup)
        self.assertIn('class="manual-version-row"', markup)
        self.assertIn("detail.cfg", markup)
        self.assertIn("CHG-77", markup)
        self.assertIn("detalle", markup)
        # The entry navigates to the scoped snapshot route, never to the
        # download route or an in-row preview action.
        self.assertIn(
            f'href="#/manualbackups/{self.target.id}/versions/ui-detail-job-1"',
            markup,
        )
        self.assertNotIn("/download", markup)
        self.assertNotIn("Ver contenido", markup)
        self.assertNotIn("Descargar", markup)
        self.assertNotIn("button", markup)
        self.assertNotIn("Sin versiones confirmadas", markup)
        self.assertNotIn("detail.cfg2", markup)

    def test_detail_deep_links_list_rows_and_resolve_only_that_snapshot(self):
        """Fresh deep link: newest-first snapshot links, then a scoped version
        route that renders only that snapshot with no premature byte fetch."""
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
                note=("cambio " + job_id) if job_id.endswith("2") else None,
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
        body_script = (
            "state.currentRole = 'operator';",
            "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
            self.snapshot_metadata_routes(self.target.id, history, "ui-deeplink-job-2", actor="operator1"),
            "globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ status: null }) });",
            "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
            "await renderManualBackups(contentElement);",
            "const historyMarkup = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
            "const listEntries = historyMarkup.split('<li class=\"manual-snapshot-entry\"').slice(1);",
            "// Deep link to the newest confirmed snapshot: only that snapshot.",
            "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/versions/ui-deeplink-job-2';",
            "await renderManualBackups(contentElement);",
            "const snapshotMarkup = contentElement.innerHTML;",
            "return { historyMarkup, listEntries, snapshotMarkup, alerts };",
        )
        script = self.ui_script(page, "\n".join(body_script)).replace(
            "const alert = () => {};", self.ALERT_COLLECTOR, 1
        )
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        # Target history lists exactly two entries, newest first, each with a
        # scoped version link and no download/preview controls.
        history_markup = result["historyMarkup"]
        self.assertEqual(len(result["listEntries"]), 2)
        self.assertIn("deep-b.cfg", result["listEntries"][0])
        self.assertIn("Snapshot " + SNAPSHOT_A[:8], result["listEntries"][0])
        self.assertNotIn(SNAPSHOT_A, history_markup)
        self.assertIn("cambio ui-deeplink-job-2", result["listEntries"][0])
        self.assertIn("CHG-702", result["listEntries"][0])
        self.assertIn("deep-a.cfg", result["listEntries"][1])
        # A legacy note-less entry keeps its readable fallback label.
        self.assertIn("Sin nota registrada", result["listEntries"][1])
        self.assertNotIn("/download", history_markup)
        self.assertNotIn("button", history_markup)
        snapshot_markup = result["snapshotMarkup"]
        # The snapshot route requests only the selected confirmed version:
        # one heading, no sibling names, no list, no
        # upload form and no byte fetch without an explicit click.
        self.assertIn("deep-b.cfg", snapshot_markup)
        self.assertNotIn("deep-a.cfg", snapshot_markup)
        self.assertNotIn('class="manual-snapshot-list"', snapshot_markup)
        self.assertNotIn('id="manualUploadForm"', snapshot_markup)
        self.assertIn("cambio ui-deeplink-job-2", snapshot_markup)
        self.assertIn("CHG-702", snapshot_markup)
        self.assertIn('<dt>ID del snapshot de Restic</dt>', snapshot_markup)
        self.assertIn(f'<dd class="mono">{SNAPSHOT_A}</dd>', snapshot_markup)
        self.assertNotIn(SNAPSHOT_A, history_markup)
        self.assertIn("Ver contenido", snapshot_markup)
        self.assertIn(
            f'href="/api/v1/manual-backup-targets/{self.target.id}/versions/ui-deeplink-job-2/download"',
            snapshot_markup,
        )
        # The back crumb of the snapshot route points at the target history.
        self.assertIn(
            f'href="#/manualbackups/{self.target.id}"', snapshot_markup
        )
        self.assertIn("Historial de snapshots", snapshot_markup)

    def test_snapshot_deep_link_with_missing_version_misses_without_fetching_bytes(self):
        """An absent version resolves to the uniform scoped miss: no byte
        fetch, no leakage, and a crumb back to the target history."""
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        self.assertEqual(len(history["items"]), 1)
        self.require_node()
        page = self.ui_page("operator1")
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                    "const detailCalls = [];",
                    "apiRouter = path => { detailCalls.push(path); throw Object.assign(new Error('manual backup version not found'), { status: 404 }); };",
                    "const byteFetchCalls = [];",
                    "globalThis.fetch = async path => { byteFetchCalls.push(path); throw new Error('byte fetch'); };",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/versions/absent-version';",
                    "await renderManualBackups(contentElement);",
                    "const missMarkup = contentElement.innerHTML;",
                    "// A foreign target misses before any detail request.",
                    "window.location.hash = '#/manualbackups/other-target/versions/x-1';",
                    "await renderManualBackups(contentElement);",
                    "const foreignMarkup = contentElement.innerHTML;",
                    "return { missMarkup, foreignMarkup, byteFetchCalls, detailCalls, alerts };",
                )
            ),
        ).replace("const alert = () => {};", self.ALERT_COLLECTOR, 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        self.assertIn("snapshot ya no está disponible", result["missMarkup"])
        self.assertIn("Historial de snapshots", result["missMarkup"])
        self.assertIn(
            f'href="#/manualbackups/{self.target.id}"', result["missMarkup"]
        )
        # No byte fetch and no version data leaks through the miss.
        self.assertEqual(result["byteFetchCalls"], [])
        self.assertEqual(result["detailCalls"], [f"/api/v1/manual-backup-targets/{self.target.id}/versions/absent-version"])
        self.assertNotIn("ui-preview-job-1", result["missMarkup"])
        self.assertNotIn("/download", result["missMarkup"])
        # A target outside the scoped list shares the uniform member miss.
        self.assertIn("Sin targets manuales asignados", result["foreignMarkup"])
        self.assertEqual(result["byteFetchCalls"], [])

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
        # Back restores both scoped destinations without detail or create controls.
        list_markup = result["listMarkup"]
        self.assertIn("Targets manuales", list_markup)
        self.assertIn(f'href="#/manualbackups/{self.target.id}"', list_markup)
        self.assertIn(f'href="#/manualbackups/{self.disabled_target.id}"', list_markup)
        self.assertNotIn("data-manual-history=", list_markup)
        self.assertNotIn("<th>Versiones</th>", list_markup)
        self.assertNotIn('id="manualUploadForm"', list_markup)
        self.assertNotIn("manualTargetDetailHistory", list_markup)
        self.assertNotIn('href="#/manualbackups"\u2190', list_markup)
        self.assertNotIn("manualTargetEditForm", list_markup)
        self.assertNotIn("manualTargetCreateForm", list_markup)
        self.assertNotIn("+ Agregar destino", list_markup)

    def test_catalog_combines_name_search_and_status_without_replacing_controls(self):
        self.require_node()
        result = run_node_json(self.ui_script(self.ui_page("operator1"), r'''
state.currentRole = 'operator';
state.manualTargets = [
  { id: 'edge/active', name: 'Edge activo', enabled: true },
  { id: 'edge-legacy', name: 'Edge legado', enabled: false },
  { id: 'finance', name: 'Finanzas', enabled: true },
];
window.location.hash = '#/manualbackups';
const handlers = {};
let focused = 'manualCatalogSearch';
for (const id of ['manualCatalogSearch', 'manualCatalogFilter', 'manualCatalogReset', 'manualCatalogCards', 'manualCatalogStatus']) {
  elementsRegistry[id] = fakeElement({
    value: id === 'manualCatalogFilter' ? 'all' : '',
    addEventListener(type, handler) { handlers[id + ':' + type] = handler; },
    focus() { focused = id; },
  });
}
const { manualCatalogSearch: search, manualCatalogFilter: filter, manualCatalogCards: cards, manualCatalogStatus: status } = elementsRegistry;
const targetsBefore = JSON.stringify(state.manualTargets);
let requests = 0;
apiRouter = () => { requests++; return { items: [] }; };
await renderManualBackups(contentElement);
const markup = contentElement.innerHTML;
const emit = (id, type) => handlers[id + ':' + type]?.();
const readResults = () => [Array.from(cards.innerHTML.matchAll(/href="#\/manualbackups\/([^"]+)"/g), match => match[1]), status.textContent];
search.value = '  eDgE ';
emit('manualCatalogSearch', 'input');
const searchOnly = readResults();
const focusAfterSearch = focused;
filter.value = 'disabled';
focused = 'manualCatalogFilter';
emit('manualCatalogFilter', 'change');
const disabled = readResults();
const focusAfterFilter = focused;
filter.value = 'enabled';
emit('manualCatalogFilter', 'change');
const enabled = readResults();
search.value = 'Habilitado';
emit('manualCatalogSearch', 'input');
const noResults = readResults();
const criteria = [search.value, filter.value];
emit('manualCatalogReset', 'click');
return {
  markup, searchOnly, disabled, enabled, noResults, criteria, reset: readResults(),
  resetCriteria: [search.value, filter.value], focus: [focusAfterSearch, focusAfterFilter, focused],
  sameShell: contentElement.innerHTML === markup, unchanged: JSON.stringify(state.manualTargets) === targetsBefore,
  hash: window.location.hash, requests,
};
'''))
        for marker in ('type="search"', 'Buscar por nombre', '>Todos</option>', '>Habilitados</option>',
                       '>Deshabilitados</option>', '>Limpiar filtros</button>', 'role="status"'):
            self.assertIn(marker, result["markup"])
        self.assertEqual(result["searchOnly"], [["edge%2Factive", "edge-legacy"], "2 destinos"])
        self.assertEqual(result["disabled"], [["edge-legacy"], "1 destino"])
        self.assertEqual(result["enabled"], [["edge%2Factive"], "1 destino"])
        self.assertEqual(result["noResults"], [[], "No hay destinos que coincidan con la búsqueda y el filtro."])
        self.assertEqual(result["criteria"], ["Habilitado", "enabled"])
        self.assertEqual(result["reset"], [["edge%2Factive", "edge-legacy", "finance"], "3 destinos"])
        self.assertEqual(result["resetCriteria"], ["", "all"])
        self.assertEqual(result["focus"], ["manualCatalogSearch", "manualCatalogFilter", "manualCatalogSearch"])
        self.assertTrue(result["sameShell"])
        self.assertTrue(result["unchanged"])
        self.assertEqual(result["requests"], 0)
        self.assertEqual(result["hash"], "#/manualbackups")

    def test_add_destination_discloses_existing_form_from_admin_header(self):
        self.require_node()
        result = run_node_json(self.ui_script(self.ui_page("admin1"), r'''
let toggle;
let expanded;
let focusCount = 0;
const panel = elementsRegistry.manualCatalogCreate = fakeElement({ hidden: true });
elementsRegistry.manualCatalogAdd = fakeElement({
  addEventListener(type, handler) { if (type === 'click') toggle = handler; },
  setAttribute(name, value) { if (name === 'aria-expanded') expanded = value; },
});
elementsRegistry.manualCreateName = fakeElement({ focus() { focusCount++; } });
await renderManualBackups(contentElement);
const admin = contentElement.innerHTML;
toggle?.();
const open = [panel.hidden, expanded, focusCount];
toggle?.();
const closed = [panel.hidden, expanded, focusCount];
state.currentRole = 'operator';
await renderManualBackups(contentElement);
return { admin, member: contentElement.innerHTML, open, closed };
'''))
        admin = result["admin"]
        button = re.search(r'<button type="button" class="btn primary" id="manualCatalogAdd"[^>]*>\+ Agregar destino</button>', admin)
        self.assertIsNotNone(button)
        self.assertLess(admin.index('<h2 id="manualCatalogTitle">Targets manuales</h2>'), button.start())
        self.assertLess(button.end(), admin.index('<section id="manualCatalogCreate"'))
        self.assertIn('aria-expanded="false" aria-controls="manualCatalogCreate"', button.group())
        self.assertRegex(admin, r'<section id="manualCatalogCreate"[^>]* hidden>')
        self.assertIn('id="manualTargetCreateForm"', admin)
        self.assertIn("Sin targets manuales", admin)
        self.assertIn("Sin targets manuales asignados", result["member"])
        self.assertNotIn("No hay destinos que coincidan", admin + result["member"])
        self.assertNotIn("manualCatalogAdd", result["member"])
        self.assertNotIn("manualTargetCreateForm", result["member"])
        self.assertEqual(result["open"], [False, "true", 1])
        self.assertEqual(result["closed"], [True, "false", 1])


class ManualBackupUIDetailWorkspaceTests(ManualBackupUIFixture):
    """T3 version workspace: trigger, status region, settings-tab config
    (names) and the same-origin bounded text preview over the authorized
    route."""

    PREVIEW_NOT_TEXT = "El archivo no se puede mostrar como texto legible. Descárgalo para revisarlo."
    PREVIEW_TOO_LARGE = "La vista previa solo cubre archivos de hasta 512 KiB. Usa Descargar para obtener el archivo completo."
    PREVIEW_UNAVAILABLE = "No se pudo cargar la vista previa. Descarga el archivo para revisarlo."
    PREVIEW_BODY_BYTES = 512 * 1024

    PREVIEW_ENV_JS = r'''
const previewDownloadAttrs = {};
const showButtonAttrs = {};
elementsRegistry['manualSnapshotPreviewProgress'] = fakeElement({ hidden: true });
elementsRegistry['manualSnapshotPreviewHint'] = fakeElement({ hidden: false });
elementsRegistry['manualSnapshotPreviewBody'] = fakeElement({ hidden: true, textContent: "" });
elementsRegistry['manualSnapshotPreviewError'] = fakeElement({ textContent: "", style: { display: "none" } });
elementsRegistry['manualSnapshotShowButton'] = fakeElement({
  disabled: false,
  textContent: "Ver contenido",
  setAttribute: (name, value) => { showButtonAttrs[name] = value; },
});
elementsRegistry['manualSnapshotDownload'] = fakeElement({
  href: "#",
  setAttribute: (name, value) => { previewDownloadAttrs[name] = value; },
});
'''

    def run_preview(self, page, target_id, job_id, filename, confirmed_at, stub_js, tail=""):
        body = "\n".join(
            (
                "state.currentRole = 'operator';",
                "state.manualTargets = [{ id: " + json.dumps(target_id) + ", name: 'edge-router', enabled: true }];",
                "apiRouter = () => ({ items: [] });",
                self.PREVIEW_ENV_JS,
                stub_js,
                "const result = await showManualVersionPreview("
                + json.dumps(target_id)
                + ", "
                + json.dumps({"job_id": job_id, "filename": filename, "confirmed_at": confirmed_at})
                + ");",
                tail or "void result;",
                "return {",
                "  fetchCalls, windowHref: window.location.href,",
                "  text: elementsRegistry['manualSnapshotPreviewBody'].textContent,",
                "  previewInnerHTML: elementsRegistry['manualSnapshotPreviewBody'].innerHTML,",
                "  errorText: elementsRegistry['manualSnapshotPreviewError'].textContent,",
                "  errorDisplay: elementsRegistry['manualSnapshotPreviewError'].style.display,",
                "  progressHiddenAfter: elementsRegistry['manualSnapshotPreviewProgress'].hidden,",
                "  buttonDisabledAfter: elementsRegistry['manualSnapshotShowButton'].disabled,",
                "  buttonTextAfter: elementsRegistry['manualSnapshotShowButton'].textContent,",
                "  buttonAttrsAfter: showButtonAttrs,",
                "  streamState: globalThis.__stream || null,",
                "};",
            )
        )
        return run_node_json(self.ui_script(page, body))

    def stream_stub(self, chunks_js, capture="streamCapture", handle_status=False):
        status_branch = (
            "if (path.indexOf('/submission-status') !== -1) { statusCalls.push(path);"
            "  return { ok: true, status: 200, json: async () => ({ status: null }) }; }" if handle_status else ""
        )
        status_decl = "const statusCalls = [];" if handle_status else ""
        return (
            "const fetchCalls = [];"
            + status_decl
            + "globalThis.__stream = { cancelled: false, reads: 0 };"
            "const " + capture + " = globalThis.__stream;"
            "globalThis.fetch = async (path, init) => {"
            + status_branch
            + "  fetchCalls.push({ path, signalGiven: !!(init && init.signal) });"
            "  return { ok: true, status: 200, body: { getReader: () => ({"
            "    read: async () => { const list = " + chunks_js + ";"
            "      if (" + capture + ".reads >= list.length) return { done: true };"
            "      " + capture + ".reads += 1;"
            "      return { done: false, value: list[" + capture + ".reads - 1] }; },"
            "    cancel: async () => { " + capture + ".cancelled = true; },"
            "  }) } };"
            "};"
        )

    def test_detail_workspace_keeps_one_heading_history_first_with_visible_tabs(self):
        self.require_node()
        page = self.ui_page("admin1")
        targets_json = json.dumps([
            {"id": self.target.id, "name": "edge-router", "enabled": True,
             "worker_id": "worker-a", "storage_profile_id": self.profile_id,
             "retention_policy_id": self.policy_id, "allowed_usernames": ["operator1"]},
        ])
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                    "apiRouter = () => ({ items: [] });",
                    "await renderManualBackups(contentElement);",
                    "const detailMarkup = contentElement.innerHTML;",
                    "window.location.hash = '#/manualbackups/absent-id';",
                    "await renderManualBackups(contentElement);",
                    "const adminMiss = contentElement.innerHTML;",
                    "const detailHistory = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "return { detailMarkup, adminMiss, detailHistory, alerts };",
                )
            ),
        ).replace("const alert = () => {};", ManualBackupUIDetailRouteTests.ALERT_COLLECTOR, 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        markup = result["detailMarkup"]
        # The back/breadcrumb is the first element, semantic and left placed.
        self.assertTrue(markup.startswith('<a class="manual-detail-crumb" href="#/manualbackups">'))
        self.assertIn("Todos los destinos manuales", markup)
        self.assertIn('<span aria-hidden="true">←</span>', markup)
        # One heading block with the target name and its state together.
        self.assertIn('class="manual-detail-title"', markup)
        self.assertIn('class="manual-detail-heading"', markup)
        self.assertEqual(markup.count("<h2"), 1)
        # The tab navigation sits directly beneath the one heading; the admin
        # settings panel is no longer part of the default detail.
        order = [markup.index(name) for name in (
            'class="manual-detail-head"',
            'class="manual-detail-tabs"',
            'id="manualTargetSubmissionStatus"',
            'id="manualUploadDetails"',
            'id="manualTargetDetailHistory"',
        )]
        self.assertEqual(order, sorted(order))
        self.assertNotIn('id="manualTargetConfigSection"', markup)
        self.assertNotIn('id="manualPreviewDialog"', markup)
        self.assertNotIn('id="manualSnapshotPreview"', markup)

    def test_submission_status_region_stays_outside_the_upload_form(self):
        self.require_node()
        page = self.ui_page("operator1")
        targets_json = json.dumps([{"id": self.target.id, "name": "edge-router", "enabled": True}])
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                    "apiRouter = () => ({ items: [] });",
                    "await renderManualBackups(contentElement);",
                    "const enabledMarkup = contentElement.innerHTML;",
                    "state.manualTargets = [{ id: " + json.dumps(self.disabled_target.id) + ", name: 'legacy-router', enabled: false }];",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.disabled_target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const disabledMarkup = contentElement.innerHTML;",
                    "return { enabledMarkup, disabledMarkup };",
                )
            ),
        )
        result = run_node_json(script)
        for markup in (result["enabledMarkup"], result["disabledMarkup"]):
            self.assertEqual(markup.count('id="manualTargetSubmissionStatus"'), 1)
            form_start = markup.find('<form id="manualUploadForm"')
            if form_start != -1:
                form_end = markup.find("</form>", form_start)
                region_index = markup.find('id="manualTargetSubmissionStatus"')
                self.assertFalse(form_start < region_index < form_end)
        self.assertIn('class="manual-submission-status"', result["enabledMarkup"])

    def test_admin_config_shows_storage_name_without_the_worker(self):
        self.require_node()
        page = self.ui_page("admin1")
        profile = {"id": "prof-aa11", "name": "Rclone Sede Norte"}
        policy = {"id": "pol-bb22", "name": "Mensual"}
        worker = {"id": "worker-9f2", "hostname": "sede-norte-worker", "status": "online"}
        target = {
            "id": "target-cc33", "name": "edge-router", "enabled": True,
            "worker_id": worker["id"], "storage_profile_id": profile["id"],
            "retention_policy_id": policy["id"], "allowed_usernames": ["operator1"],
        }
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'admin';",
                    "state.storageProfiles = JSON.parse(" + json.dumps(json.dumps([profile])) + ");",
                    "state.retentionPolicies = JSON.parse(" + json.dumps(json.dumps([policy])) + ");",
                    "state.workers = JSON.parse(" + json.dumps(json.dumps([worker])) + ");",
                    "state.manualTargets = JSON.parse(" + json.dumps(json.dumps([target])) + ");",
                    "apiRouter = () => ({ items: [] });",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(target["id"]) + " + '/configuracion';",
                    "await renderManualBackups(contentElement);",
                    "const markup = contentElement.innerHTML;",
                    "const metaStart = markup.indexOf('class=\"manual-config-meta\"');",
                    "const metaEnd = markup.indexOf('id=\"manualTargetEditForm\"');",
                    "return { markup, meta: metaStart === -1 || metaEnd === -1 ? '' : markup.slice(metaStart, metaEnd) };",
                )
            ),
        )
        result = run_node_json(script)
        markup = result["markup"]
        meta = result["meta"]
        self.assertIn("Rclone Sede Norte", meta)
        self.assertIn("Mensual", meta)
        self.assertIn('value="Rclone Sede Norte" disabled', markup)
        self.assertIn("Usuarios autorizados", meta)
        self.assertIn("operator1", meta)
        for raw in ("sede-norte-worker", "Ejecutor", "prof-aa11", "worker-9f2"):
            self.assertNotIn(raw, markup)
        self.assertNotIn("pol-bb22", meta)
        # Settings route only: the management panel carries the readable
        # labels without history, upload or any status region; the heading
        # stays single and the worker identity never leaks.
        self.assertEqual(markup.count("<h2"), 1)
        self.assertNotIn('id="manualTargetDetailHistory"', markup)
        self.assertNotIn('id="manualUploadForm"', markup)
        self.assertNotIn('id="manualTargetSubmissionStatus"', markup)
        self.assertIn('id="manualTargetConfigSection"', markup)
        self.assertNotIn("manual-target-meta-table", markup)

    def test_manual_destination_list_shows_storage_name_without_worker_or_raw_ids(self):
        self.require_node()
        result = run_node_json(self.ui_script(self.ui_page("admin1"), r'''
state.currentRole = 'admin';
state.storageProfiles = [{ id: 'profile-oci', name: 'OCI <principal>' }];
state.manualTargets = [
  { id: 'target-a', name: 'edge-router', enabled: true, worker_id: 'internal-worker-id', storage_profile_id: 'profile-oci' },
  { id: 'target-b', name: 'legacy-router', enabled: false, worker_id: 'internal-worker-id', storage_profile_id: 'missing-profile-id' },
];
window.location.hash = '#/manualbackups';
const cardsOnly = () => contentElement.innerHTML.split('<ul id="manualCatalogCards"')[1] ?? '';
await renderManualBackups(contentElement);
const admin = cardsOnly();
state.currentRole = 'operator';
await renderManualBackups(contentElement);
const member = cardsOnly();
state.currentRole = 'admin';
state.manualTargets = [];
await renderManualBackups(contentElement);
return { admin, member, empty: contentElement.innerHTML };
'''))
        for marker in ("<dt>Almacenamiento</dt>", "OCI &lt;principal&gt;", "Perfil no disponible", "<dt>Usuarios</dt>"):
            self.assertIn(marker, result["admin"])
            self.assertNotIn(marker, result["member"])
        for raw in ("Worker", "internal-worker-id", "profile-oci", "missing-profile-id"):
            self.assertNotIn(raw, result["admin"])
            self.assertNotIn(raw, result["member"])
        self.assertIn("Sin targets manuales", result["empty"])
        self.assertNotIn('class="card manual-target-card"', result["empty"])

    def test_manual_destination_retention_displays_policy_names_without_ids(self):
        self.require_node()
        result = run_node_json(self.ui_script(self.ui_page("admin1"), r'''
state.currentRole = 'admin';
state.retentionPolicies = [{ id: 'retention-uuid', name: 'Mensual <equipo>' }];
state.manualTargets = [
  { id: 'target-a', name: 'edge-router', enabled: true, retention_policy_id: 'retention-uuid' },
  { id: 'target-b', name: 'legacy-router', enabled: false, retention_policy_id: 'missing-retention-uuid' },
  { id: 'target-c', name: 'lab-router', enabled: true, retention_policy_id: null },
];
window.location.hash = '#/manualbackups';
await renderManualBackups(contentElement);
return {
  cards: contentElement.innerHTML.split('<ul id="manualCatalogCards"')[1] ?? '',
  details: state.manualTargets.map(manualTargetConfigMetaMarkup),
};
'''))
        self.assertIn("<dt>Retención</dt>", result["cards"])
        for label, detail in zip(
            ("Mensual &lt;equipo&gt;", "Política no disponible", "Sin política"),
            result["details"],
            strict=True,
        ):
            self.assertIn(f"<dd>{label}</dd>", result["cards"])
            self.assertIn(f'class="manual-config-value">{label}</span>', detail)
        for policy_id in ("retention-uuid", "missing-retention-uuid"):
            self.assertNotIn(policy_id, result["cards"])
            self.assertNotIn(policy_id, "".join(result["details"]))

    def test_manual_target_card_has_focus_and_respects_motion_preferences(self):
        status, css, _headers = self.request("GET", "/styles/components.css")
        self.assertEqual(status, 200)
        self.assertIn(".manual-target-card:hover", css)
        self.assertRegex(css, r"\.manual-target-card:focus-visible\s*\{\s*outline:")
        self.assertRegex(css, r"@media \(prefers-reduced-motion: no-preference\)\s*\{\s*\.manual-target-card\s*\{\s*transition:")

    def test_nueva_version_trigger_opens_the_same_upload_form(self):
        self.require_node()
        page = self.ui_page("operator1")
        targets_json = json.dumps([{"id": self.target.id, "name": "edge-router", "enabled": True}])
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                    "apiRouter = () => ({ items: [] });",
                    "const triggerHandlers = [];",
                    "const triggerAttrs = {};",
                    "let triggerFocused = false;",
                    "elementsRegistry['manualNewVersionButton'] = fakeElement({",
                    "  addEventListener: (type, handler) => { if (type === 'click') triggerHandlers.push(handler); },",
                    "  setAttribute: (name, value) => { triggerAttrs[name] = value; },",
                    "  focus: () => { triggerFocused = true; },",
                    "});",
                    "const closeHandlers = [];",
                    "elementsRegistry['manualUploadClose'] = fakeElement({",
                    "  addEventListener: (type, handler) => { if (type === 'click') closeHandlers.push(handler); },",
                    "});",
                    "let fieldFocused = false;",
                    "const firstField = fakeElement({",
                    "  value: 'set snmp community public',",
                    "  focus: () => { fieldFocused = true; },",
                    "});",
                    "elementsRegistry['manualUploadDetails'] = fakeElement({",
                    "  hidden: true, querySelector: () => firstField,",
                    "  scrollIntoView: () => {},",
                    "});",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const attachedTrigger = triggerHandlers.length;",
                    "if (triggerHandlers[0]) triggerHandlers[0]();",
                    "const openedHidden = elementsRegistry['manualUploadDetails'].hidden;",
                    "const expandedAfterOpen = triggerAttrs['aria-expanded'];",
                    "const focusedOnOpen = fieldFocused;",
                    "const retainedValue = firstField.value;",
                    "if (closeHandlers[0]) closeHandlers[0]();",
                    "const closedHidden = elementsRegistry['manualUploadDetails'].hidden;",
                    "const expandedAfterClose = triggerAttrs['aria-expanded'];",
                    "const returnedFocus = triggerFocused;",
                    "return { attachedTrigger, openedHidden, expandedAfterOpen, focusedOnOpen, retainedValue,",
                    "  closedHidden, expandedAfterClose, returnedFocus };",
                )
            ),
        )
        result = run_node_json(script)
        self.assertEqual(result["attachedTrigger"], 1)
        self.assertFalse(result["openedHidden"])
        self.assertEqual(result["expandedAfterOpen"], "true")
        self.assertTrue(result["focusedOnOpen"])
        # Closing returns focus to the trigger and retains form state.
        self.assertTrue(result["retainedValue"])
        self.assertTrue(result["closedHidden"])
        self.assertEqual(result["expandedAfterClose"], "false")
        self.assertTrue(result["returnedFocus"])

    def test_preview_fetches_only_on_explicit_snapshot_click(self):
        """No content byte ever leaves without the explicit Ver contenido
        click inside the snapshot route; the loader shows from the click."""
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        version = history["items"][0]
        self.require_node()
        page = self.ui_page("operator1")
        stub = self.stream_stub(
            "[new TextEncoder().encode(" + json.dumps("hostname edge-router") + ")]",
            handle_status=True,
        )
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                    self.snapshot_metadata_routes(self.target.id, history, version["job_id"], actor="operator1"),
                    self.PREVIEW_ENV_JS,
                    "let showClickHandler = null;",
                    "elementsRegistry['manualSnapshotShowButton'] = fakeElement({",
                    "  disabled: false,",
                    "  addEventListener: (type, handler) => { if (type === 'click') showClickHandler = handler; },",
                    "});",
                    stub,
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id)
                    + " + '/versions/' + " + json.dumps(version["job_id"]) + ";",
                    "await renderManualBackups(contentElement);",
                    "const snapshotMarkup = contentElement.innerHTML;",
                    "const callsBeforeClick = fetchCalls.length;",
                    "void showClickHandler();",
                    "const loaderVisibleFromClick = elementsRegistry['manualSnapshotPreviewProgress'].hidden === false;",
                    "const buttonDisabledDuringLoad = elementsRegistry['manualSnapshotShowButton'].disabled;",
                    "await new Promise(resolve => setTimeout(resolve, 10));",
                    "return { snapshotMarkup, callsBeforeClick, fetchCalls, statusCalls, loaderVisibleFromClick, buttonDisabledDuringLoad,",
                    "  text: elementsRegistry['manualSnapshotPreviewBody'].textContent,",
                    "  progressHiddenAfter: elementsRegistry['manualSnapshotPreviewProgress'].hidden };",
                )
            ),
        )
        result = run_node_json(script)
        snapshot_markup = result["snapshotMarkup"]
        self.assertIn("Ver contenido", snapshot_markup)
        route = manual_download_route(self.target.id, version["job_id"])
        self.assertIn('href="' + route + '"', snapshot_markup)
        self.assertIn("Descargar", snapshot_markup)
        self.assertIn("Sin nota registrada", snapshot_markup)
        # The snapshot route renders exactly one content action button and the
        # history list is never part of the snapshot page.
        self.assertEqual(snapshot_markup.count("<button"), 1)
        self.assertEqual(snapshot_markup.count("Ver contenido"), 1)
        self.assertNotIn('class="manual-snapshot-list"', snapshot_markup)
        self.assertEqual(result["callsBeforeClick"], 0)
        self.assertEqual([call["path"] for call in result["fetchCalls"]],
                         [manual_download_route(self.target.id, version["job_id"])])
        # Loader visible and labelled from the click, then cleared on
        # terminal render.
        self.assertTrue(result["loaderVisibleFromClick"])
        self.assertTrue(result["buttonDisabledDuringLoad"])
        self.assertTrue(result["progressHiddenAfter"])
        self.assertEqual(result["text"], "hostname edge-router")

    def test_preview_uses_the_authorized_route_and_renders_text_via_textcontent(self):
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        version = history["items"][0]
        self.require_node()
        page = self.ui_page("operator1")
        inert = 'hostname edge-router\nvlan 10\nline "<script>alert(1)</script>" &amp; <b>not html</b>'
        stub = self.stream_stub("[new TextEncoder().encode(" + json.dumps(inert) + ")]")
        result = self.run_preview(
            page, self.target.id, version["job_id"], version["filename"], version["confirmed_at"], stub,
        )
        route = manual_download_route(self.target.id, version["job_id"])
        self.assertEqual([call["path"] for call in result["fetchCalls"]], [route])
        self.assertTrue(result["fetchCalls"][0]["signalGiven"])
        # Inert literal rendering: textContent only, never innerHTML.
        self.assertEqual(result["text"], inert)
        self.assertEqual(result["previewInnerHTML"], "")
        self.assertEqual(result["errorDisplay"], "none")
        # Terminal render clears the loader and re-enables the trigger.
        self.assertTrue(result["progressHiddenAfter"])
        self.assertFalse(result["buttonDisabledAfter"])

    def test_preview_streams_utf8_across_chunk_boundaries(self):
        self.require_node()
        page = self.ui_page("operator1")
        text = "línea ñ áé — config"
        data = text.encode("utf-8")
        split = data.find("ñ".encode("utf-8")) + 1  # split mid multi-byte sequence
        chunks = "[new Uint8Array(" + json.dumps(list(data[:split])) + "), new Uint8Array(" + json.dumps(list(data[split:])) + ")]"
        stub = self.stream_stub(chunks)
        result = self.run_preview(
            page, self.target.id, "job-utf8-1", "utf8.cfg", "", stub,
        )
        self.assertEqual(result["text"], text)
        self.assertEqual(result["errorText"], "")
        self.assertEqual(result["errorDisplay"], "none")
        self.assertTrue(result["progressHiddenAfter"])

    def test_preview_rejects_binary_and_control_character_files_with_safe_message(self):
        self.require_node()
        page = self.ui_page("operator1")
        route = manual_download_route(self.target.id, "job-bin-1")
        for label, bytes_list in (
            ("nul", [0]),
            ("bell", [97, 7, 98, 10]),
            ("invalid_utf8", [195, 40]),
        ):
            stub = self.stream_stub("[new Uint8Array(" + json.dumps(bytes_list) + ")]")
            result = self.run_preview(
                page, self.target.id, "job-bin-1", "bin.cfg", "", stub,
            )
            self.assertEqual(result["fetchCalls"][0]["path"], route)
            self.assertEqual(result["errorText"], self.PREVIEW_NOT_TEXT, label)
            self.assertNotEqual(result["errorDisplay"], "none")
            self.assertEqual(result["text"], "", label)
            self.assertEqual(result["previewInnerHTML"], "", label)
            # The safe alternative is the static per-version download link
            # inside the snapshot; the loader is cleared on the terminal state.
            self.assertTrue(result["progressHiddenAfter"])
            self.assertFalse(result["buttonDisabledAfter"])

    def test_preview_cancels_the_stream_at_512_kib_with_safe_message(self):
        self.require_node()
        page = self.ui_page("operator1")
        chunk = b"a" * 65536
        chunks_js = "[" + ", ".join(
            "new Uint8Array(" + json.dumps(list(chunk)) + ")" for _ in range(9)
        ) + "]"  # 576 KiB total: crosses the 512 KiB bound during chunk 9
        stub = self.stream_stub(chunks_js)
        result = self.run_preview(
            page, self.target.id, "job-big-1", "big.cfg", "", stub,
        )
        stream_state = result["streamState"]
        self.assertTrue(stream_state["cancelled"])
        self.assertGreaterEqual(stream_state["reads"], 9)
        self.assertIn("512 KiB", result["errorText"])
        self.assertEqual(result["errorText"], self.PREVIEW_TOO_LARGE)
        self.assertEqual(result["text"], "")
        self.assertTrue(result["progressHiddenAfter"])
        self.assertFalse(result["buttonDisabledAfter"])

    def test_preview_http_and_auth_failures_show_safe_messages(self):
        self.require_node()
        page = self.ui_page("operator1")
        route = manual_download_route(self.target.id, "job-err-1")
        denied_stub = (
            "const fetchCalls = [];"
            "globalThis.fetch = async (path, init) => {"
            "  fetchCalls.push({ path, signalGiven: !!(init && init.signal) });"
            "  return { ok: false, status: 403, statusText: 'Forbidden' };"
            "};"
        )
        result = self.run_preview(
            page, self.target.id, "job-err-1", "detail.cfg", "", denied_stub,
        )
        self.assertEqual(result["errorText"], self.PREVIEW_UNAVAILABLE)
        self.assertNotIn("403", result["errorText"])
        self.assertEqual(result["text"], "")
        self.assertTrue(result["progressHiddenAfter"])
        self.assertFalse(result["buttonDisabledAfter"])
        auth_stub = (
            "const fetchCalls = [];"
            "globalThis.fetch = async (path, init) => {"
            "  fetchCalls.push({ path, signalGiven: !!(init && init.signal) });"
            "  return { ok: false, status: 401, statusText: 'Unauthorized' };"
            "};"
        )
        result = self.run_preview(
            page, self.target.id, "job-err-1", "detail.cfg", "", auth_stub,
        )
        self.assertEqual(result["windowHref"], "/login")
        self.assertEqual(result["errorText"], "")

    def test_preview_survives_stale_responses_across_route_exits_and_reentries(self):
        """Leaving the snapshot route (or re-rendering it) discards any late
        preview response; a fresh render starts clean, nothing leaks."""
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        version = history["items"][0]
        self.require_node()
        page = self.ui_page("operator1")
        stale_stub = (
            "const fetchCalls = []; const streamCapture = { cancelled: false, reads: 0 };"
            "let settleFirst = null;"
            "globalThis.fetch = async (path, init) => {"
            "  fetchCalls.push({ path, signalGiven: !!(init && init.signal) });"
            "  return { ok: true, status: 200, body: { getReader: () => ({"
            "    read: async () => { streamCapture.reads += 1;"
            "      if (streamCapture.reads === 1) return new Promise(resolve => { settleFirst = resolve; });"
            "      return { done: true }; },"
            "    cancel: async () => { streamCapture.cancelled = true; },"
            "  }) } };"
            "};"
        )
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                    self.snapshot_metadata_routes(self.target.id, history, version["job_id"], actor="operator1"),
                    self.PREVIEW_ENV_JS,
                    "let showClickHandler = null;",
                    "elementsRegistry['manualSnapshotShowButton'] = fakeElement({",
                    "  disabled: false,",
                    "  addEventListener: (type, handler) => { if (type === 'click') showClickHandler = handler; },",
                    "});",
                    stale_stub,
                    "const snapshotHash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/versions/' + " + json.dumps(version["job_id"]) + ";",
                    "window.location.hash = snapshotHash;",
                    "await renderManualBackups(contentElement);",
                    "void showClickHandler();",
                    "await new Promise(resolve => setTimeout(resolve, 5));",
                    "// Back to the target history: the route exit must abandon the",
                    "// in-flight preview render entirely.",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const historyMarkup = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "settleFirst({ done: false, value: new TextEncoder().encode('<b>stale</b>') });",
                    "await new Promise(resolve => setTimeout(resolve, 15));",
                    "const textAfterExit = elementsRegistry['manualSnapshotPreviewBody'].textContent;",
                    "// Reentering the snapshot renders a fresh, clean surface.",
                    "window.location.hash = snapshotHash;",
                    "await renderManualBackups(contentElement);",
                    "const freshMarkup = contentElement.innerHTML;",
                    "return { historyMarkup, textAfterExit, freshMarkup, fetchCalls, streamState: globalThis.__stream };",
                )
            ),
        )
        result = run_node_json(script)
        # The history stays intact; the stale late response never renders.
        self.assertIn('class="manual-version-row"', result["historyMarkup"])
        self.assertEqual(result["textAfterExit"], "")
        fresh_markup = result["freshMarkup"]
        self.assertIn("Ver contenido", fresh_markup)
        self.assertNotIn("stale", fresh_markup)
        self.assertNotIn("hostname", fresh_markup)

    def test_preview_aborts_on_route_exit_from_the_snapshot(self):
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        version = history["items"][0]
        self.require_node()
        page = self.ui_page("operator1")
        route = manual_download_route(self.target.id, version["job_id"])
        stale_stub = (
            "const fetchCalls = [];"
            "let settleFirst = null; let readCalls = 0;"
            "globalThis.fetch = async (path, init) => {"
            "  if (path.indexOf('/submission-status') !== -1) return { ok: true, status: 200, json: async () => ({ status: null }) };"
            "  fetchCalls.push({ path });"
            "  return { ok: true, status: 200, body: { getReader: () => ({"
            "    read: async () => { readCalls += 1;"
            "      if (readCalls === 1) return new Promise(resolve => { settleFirst = resolve; });"
            "      return { done: true }; },"
            "    cancel: async () => {},"
            "  }) } };"
            "};"
        )
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                    self.snapshot_metadata_routes(self.target.id, history, version["job_id"], actor="operator1"),
                    self.PREVIEW_ENV_JS,
                    "let showClickHandler = null;",
                    "elementsRegistry['manualSnapshotShowButton'] = fakeElement({",
                    "  disabled: false,",
                    "  addEventListener: (type, handler) => { if (type === 'click') showClickHandler = handler; },",
                    "});",
                    stale_stub,
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/versions/' + " + json.dumps(version["job_id"]) + ";",
                    "await renderManualBackups(contentElement);",
                    "void showClickHandler();",
                    "await new Promise(resolve => setTimeout(resolve, 5));",
                    "const routeCalls = fetchCalls.slice();",
                    "window.location.hash = '#/manualbackups';",
                    "await renderManualBackups(contentElement);",
                    "const listMarkup = contentElement.innerHTML;",
                    "settleFirst({ done: false, value: new TextEncoder().encode('<b>stale</b>') });",
                    "await new Promise(resolve => setTimeout(resolve, 15));",
                    "return { routeCalls, listMarkup,",
                    "  text: elementsRegistry['manualSnapshotPreviewBody'].textContent,",
                    "  errorText: elementsRegistry['manualSnapshotPreviewError'].textContent };",
                )
            ),
        )
        result = run_node_json(script)
        self.assertEqual([call["path"] for call in result["routeCalls"]],
                         [route])
        self.assertIn("Targets manuales", result["listMarkup"])
        self.assertEqual(result["text"], "", "route exit aborts the in-flight preview")
        self.assertEqual(result["errorText"], "")

    def test_preview_never_uses_iframes_blob_urls_or_remote_navigation(self):
        page = self.ui_page("admin1")
        block = extract(UI_EXTRACTS["manual_block"], "manual block", page)
        for forbidden in (
            "<iframe", "iframe", "srcdoc", "createObjectURL", "new Blob", "Blob(",
            "document.write", "window.open", "http://", "https://", "target=\"_blank\"",
        ):
            self.assertNotIn(forbidden, block)
        # The preview reads only the existing authorized per-version route and
        # renders through textContent.
        self.assertIn("fetch(manualDownloadHref(targetId, version.job_id)", block)
        self.assertIn("body.textContent = text", block)
        self.assertNotIn('manualSnapshotPreviewBody").innerHTML', block)

    # --- reproduced viewport defects (T5 follow-up, S1-S3) -------------------

    PRODUCTION_TAINTED_TIMESTAMP = "2026-12-03T01:24:56.589624+00:00Z"

    def test_manual_version_timestamp_repairs_offset_plus_z_and_keeps_normal_z(self):
        self.require_node()
        page = self.ui_page("operator1")
        body = r'''
return {
  tainted: manualVersionTimestamp("2026-12-03T01:24:56.589624+00:00Z"),
  normal: manualVersionTimestamp("2026-12-03T01:24:56Z"),
  shifted: manualVersionTimestamp("2026-12-03T01:24:56.589624+05:30Z"),
  broken: manualVersionTimestamp("not-a-timestamp"),
  empty: manualVersionTimestamp(""),
};
'''
        result = run_node_json(self.ui_script(page, body))
        # Terminal Z after a numeric ISO offset is repaired (never "Invalid
        # Date", never the raw literal): a real locale-short date renders.
        self.assertNotEqual(result["tainted"], "Invalid Date")
        self.assertNotEqual(result["tainted"], self.PRODUCTION_TAINTED_TIMESTAMP)
        self.assertNotIn("+00:00Z", result["tainted"])
        self.assertNotIn(".589624", result["tainted"])
        self.assertIn("/", result["tainted"])
        # A normal trailing Z (no preceding numeric offset) still formats.
        self.assertNotEqual(result["normal"], "Invalid Date")
        self.assertNotEqual(result["normal"], "2026-12-03T01:24:56Z")
        self.assertNotEqual(result["shifted"], "Invalid Date")
        self.assertNotIn("+05:30Z", result["shifted"])
        self.assertEqual(result["tainted"], result["normal"], "both variants render the same instant")
        # Unparseable values degrade to the raw string without crashing.
        self.assertEqual(result["broken"], "not-a-timestamp")
        self.assertEqual(result["empty"], "")

    def test_history_entries_render_tainted_offset_z_timestamps_without_invalid_date(self):
        self.require_node()
        page = self.ui_page("operator1")
        tainted = self.PRODUCTION_TAINTED_TIMESTAMP
        item = {
            "job_id": "job-ts-1", "filename": "detail.cfg", "uploader": "operator1",
            "submitted_at": tainted, "confirmed_at": tainted,
            "change_ticket": "CHG-90", "note": "cambio del dia",
        }
        body = (
            "const item = " + json.dumps(item) + ";"
            "const markup = manualHistoryMarkup('target-1', [item]);"
            "return { markup: markup, formatted: manualVersionTimestamp(item.confirmed_at || item.submitted_at) };"
        )
        result = run_node_json(self.ui_script(page, body))
        markup = result["markup"]
        self.assertNotIn("Invalid Date", markup)
        # The visible Fecha meta renders the repaired date exactly once; the
        # raw timestamp never leaks into the rendered entry.
        self.assertEqual(markup.count(result["formatted"]), 1)
        self.assertIn("cambio del dia", markup)
        self.assertIn("CHG-90", markup)
        self.assertIn("operator1", markup)
        self.assertIn("detail.cfg", markup)
        # One entry link per confirmed snapshot, with the scoped version
        # route; no download or preview controls in the list.
        self.assertIn('href="#/manualbackups/target-1/versions/job-ts-1"', markup)
        self.assertNotIn("/download", markup)
        self.assertNotIn("Ver contenido", markup)
        self.assertNotIn("Descargar", markup)
        # The formatter is manual-version-only; the shared fmtDate stays intact.
        block = extract(UI_EXTRACTS["manual_block"], "manual block", page)
        self.assertIn("manualVersionTimestamp(version.confirmed_at || version.submitted_at)", block)
        self.assertNotIn("fmtDate(version", block)
        self.assertIn("function fmtDate(ts)", page)
        self.assertNotIn("function manualVersionTimestamp", extract(UI_EXTRACTS["fmt_date"], "fmtDate", page))

    def test_served_css_styles_snapshot_entries_and_inline_preview(self):
        status, css, _headers = self.request("GET", "/styles/components.css")
        self.assertEqual(status, 200)
        # The served stylesheet stays parseable (balanced braces).
        self.assertEqual(css.count("{"), css.count("}"))
        # The Descarga anchor renders as a coherent secondary button.
        self.assertIn("a.btn {", css)
        self.assertIn("a.btn:hover", css)
        self.assertIn("a.btn:focus-visible", css)
        self.assertIn("text-decoration: none", css)
        # Snapshot history: entry links are focusable surfaces with hover and
        # focus feedback, and the inline preview loader is an explicit panel.
        for rule in (
            ".manual-snapshot-list {",
            ".manual-snapshot-entry > a.manual-version-row {",
            ".manual-snapshot-entry > a.manual-version-row:hover",
            ".manual-snapshot-entry > a.manual-version-row:focus-visible",
            ".manual-progress",
            ".manual-progress[hidden] { display: none; }",
        ):
            self.assertIn(rule, css)
        # The spinner never animates under reduced motion (manual section,
        # the last reduced-motion block).
        self.assertIn("@media (prefers-reduced-motion: reduce)", css)
        reflow = css.rsplit("@media (prefers-reduced-motion: reduce)", 1)[1]
        self.assertIn("snap-spinner", reflow)
        self.assertIn("animation: none", reflow)
        # The narrow reflow keeps entries and actions in viewport at 390px.
        self.assertIn("@media (max-width: 640px)", css)
        reflow = css.split("@media (max-width: 640px)", 1)[1]
        for rule in ("manual-snapshot", "manual-version-open", "min-height: 44px", "manual-history"):
            self.assertIn(rule, reflow)
        # The upload panel and the inline preview obey the hidden attribute
        # even when display is overridden elsewhere.
        self.assertIn(".manual-upload-details[hidden] { display: none; }", css)
        self.assertIn("#manualSnapshotPreviewBody[hidden] { display: none; }", css)

    # --- T5: separate submission status integration (S3) ---------------------

    STATUS_ENV_JS = r'''
elementsRegistry['manualTargetSubmissionStatus'] = fakeElement({ innerHTML: "" });
let refreshClickHandler = null;
elementsRegistry['manualSubmissionRefresh'] = fakeElement({
  addEventListener: (type, handler) => { if (type === 'click') refreshClickHandler = handler; },
});
'''

    SUBMISSION_FAILED = "La última subida no se guardó: no se creó ninguna versión. Revisa el almacenamiento del destino antes de volver a subir."
    SUBMISSION_ERROR = "No se pudo consultar el estado de la última subida. Usa Actualizar para reintentar."
    SUBMISSION_BUDGET = "La verificación automática terminó. Usa Actualizar para volver a comprobar el estado."
    SUBMISSION_CONFIRMED = "La última subida quedó confirmada."
    SUBMISSION_QUEUED = "Subida en cola: la versión aparecerá en el historial cuando se confirme el respaldo."

    def render_with_status_lines(self, *, role="operator", target_id, history=None, plan_js, interval=5, max_attempts=None, extra_env=""):
        lines = [
            "manualSubmissionPollIntervalMs = " + json.dumps(interval) + ";",
            "const apiPaths = [];",
            "state.currentRole = " + json.dumps(role) + ";",
            "state.manualTargets = [" + json.dumps({"id": target_id, "name": "edge-router", "enabled": True}) + "];",
            "apiRouter = path => { apiPaths.push(path); return " + json.dumps(history if history is not None else {"items": []}) + "; };",
            self.STATUS_ENV_JS,
            extra_env,
            self.make_status_stub(plan_js),
        ]
        if max_attempts is not None:
            lines.append("manualSubmissionPollMaxAttempts = " + json.dumps(max_attempts) + ";")
        lines += [
            "window.location.hash = '#/manualbackups/' + " + json.dumps(target_id) + ";",
            "await renderManualBackups(contentElement);",
        ]
        return lines

    def make_status_stub(self, plan_js):
        return (
            "const statusFetchCalls = [];"
            "let statusPlanIndex = 0;"
            "let statusPlan = " + plan_js + ";"
            "globalThis.fetch = async (path, init) => {"
            "  statusFetchCalls.push(path);"
            "  if (path.indexOf('/submission-status') === -1) throw new Error('unexpected fetch path: ' + path);"
            "  const planned = statusPlan(statusPlanIndex, path);"
            "  statusPlanIndex += 1;"
            "  if (planned === 'error') throw new Error('network down');"
            "  if (planned === 'missing') return { ok: false, status: 404, statusText: 'Not Found' };"
            "  if (planned === 'server') return { ok: false, status: 500, statusText: 'Server Error' };"
            "  return { ok: true, status: 200, json: async () => ({ status: planned }) };"
            "};"
        )

    def run_status_script(self, lines, return_js):
        body = "\n".join(lines + [return_js])
        return run_node_json(self.ui_script(self.ui_page("admin1"), body))

    def status_region_and_calls(self):
        return (
            "return { statusCalls: statusFetchCalls, apiPaths,"
            "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,"
            "  refreshHandlerSet: refreshClickHandler !== null,"
            "  history: elementsRegistry['manualTargetDetailHistory'].innerHTML };"
        )

    def test_failed_status_on_fresh_detail_is_truthful_and_stops_polling(self):
        self.require_node()
        target_id = "target-failed-1"
        route = manual_submission_route(target_id)
        lines = self.render_with_status_lines(
            target_id=target_id, plan_js="() => 'failed'", interval=5,
        )
        result = self.run_status_script(
            lines + ["await new Promise(resolve => setTimeout(resolve, 60));"],
            self.status_region_and_calls(),
        )
        # A single entry probe; failed is terminal so the watcher stops (no polls).
        self.assertEqual(result["statusCalls"], [route])
        region = result["region"]
        self.assertIn("<strong>" + self.SUBMISSION_FAILED + "</strong>", region)
        self.assertIn("ninguna versión", region)
        self.assertIn("almacenamiento", region)
        self.assertNotIn("En cola", region)
        self.assertNotIn("data-manual-job-id", region)
        self.assertNotIn('id="manualSubmissionRefresh"', region)
        # Fresh failed detail with an empty history: no version is fabricated.
        self.assertIn("Sin versiones confirmadas todavia", result["history"])

    def test_null_status_keeps_the_region_empty(self):
        self.require_node()
        lines = self.render_with_status_lines(
            target_id="target-null-1", plan_js="() => null", interval=5,
        )
        result = self.run_status_script(
            lines + ["await new Promise(resolve => setTimeout(resolve, 60));"],
            self.status_region_and_calls(),
        )
        self.assertEqual(result["statusCalls"], [manual_submission_route("target-null-1")])
        self.assertEqual(result["region"], "")

    def test_pending_polls_until_confirmed_then_refreshes_history_with_links(self):
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        version = history["items"][0]
        self.require_node()
        route = manual_submission_route(self.target.id)
        row_env = (
            "elementsRegistry['manualTargetDetailHistory'] = fakeElement({ innerHTML: '', querySelectorAll: () => [] });"
        )
        lines = self.render_with_status_lines(
            target_id=self.target.id, history=history,
            plan_js="(index) => ['pending', 'running', 'confirmed'][index]",
            interval=5, extra_env=row_env,
        )
        tail = "\n".join(
            (
                "await new Promise(resolve => setTimeout(resolve, 150));",
                "const callsAfterConfirmation = statusFetchCalls.slice();",
                "await new Promise(resolve => setTimeout(resolve, 80));",
                "return { statusCalls: callsAfterConfirmation, callsAfterIdle: statusFetchCalls.length, apiPaths,"
                "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,"
                "  history: elementsRegistry['manualTargetDetailHistory'].innerHTML };",
            )
        )
        result = self.run_status_script(lines, tail)
        self.assertEqual(result["statusCalls"], [route] * 3)
        self.assertEqual(result["callsAfterIdle"], 3, "terminal status stops the watcher")
        self.assertIn("<strong>" + self.SUBMISSION_CONFIRMED + "</strong>", result["region"])
        self.assertNotIn("data-manual-job-id", result["region"])
        # Positive confirmation refreshed the real history with snapshot
        # links; the list itself still has no preview/download controls.
        self.assertIn("Historial de snapshots", result["history"])
        self.assertIn("detail.cfg", result["history"])
        self.assertIn(
            f'href="#/manualbackups/{self.target.id}/versions/{version["job_id"]}"',
            result["history"],
        )
        self.assertNotIn("Ver contenido", result["history"])
        self.assertNotIn("Descargar", result["history"])
        version_paths = [path for path in result["apiPaths"] if path.endswith("/versions")]
        self.assertGreaterEqual(len(version_paths), 2)

    def test_poll_budget_exhaustion_offers_manual_refresh_that_recovers(self):
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        self.require_node()
        route = manual_submission_route(self.target.id)
        lines = self.render_with_status_lines(
            target_id=self.target.id, history=history,
            plan_js="(index) => 'pending'", interval=5, max_attempts=3,
        )
        tail = "\n".join(
            (
                "await new Promise(resolve => setTimeout(resolve, 160));",
                "const callsAtBudget = statusFetchCalls.slice();",
                "const regionAtBudget = elementsRegistry['manualTargetSubmissionStatus'].innerHTML;",
                "const handlerSetAtBudget = refreshClickHandler !== null;",
                "await new Promise(resolve => setTimeout(resolve, 80));",
                "const callsAfterIdle = statusFetchCalls.length;",
                "statusPlan = (index) => (index >= 3 ? 'confirmed' : 'pending');",
                "void refreshClickHandler();",
                "await new Promise(resolve => setTimeout(resolve, 150));",
                "return { callsAtBudget, regionAtBudget, handlerSetAtBudget, callsAfterIdle,"
                "  statusCalls: statusFetchCalls, apiPaths,"
                "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,"
                "  history: elementsRegistry['manualTargetDetailHistory'].innerHTML };",
            )
        )
        result = self.run_status_script(lines, tail)
        self.assertEqual(result["callsAtBudget"], [route] * 3, "budget bounds automatic polling")
        self.assertIn("<strong>" + self.SUBMISSION_BUDGET + "</strong>", result["regionAtBudget"])
        self.assertIn('id="manualSubmissionRefresh"', result["regionAtBudget"])
        self.assertIn("Actualizar", result["regionAtBudget"])
        self.assertTrue(result["handlerSetAtBudget"])
        self.assertEqual(result["callsAfterIdle"], 3, "no polls after the budget without the manual refresh")
        self.assertEqual(len(result["statusCalls"]), 4, "manual refresh restarts one scoped watcher")
        self.assertIn("<strong>" + self.SUBMISSION_CONFIRMED + "</strong>", result["region"])
        self.assertIn("detail.cfg", result["history"])
        version_paths = [path for path in result["apiPaths"] if path.endswith("/versions")]
        self.assertGreaterEqual(len(version_paths), 2)

    def test_transient_error_offers_manual_refresh_and_keeps_history(self):
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        self.require_node()
        lines = self.render_with_status_lines(
            target_id=self.target.id, history=history,
            plan_js="(index) => (index === 1 ? 'server' : (index === 2 ? 'confirmed' : 'pending'))",
            interval=5,
        )
        tail = "\n".join(
            (
                "await new Promise(resolve => setTimeout(resolve, 120));",
                "const callsAtError = statusFetchCalls.length;",
                "const regionAtError = elementsRegistry['manualTargetSubmissionStatus'].innerHTML;",
                "const historyAtError = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                "await new Promise(resolve => setTimeout(resolve, 80));",
                "const callsAfterIdle = statusFetchCalls.length;",
                "void refreshClickHandler();",
                "await new Promise(resolve => setTimeout(resolve, 120));",
                "return { callsAtError, regionAtError, historyAtError, callsAfterIdle,"
                "  statusCalls: statusFetchCalls.length,"
                "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,"
                "  history: elementsRegistry['manualTargetDetailHistory'].innerHTML };",
            )
        )
        result = self.run_status_script(lines, tail)
        # pending -> server error (5xx) ends the automatic watcher with a
        # manual refresh; the already rendered history stays unresolved-free.
        self.assertEqual(result["callsAtError"], 2)
        self.assertIn("<strong>" + self.SUBMISSION_ERROR + "</strong>", result["regionAtError"])
        self.assertNotIn("Cargando historial", result["historyAtError"])
        self.assertIn("detail.cfg", result["historyAtError"], "existing versions are never hidden")
        self.assertIn('id="manualSubmissionRefresh"', result["regionAtError"])
        self.assertEqual(result["callsAfterIdle"], 2)
        self.assertEqual(result["statusCalls"], 3, "manual refresh retries exactly one scoped watcher")
        self.assertIn("<strong>" + self.SUBMISSION_CONFIRMED + "</strong>", result["region"])
        self.assertIn("detail.cfg", result["history"])

    def test_unauthorized_status_stops_polling_and_clears_the_region(self):
        self.require_node()
        lines = self.render_with_status_lines(
            target_id="target-gone-1", plan_js="(index) => (index === 0 ? 'pending' : 'missing')", interval=5,
        )
        tail = "\n".join(
            (
                "await new Promise(resolve => setTimeout(resolve, 120));",
                "const callsAfterMiss = statusFetchCalls.slice();",
                "await new Promise(resolve => setTimeout(resolve, 80));",
                "return { callsAfterMiss, callsFinal: statusFetchCalls.length,"
                "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,"
                "  history: elementsRegistry['manualTargetDetailHistory'].innerHTML };",
            )
        )
        result = self.run_status_script(lines, tail)
        self.assertEqual(result["callsAfterMiss"], [manual_submission_route("target-gone-1")] * 2)
        self.assertEqual(result["callsFinal"], 2, "no refresh calls after an unauthorized detail")
        self.assertEqual(result["region"], "")
        self.assertNotIn("manual backup version not found", result["region"])
        self.assertNotIn("404", result["region"])

    def test_upload_shows_sending_before_post_and_queued_without_job_id(self):
        self.require_node()
        page = self.ui_page("operator1")
        upload_stub = (
            "const statusFetchCalls = [];"
            "const uploadCalls = [];"
            "let regionAtPost = '';"
            "let statusPlanIndex = 0;"
            "globalThis.fetch = async (path, init) => {"
            "  if (path.indexOf('/submissions') !== -1) {"
            "    uploadCalls.push({ path: path, method: init && init.method });"
            "    regionAtPost = elementsRegistry['manualTargetSubmissionStatus'].innerHTML;"
            "    return { ok: true, status: 202, statusText: 'Accepted', json: async () => ({ job_id: 'job-status-9' }) };"
            "  }"
            "  statusFetchCalls.push(path);"
            "  if (path.indexOf('/submission-status') === -1) throw new Error('unexpected fetch path: ' + path);"
            "  const planned = statusPlanIndex === 1 ? 'pending' : (statusPlanIndex === 2 ? 'confirmed' : 'unconfirmed');"
            "  statusPlanIndex += 1;"
            "  return { ok: true, status: 200, json: async () => ({ status: planned }) };"
            "};"  # entry probe: unconfirmed (terminal); restart watcher: pending -> confirmed
        )
        lines = [line for line in (
            "manualSubmissionPollIntervalMs = 5;",
            "const apiPaths = [];",
            "state.currentRole = 'operator';",
            "state.manualTargets = [" + json.dumps({"id": self.target.id, "name": "edge-router", "enabled": True}) + "];",
            "apiRouter = path => { apiPaths.push(path); return { items: [] }; };",
            self.STATUS_ENV_JS,
            upload_stub,
            "elementsRegistry['manualUploadForm'] = fakeElement();",
            "elementsRegistry['manualUploadError'] = fakeElement();",
            "elementsRegistry['manualUploadStatus'] = fakeElement();",
            "elementsRegistry['manualUploadSubmit'] = fakeElement();",
            "elementsRegistry['manualUploadFile'] = fakeElement({ files: [] });",
            "elementsRegistry['manualSourceText'] = fakeElement({ checked: true });",
            "elementsRegistry['manualPasteText'] = fakeElement({ value: 'set snmp community public' });",
            "elementsRegistry['manualPasteFilename'] = fakeElement({ value: 'pasted.cfg' });",
            "elementsRegistry['manualChangeTicket'] = fakeElement({ value: '' });",
            "elementsRegistry['manualNote'] = fakeElement({ value: 'config pegada de referencia' });",
            "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
            "await renderManualBackups(contentElement);",
            "await new Promise(resolve => setTimeout(resolve, 60));",
            "await handleManualUploadSubmit(state.manualTargets[0]);",
            "const regionAfterQueued = elementsRegistry['manualTargetSubmissionStatus'].innerHTML;",
            "const formStatus = elementsRegistry['manualUploadStatus'].innerHTML;",
            "await new Promise(resolve => setTimeout(resolve, 160));",
        )]
        tail = "\n".join(
            (
                "return { regionAtPost, regionAfterQueued, formStatus, uploadCalls, statusCalls: statusFetchCalls, apiPaths,"
                "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,"
                "  history: elementsRegistry['manualTargetDetailHistory'].innerHTML, errorDisplay: elementsRegistry['manualUploadError'].style.display };",
            )
        )
        result = self.run_status_script(lines, tail)
        # The immediate indeterminate feedback is visible exactly at the POST:
        # labelled, with a spinner, and never an invented percentage.
        self.assertIn("Enviando archivo…", result["regionAtPost"])
        self.assertIn("snap-spinner-sm", result["regionAtPost"])
        self.assertNotIn("%", result["regionAtPost"])
        # Queued feedback lands outside the upload form and never repeats the
        # job id; the form-local status stays empty (no raw job ids anywhere).
        self.assertIn("<strong>" + self.SUBMISSION_QUEUED + "</strong>", result["regionAfterQueued"])
        self.assertNotIn("job-status-9", result["regionAfterQueued"])
        self.assertNotIn("data-manual-job-id", result["regionAfterQueued"])
        self.assertEqual(result["formStatus"], "")
        self.assertEqual(result["errorDisplay"], "none")
        # No upload retry: exactly one submission POST for the whole flow.
        self.assertEqual(
            [call for call in result["uploadCalls"]],
            [{"path": f"/api/v1/manual-backup-targets/{self.target.id}/submissions", "method": "POST"}],
        )
        # The scoped watcher restarted after the queued upload and the
        # confirmed terminal state refreshed the history. Three status probes
        # total: entry (unconfirmed terminal) plus the restarted watcher
        # (pending -> confirmed).
        self.assertEqual(len(result["statusCalls"]), 3)
        self.assertTrue(all("/submission-status" in call for call in result["statusCalls"]))
        self.assertIn("<strong>" + self.SUBMISSION_CONFIRMED + "</strong>", result["region"])
        version_paths = [path for path in result["apiPaths"] if path.endswith("/versions")]
        self.assertGreaterEqual(len(version_paths), 2)

    def test_pending_watcher_cancels_on_route_exit_and_skips_unauthorized_detail(self):
        self.require_node()
        lines = self.render_with_status_lines(
            target_id=self.target.id, plan_js="() => 'pending'", interval=40,
        )
        tail = "\n".join(
            (
                "await new Promise(resolve => setTimeout(resolve, 12));",
                "const callsAtDetail = statusFetchCalls.slice();",
                "window.location.hash = '#/manualbackups';",
                "await renderManualBackups(contentElement);",
                "const listMarkup = contentElement.innerHTML;",
                "await new Promise(resolve => setTimeout(resolve, 120));",
                "const callsAfterExit = statusFetchCalls.length;",
                "window.location.hash = '#/manualbackups/absent-id';",
                "await renderManualBackups(contentElement);",
                "const missMarkup = contentElement.innerHTML;",
                "await new Promise(resolve => setTimeout(resolve, 80));",
                "return { callsAtDetail, callsAfterExit, callsFinal: statusFetchCalls.length, listMarkup, missMarkup };",
            )
        )
        result = self.run_status_script(lines, tail)
        self.assertEqual(result["callsAtDetail"], [manual_submission_route(self.target.id)])
        self.assertEqual(result["callsAfterExit"], 1, "route exit cancels the scoped watcher")
        self.assertIn("Targets manuales", result["listMarkup"])
        self.assertEqual(result["callsFinal"], 1, "an unauthorized/absent detail never refreshes status")
        self.assertIn("Sin targets manuales", result["missMarkup"])

    def test_preview_button_reflects_pending_state_on_deferred_response(self):
        """S1: the initiating Ver contenido button carries the visible loading
        state (Cargando…, aria-busy, disabled) while the response pends —
        even if the preview panel is below the fold — and restores it on
        success, error or abort."""
        self.require_node()
        page = self.ui_page("operator1")
        deferred_stub = (
            "const fetchCalls = []; const streamCapture = { cancelled: false, reads: 0 };"
            "let settleFirst = null;"
            "globalThis.fetch = async (path, init) => {"
            "  fetchCalls.push({ path, signalGiven: !!(init && init.signal) });"
            "  return { ok: true, status: 200, body: { getReader: () => ({"
            "    read: async () => { streamCapture.reads += 1;"
            "      if (streamCapture.reads === 1) return new Promise(resolve => { settleFirst = resolve; });"
            "      return { done: true }; },"
            "    cancel: async () => { streamCapture.cancelled = true; },"
            "  }) } };"
            "};"
        )
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                    "apiRouter = () => ({ items: [] });",
                    self.PREVIEW_ENV_JS,
                    deferred_stub,
                    "const snapshotHash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/versions/job-deferred-1';",
                    "window.location.hash = snapshotHash;",
                    "await renderManualBackups(contentElement);",
                    "// Terminal render first: the button sits at its resting state.",
                    "const pending = showManualVersionPreview(" + json.dumps(self.target.id) + ", { job_id: 'job-deferred-1', filename: 'deferred.cfg', confirmed_at: '' });",
                    "const busyDuringFlight = {",
                    "  text: elementsRegistry['manualSnapshotShowButton'].textContent,",
                    "  disabled: elementsRegistry['manualSnapshotShowButton'].disabled,",
                    "  ariaBusy: showButtonAttrs['aria-busy'],",
                    "  progressVisible: elementsRegistry['manualSnapshotPreviewProgress'].hidden === false,",
                    "};",
                    "// Restore on success.",
                    "await new Promise(resolve => setTimeout(resolve, 2));",
                    "settleFirst({ done: false, value: new TextEncoder().encode('contenido aplazado') });",
                    "await pending;",
                    "const restoredAfterSuccess = {",
                    "  text: elementsRegistry['manualSnapshotShowButton'].textContent,",
                    "  disabled: elementsRegistry['manualSnapshotShowButton'].disabled,",
                    "  ariaBusy: showButtonAttrs['aria-busy'],",
                    "  progressHidden: elementsRegistry['manualSnapshotPreviewProgress'].hidden,",
                    "  bodyText: elementsRegistry['manualSnapshotPreviewBody'].textContent,",
                    "};",
                    "// Restore on error (deferred failure path).",
                    "let failReads = 0;",
                    "globalThis.fetch = async () => { failReads += 1; return { ok: false, status: 403, statusText: 'Forbidden', json: async () => ({}) }; };",
                    "const failing = showManualVersionPreview(" + json.dumps(self.target.id) + ", { job_id: 'job-deferred-1', filename: 'deferred.cfg', confirmed_at: '' });",
                    "const busyAgain = elementsRegistry['manualSnapshotShowButton'].textContent;",
                    "await failing;",
                    "const restoredAfterError = {",
                    "  text: elementsRegistry['manualSnapshotShowButton'].textContent,",
                    "  disabled: elementsRegistry['manualSnapshotShowButton'].disabled,",
                    "  ariaBusy: showButtonAttrs['aria-busy'],",
                    "  errorText: elementsRegistry['manualSnapshotPreviewError'].textContent,",
                    "};",
                    "return { busyDuringFlight, restoredAfterSuccess, busyAgain, restoredAfterError,",
                    "  fetchCalls, streamState: globalThis.__stream };",
                )
            ),
        )
        result = run_node_json(script)
        self.assertTrue(
            all(call["path"].startswith("/api/v1/manual-backup-targets/") for call in result["fetchCalls"]),
        )
        busy = result["busyDuringFlight"]
        self.assertEqual(busy["text"], "Cargando…")
        self.assertTrue(busy["disabled"])
        self.assertEqual(busy["ariaBusy"], "true")
        self.assertTrue(busy["progressVisible"])
        restored = result["restoredAfterSuccess"]
        self.assertEqual(restored["text"], "Ver contenido")
        self.assertFalse(restored["disabled"])
        self.assertEqual(restored["ariaBusy"], "false")
        self.assertTrue(restored["progressHidden"])
        self.assertEqual(restored["bodyText"], "contenido aplazado")
        self.assertEqual(result["busyAgain"], "Cargando…")
        error_state = result["restoredAfterError"]
        self.assertEqual(error_state["text"], "Ver contenido")
        self.assertFalse(error_state["disabled"])
        self.assertEqual(error_state["ariaBusy"], "false")
        self.assertEqual(error_state["errorText"], self.PREVIEW_UNAVAILABLE)

    def test_preview_without_a_reader_is_safe_unavailable_without_unbounded_reads(self):
        """T3 advisory: no arrayBuffer fallback may read an unbounded body."""
        self.require_node()
        page = self.ui_page("operator1")
        body = "\n".join(
            (
                "state.currentRole = 'operator';",
                "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                "apiRouter = () => ({ items: [] });",
                self.PREVIEW_ENV_JS,
                "const fetchCalls = [];"
                "let arrayBufferRead = false;"
                "globalThis.fetch = async (path, init) => {"
                "  fetchCalls.push(path);"
                "  return { ok: true, status: 200, body: null,"
                "    arrayBuffer: async () => { arrayBufferRead = true; return new Uint8Array(720 * 1024).fill(97).buffer; } };"
                "};",
                "await showManualVersionPreview(" + json.dumps(self.target.id) + ", { job_id: 'job-noreader-1', filename: 'readerless.cfg', confirmed_at: '' });",
                "await new Promise(resolve => setTimeout(resolve, 30));",
                "return { calls: fetchCalls, arrayBufferRead, text: elementsRegistry['manualSnapshotPreviewBody'].textContent,"
                "  errorText: elementsRegistry['manualSnapshotPreviewError'].textContent,"
                "  errorDisplay: elementsRegistry['manualSnapshotPreviewError'].style.display,"
                "  progressHiddenAfter: elementsRegistry['manualSnapshotPreviewProgress'].hidden };",
            )
        )
        result = run_node_json(self.ui_script(page, body))
        self.assertEqual(result["calls"], [manual_download_route(self.target.id, "job-noreader-1")])
        self.assertFalse(result["arrayBufferRead"], "no unbounded fallback read without a stream reader")
        self.assertEqual(result["text"], "")
        self.assertEqual(result["errorText"], self.PREVIEW_UNAVAILABLE)
        self.assertNotEqual(result["errorDisplay"], "none")
        self.assertTrue(result["progressHiddenAfter"])


    # --- verifier continuation: setView exit, request timeout, history guard --

    def test_probe_route_exit_to_other_view_stops_watcher(self):
        self.require_node()
        page = self.ui_page("operator1")
        nav = extract(UI_EXTRACTS["nav"], "NAV_ITEMS", page)
        set_view_fn = extract(UI_EXTRACTS["set_view"], "setView", page)
        stubs = "\n".join(
            (
                "let currentLogJobId = null;",
                "let viewRenderGeneration = 0;",
                "const captureTargetDropdownState = () => null;",
                "const restoreTargetDropdownState = () => {};",
                "const closeLogPanel = () => {};",
                "const closeJobLogAccordion = () => {};",
                "const stopJobsPolling = () => {};",
                "const stopWorkersPolling = () => {};",
                "const stopTargetsPolling = () => {};",
                "const stopReadModelTimersForView = () => {};",
                "const loadPageData = () => null;",
                "const renderSidebar = () => {};",
                "const renderTopbar = () => {};",
                "const renderDashboard = () => {};",
                "const renderWorkers = () => {};",
                "const renderTargets = () => {};",
                "const renderJobs = () => {};",
                "const renderStorage = () => {};",
                "const renderRetention = () => {};",
                "const renderSecrets = () => {};",
                "const renderUsers = () => {};",
                "const renderSettings = () => {};",
                "const renderReports = () => {};",
            )
        )
        env = "\n".join(
            (
                "elementsRegistry['manualTargetSubmissionStatus'] = fakeElement({ innerHTML: '' });",
                "const statusFetchCalls = [];"
                "let statusAborted = false;"
                "let previewAborted = false;"
                "manualSubmissionRequestTimeoutMs = 100000;"
                "manualSubmissionPollIntervalMs = 20;"
                "globalThis.fetch = async (path, init) => {"
                "  if (init && init.signal) init.signal.addEventListener('abort', () => {"
                "    if (path.indexOf('/submission-status') !== -1) statusAborted = true;"
                "    else previewAborted = true;"
                "  });"
                "  if (path.indexOf('/submission-status') !== -1) {"
                "    statusFetchCalls.push(path);"
                "    return { ok: true, status: 200, json: () => new Promise(() => {}) };"
                "  }"
                "  if (path.indexOf('/versions/') !== -1) return { ok: true, status: 200, body: { getReader: () => ({"
                "    read: () => new Promise(resolve => { previewAborted = false; resolve({ done: true }); }),"
                "    cancel: () => {},"
                "  }) } };"
                "  throw new Error('unexpected fetch path: ' + path);"
                "};",
            )
        )
        body = "\n".join(
            (
                "state.currentRole = 'operator';",
                "state.currentView = 'manualbackups';",
                "state.manualTargets = [" + json.dumps({"id": self.target.id, "name": "edge-router", "enabled": True}) + "];",
                "apiRouter = () => ({ items: [] });",
                env,
                stubs,
                nav,
                set_view_fn,
                "await startManualSubmissionWatch(" + json.dumps(self.target.id) + ", { delayMs: 0 });",
                "await new Promise(resolve => setTimeout(resolve, 12));",
                "const statusCallsAtDetail = statusFetchCalls.length;",
                "void showManualVersionPreview(" + json.dumps(self.target.id) + ", { job_id: 'job-exit-1', filename: 'a.cfg', confirmed_at: '' });",
                "await new Promise(resolve => setTimeout(resolve, 12));",
                "await setView('jobs');",
                "await new Promise(resolve => setTimeout(resolve, 140));",
                "return { statusCallsAtDetail, statusCallsAfterExit: statusFetchCalls.length, statusAborted };",
            )
        )
        script = self.ui_script(page, body)
        result = run_node_json(script)
        self.assertEqual(result["statusCallsAtDetail"], 1)
        # Leaving manualbackups for another view stops the status watcher for
        # good (no further status calls) and aborts the in-flight request.
        self.assertEqual(result["statusCallsAfterExit"], 1)
        self.assertTrue(result["statusAborted"])

    def test_status_request_never_returning_times_out_safely_with_manual_refresh(self):
        self.require_node()
        route = manual_submission_route(self.target.id)
        lines = "\n".join(
            (
                "manualSubmissionRequestTimeoutMs = 20;",
                "manualSubmissionPollIntervalMs = 5;",
                "manualSubmissionPollMaxAttempts = 10;",
                "const apiPaths = [];",
                "state.currentRole = 'operator';",
                "state.manualTargets = [" + json.dumps({"id": self.target.id, "name": "edge-router", "enabled": True}) + "];",
                "apiRouter = path => { apiPaths.push(path); return { items: [] }; };",
                self.STATUS_ENV_JS,
                "elementsRegistry['manualUploadDetails'] = fakeElement({ hidden: true });",
                "let abortedSeen = false;",
                "const statusFetchCalls = [];",
                "globalThis.fetch = async (path, init) => {",
                "  statusFetchCalls.push(path);",
                "  if (path.indexOf('/submission-status') === -1) throw new Error('unexpected fetch path: ' + path);",
                "  if (init && init.signal) init.signal.addEventListener('abort', () => { abortedSeen = true; });",
                "  return { ok: true, status: 200, json: () => new Promise(() => {}) };",
                "};",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                "await renderManualBackups(contentElement);",
                "await new Promise(resolve => setTimeout(resolve, 120));",
                "const callsAtTimeout = statusFetchCalls.slice();",
                "const abortedAtTimeout = abortedSeen;",
                "const regionAtTimeout = elementsRegistry['manualTargetSubmissionStatus'].innerHTML;",
                "const refreshSetAtTimeout = refreshClickHandler !== null;",
                "await new Promise(resolve => setTimeout(resolve, 120));",
                "const callsAfterIdle = statusFetchCalls.length;",
                "void refreshClickHandler();",
                "await new Promise(resolve => setTimeout(resolve, 120));",
                "return { callsAtTimeout, abortedAtTimeout, regionAtTimeout, refreshSetAtTimeout, callsAfterIdle,",
                "  callsFinal: statusFetchCalls.length, abortedFinal: abortedSeen,",
                "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,",
                "  panelHidden: elementsRegistry['manualUploadDetails'].hidden };",
            )
        )
        result = run_node_json(self.ui_script(self.ui_page("operator1"), lines))
        self.assertEqual(result["callsAtTimeout"], [route])
        self.assertTrue(result["abortedAtTimeout"], "the expired request is aborted")
        self.assertIn("<strong>" + self.SUBMISSION_ERROR + "</strong>", result["regionAtTimeout"])
        self.assertIn('id="manualSubmissionRefresh"', result["regionAtTimeout"])
        self.assertTrue(result["refreshSetAtTimeout"])
        self.assertEqual(result["callsAfterIdle"], 1, "no leaked polling after the timeout")
        # The manual refresh re-runs a scoped watcher that also times out; the
        # upload panel stays hidden (read-only refresh, no upload, no reset).
        self.assertEqual(result["callsFinal"], 2)
        self.assertTrue(result["abortedFinal"])
        self.assertEqual(
            result["region"],
            '<strong>' + self.SUBMISSION_ERROR + '</strong> <button type="button" class="btn sm" id="manualSubmissionRefresh">Actualizar</button>',
        )
        self.assertTrue(result["panelHidden"])

    def test_status_request_aborts_on_new_generation_and_stops(self):
        self.require_node()
        env_lines = "\n".join(
            (
                "manualSubmissionRequestTimeoutMs = 100000;",
                "manualSubmissionPollIntervalMs = 5;",
                "let abortedSeen = false;",
                "const statusFetchCalls = [];",
                "globalThis.fetch = async (path, init) => {",
                "  statusFetchCalls.push(path);",
                "  if (path.indexOf('/submission-status') === -1) throw new Error('unexpected fetch path: ' + path);",
                "  if (init && init.signal) init.signal.addEventListener('abort', () => { abortedSeen = true; });",
                "  if (statusFetchCalls.length === 1) return { ok: true, status: 200, json: () => new Promise(() => {}) };",
                "  return { ok: true, status: 200, json: async () => ({ status: 'confirmed' }) };",
                "};",
            )
        )
        body = "\n".join(
            (
                "state.currentRole = 'operator';",
                "state.manualTargets = [" + json.dumps({"id": self.target.id, "name": "edge-router", "enabled": True}) + "];",
                "const apiPaths = [];",
                "apiRouter = path => { apiPaths.push(path); return { items: [] }; };",
                self.STATUS_ENV_JS,
                "elementsRegistry['manualTargetDetailHistory'] = fakeElement({ innerHTML: '', querySelectorAll: () => [] });",
                env_lines,
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                "await renderManualBackups(contentElement);",
                "await new Promise(resolve => setTimeout(resolve, 15));",
                "const callsBeforeRestart = statusFetchCalls.length;",
                "// Re-render of the same detail: a new generation must abort the"
                "// superseded pending request and install a fresh watcher.",
                "await renderManualBackups(contentElement);",
                "await new Promise(resolve => setTimeout(resolve, 60));",
                "return { callsBeforeRestart, callsFinal: statusFetchCalls.length, aborted: abortedSeen,",
                "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML };",
            )
        )
        result = run_node_json(self.ui_script(self.ui_page("operator1"), body))
        self.assertEqual(result["callsBeforeRestart"], 1)
        self.assertEqual(result["callsFinal"], 2)
        self.assertTrue(result["aborted"], "a new generation aborts the superseded request")
        self.assertIn(self.SUBMISSION_CONFIRMED, result["region"])

    def test_slow_initial_history_never_overwrites_confirmed_refresh(self):
        self.seed_confirmed_version()
        history = self.history_for(self.target.id, actor="operator1")
        self.require_node()
        body = "\n".join(
            (
                "state.currentRole = 'operator';",
                "state.manualTargets = [" + json.dumps({"id": self.target.id, "name": "edge-router", "enabled": True}) + "];",
                "let settleInitial = null;",
                "let versionCalls = 0;",
                "const FRESH = " + json.dumps(history) + ";",
                "apiRouter = path => {",
                "  if (path.indexOf('/versions') !== -1) {",
                "    versionCalls += 1;",
                "    if (versionCalls === 1) return new Promise(resolve => { settleInitial = resolve; });",
                "    return Promise.resolve(FRESH);",
                "  }",
                "  return Promise.resolve({ items: [] });",
                "};",
                self.STATUS_ENV_JS,
                "elementsRegistry['manualTargetDetailHistory'] = fakeElement({ innerHTML: '', querySelectorAll: () => [] });",
                "manualSubmissionPollIntervalMs = 5;",
                "manualSubmissionRequestTimeoutMs = 100000;",
                "globalThis.fetch = async (path) => {",
                "  if (path.indexOf('/submission-status') === -1) throw new Error('unexpected fetch path: ' + path);",
                "  return { ok: true, status: 200, json: async () => ({ status: 'confirmed' }) };",
                "};",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                "const renderPromise = renderManualBackups(contentElement);",
                "await new Promise(resolve => setTimeout(resolve, 60));",
                "const freshMarkup = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                "settleInitial({ items: [] });",
                "await renderPromise;",
                "await new Promise(resolve => setTimeout(resolve, 40));",
                "return { freshHasRow: freshMarkup.indexOf('detail.cfg') !== -1,",
                "  finalMarkup: elementsRegistry['manualTargetDetailHistory'].innerHTML,",
                "  unchanged: elementsRegistry['manualTargetDetailHistory'].innerHTML === freshMarkup,",
                "  versionCalls };",
            )
        )
        result = run_node_json(self.ui_script(self.ui_page("operator1"), body))
        self.assertTrue(result["freshHasRow"])
        self.assertEqual(result["versionCalls"], 2)
        # The late, stale initial history write is discarded: the rows the
        # confirmed refresh installed remain authoritative.
        self.assertTrue(result["unchanged"])
        self.assertIn("detail.cfg", result["finalMarkup"])
        self.assertIn("Historial de snapshots", result["finalMarkup"])


class ManualBackupUISettingsTabTests(ManualBackupUIFixture):
    """T2 (S1): visible admin-only route-backed settings tab.

    The design handoff `design/manual-backup-settings-tab/01-visible-settings.html`
    is re-expressed with the shipped tokens (primary white surface for
    Configuración, `--ring` keyboard focus, `--foreground` outline for the
    selected page): semantic route links, exclusive `aria-current="page"`,
    a settings route rendering only the management panel with the existing
    handlers and permissions, member deep links resolving to their plain
    history, and malformed deep hashes resolving conservatively.
    """

    def render_settings_script(self, page, body_lines):
        return run_node_json(self.ui_script(page, "\n".join(body_lines)))

    def test_visible_white_settings_tab_is_route_backed_and_exclusive(self):
        self.require_node()
        page = self.ui_page("admin1")
        targets_json = json.dumps([{"id": self.target.id, "name": "edge-router", "enabled": True}])
        settings_hash = f"#/manualbackups/{self.target.id}/configuracion"
        result = self.render_settings_script(
            page,
            [
                "state.currentRole = 'admin';",
                "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                "apiRouter = () => ({ items: [] });",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                "await renderManualBackups(contentElement);",
                "const historyMarkup = contentElement.innerHTML;",
                "window.location.hash = " + json.dumps(settings_hash) + ";",
                "await renderManualBackups(contentElement);",
                "const settingsMarkup = contentElement.innerHTML;",
                "return { historyMarkup, settingsMarkup, hash: window.location.hash };",
            ],
        )
        history = result["historyMarkup"]
        settings = result["settingsMarkup"]
        # Both panes keep a single heading and the same route-backed tab
        # navigation directly under it.
        for markup in (history, settings):
            self.assertEqual(markup.count("<h2"), 1)
            self.assertIn('<nav class="manual-detail-tabs" aria-label="Secciones del destino">', markup)
        # The Configuración control is the conspicuous white affordance in
        # both panes (token styling is asserted separately against the CSS).
        for markup in (history, settings):
            self.assertIn('<a class="manual-detail-tab manual-detail-tab-settings" href="' + settings_hash + '"', markup)
            self.assertIn('>Configuración</a>', markup)
        # Exactly one selected page per pane, and they never agree.
        self.assertEqual(history.count('aria-current="page"'), 1)
        self.assertEqual(settings.count('aria-current="page"'), 1)
        self.assertIn(
            f'<a class="manual-detail-tab" href="#/manualbackups/{self.target.id}" aria-current="page">Historial</a>',
            history,
        )
        self.assertNotIn(
            f'<a class="manual-detail-tab manual-detail-tab-settings" href="{settings_hash}" aria-current="page">',
            history,
        )
        self.assertIn(
            f'<a class="manual-detail-tab manual-detail-tab-settings" href="{settings_hash}" aria-current="page">Configuración</a>',
            settings,
        )
        self.assertNotIn(
            f'<a class="manual-detail-tab" href="#/manualbackups/{self.target.id}" aria-current="page">',
            settings,
        )
        # The history pane keeps only the existing upload/status/history
        # blocks (no admin settings markup); the save leaves the route alone.
        self.assertNotIn('id="manualTargetConfigSection"', history)
        self.assertIn('id="manualNewVersionButton"', history)
        self.assertIn('id="manualTargetSubmissionStatus"', history)
        self.assertIn('id="manualTargetDetailHistory"', history)
        self.assertIn('id="manualUploadForm"', history)
        self.assertEqual(result["hash"], settings_hash)

    def test_settings_route_renders_only_the_management_panel(self):
        self.require_node()
        page = self.ui_page("admin1")
        targets_json = json.dumps([
            {
                "id": self.target.id, "name": "edge-router", "enabled": True,
                "worker_id": "worker-a", "storage_profile_id": self.profile_id,
                "retention_policy_id": self.policy_id, "allowed_usernames": ["operator1"],
            },
        ])
        result = self.render_settings_script(
            page,
            [
                "state.currentRole = 'admin';",
                "state.storageProfiles = " + json.dumps([{"id": self.profile_id, "name": "profile-1"}]) + ";",
                "state.retentionPolicies = " + json.dumps([{"id": self.policy_id, "name": "policy-1"}]) + ";",
                "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                "apiRouter = () => ({ items: [] });",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/configuracion';",
                "await renderManualBackups(contentElement);",
                "const settings = contentElement.innerHTML;",
                "return { settings };",
            ],
        )
        settings = result["settings"]
        self.assertIn('id="manualTargetConfigSection"', settings)
        self.assertIn("Configuración del destino", settings)
        # The existing readable labels: profile and policy names, never ids.
        self.assertIn("Almacenamiento", settings)
        self.assertIn("Retención", settings)
        self.assertNotIn(f">{self.profile_id}<", settings)
        self.assertNotIn(f">{self.policy_id}<", settings)
        # Same handlers and permissions: edit, retention and admin-only
        # danger zone stay wired to the previous behavior.
        self.assertIn('id="manualTargetEditForm"', settings)
        self.assertIn('id="manualRetentionRun"', settings)
        self.assertIn('id="manualDangerZone"', settings)
        self.assertIn('id="manualDeleteTargetButton"', settings)
        # No accordion and no fetch of history, uploads or bytes.
        self.assertNotIn("<details", settings)
        self.assertNotIn("<summary", settings)
        for absent in (
            'id="manualUploadForm"',
            'id="manualUploadDetails"',
            'id="manualTargetSubmissionStatus"',
            'id="manualTargetDetailHistory"',
            'id="manualNewVersionButton"',
            "Cargando historial",
            'id="manualSnapshotShowButton"',
            "/download",
        ):
            self.assertNotIn(absent, settings)

    def test_member_deep_settings_link_resolves_to_plain_history(self):
        self.require_node()
        page = self.ui_page("operator1")
        targets_json = json.dumps([{"id": self.target.id, "name": "edge-router", "enabled": True}])
        result = self.render_settings_script(
            page,
            [
                "state.currentRole = 'operator';",
                "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                "apiRouter = () => ({ items: [] });",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/configuracion';",
                "await renderManualBackups(contentElement);",
                "const memberSettings = contentElement.innerHTML;",
                "window.location.hash = '#/manualbackups/absent-id/configuracion';",
                "await renderManualBackups(contentElement);",
                "const memberMiss = contentElement.innerHTML;",
                "return { memberSettings, memberMiss };",
            ],
        )
        member = result["memberSettings"]
        # The authorized target resolves to the normal history view: no admin
        # navigation, no management controls, no white settings control.
        self.assertIn('id="manualTargetDetailHistory"', member)
        self.assertIn('id="manualUploadForm"', member)
        self.assertNotIn('class="manual-detail-tabs"', member)
        self.assertNotIn('aria-current="page"', member)
        self.assertNotIn("manual-detail-tab-settings", member)
        self.assertNotIn("manualTargetEditForm", member)
        self.assertNotIn("manualRetentionRun", member)
        self.assertNotIn("manualDangerZone", member)
        self.assertNotIn("manualDeleteTargetButton", member)
        self.assertEqual(result["memberMiss"].count("Sin targets manuales asignados"), 1)
        for absent in ("manualTargetEditForm", "configuracion"):
            self.assertNotIn(absent, result["memberMiss"])

    def test_admin_config_route_miss_stays_uniform_for_absent_targets(self):
        self.require_node()
        page = self.ui_page("admin1")
        result = self.render_settings_script(
            page,
            [
                "state.currentRole = 'admin';",
                "state.manualTargets = [];",
                "apiRouter = () => ({ items: [] });",
                "window.location.hash = '#/manualbackups/absent-id/configuracion';",
                "await renderManualBackups(contentElement);",
                "const adminMiss = contentElement.innerHTML;",
                "return { adminMiss };"
            ],
        )
        miss = result["adminMiss"]
        self.assertIn("Sin targets manuales", miss)
        self.assertIn('href="#/manualbackups"', miss)
        for absent in (
            'id="manualTargetConfigSection"',
            "manualTargetEditForm",
            'class="manual-detail-tabs"',
            'id="manualTargetDetailHistory"',
            "404",
            "No se pudo cargar",
        ):
            self.assertNotIn(absent, miss)

    def test_malformed_settings_deep_hash_falls_back_to_the_normal_history(self):
        self.require_node()
        page = self.ui_page("admin1")
        targets_json = json.dumps([{"id": self.target.id, "name": "edge-router", "enabled": True}])
        result = self.render_settings_script(
            page,
            [
                "state.currentRole = 'admin';",
                "state.manualTargets = JSON.parse(" + json.dumps(targets_json) + ");",
                "apiRouter = () => ({ items: [] });",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/configuracion/extra';",
                "await renderManualBackups(contentElement);",
                "const extraSegment = contentElement.innerHTML;",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/CONFIGURACION';",
                "await renderManualBackups(contentElement);",
                "const otherTab = contentElement.innerHTML;",
                "return { extraSegment, otherTab };",
            ],
        )
        for markup in (result["extraSegment"], result["otherTab"]):
            # Conservative fallback: the ordinary detail view, never the admin
            # settings panel, and unrelated routing (versions route, list)
            # stays untouched.
            self.assertIn('id="manualTargetDetailHistory"', markup)
            self.assertIn('id="manualUploadForm"', markup)
            self.assertNotIn('id="manualTargetConfigSection"', markup)

    def test_admin_edit_save_stays_on_settings_and_reports_in_the_live_pane(self):
        self.require_node()
        page = self.ui_page("admin1")
        target_json = json.dumps(
            {"id": self.target.id, "name": "edge-router", "enabled": True,
             "storage_profile_id": self.profile_id, "retention_policy_id": None,
             "allowed_usernames": ["operator1"]}
        )
        result = self.render_settings_script(
            page,
            [
                "state.currentRole = 'admin';",
                "state.currentView = 'manualbackups';",
                "state.manualTargets = [" + target_json + "];",
                "const staleStatus = fakeElement({ innerHTML: '' });",
                "const freshStatus = fakeElement({ innerHTML: '' });",
                "elementsRegistry['manualEditStatus'] = staleStatus;",
                "elementsRegistry['manualTargetEditForm'] = fakeElement({ dataset: { manualTarget: " + json.dumps(self.target.id) + " } });",
                "elementsRegistry['manualEditName'] = fakeElement({ value: 'edge-router' });",
                "elementsRegistry['manualEditRetention'] = fakeElement({ value: '' });",
                "elementsRegistry['manualEditUsers'] = fakeElement({ value: 'operator1' });",
                "elementsRegistry['manualEditEnabled'] = fakeElement({ checked: false });",
                "elementsRegistry['manualEditSubmit'] = fakeElement();",
                "elementsRegistry['manualEditError'] = fakeElement({ textContent: '', style: { display: 'none' } });",
                # One script line per element: the JS stub must keep real newlines.
                "const patchCalls = [];",
                "apiRouter = (path, payload) => {",
                "  if (path === '/api/v1/manual-backup-targets/' + " + json.dumps(self.target.id) + ") {",
                "    patchCalls.push({ path, payload });",
                "    return " + target_json + ";",
                "  }",
                "  if (path === '/api/v1/manual-backup-targets') {",
                "    elementsRegistry['manualEditStatus'] = freshStatus;",
                "    return { items: [" + target_json + "] };",
                "  }",
                "  return { items: [] };",
                "};",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/configuracion';",
                "await renderManualBackups(contentElement);",
                "const liveForms = {",
                "  editForm: elementsRegistry['manualTargetEditForm'],",
                "  name: elementsRegistry['manualEditName'],",
                "  retention: elementsRegistry['manualEditRetention'],",
                "  users: elementsRegistry['manualEditUsers'],",
                "  enabled: elementsRegistry['manualEditEnabled'],",
                "  submit: elementsRegistry['manualEditSubmit'],",
                "  error: elementsRegistry['manualEditError'],",
                "};",
                "for (const key of Object.keys(liveForms)) {"
                "  if (!liveForms[key]) throw new Error('missing live element: ' + key);"
                "}",
                "await handleManualEditSubmit(state.manualTargets[0]);",
                "return {",
                "  patchCalls,",
                "  hash: window.location.hash,",
                "  liveStatus: freshStatus.innerHTML,",
                "  staleStatus: staleStatus.innerHTML,",
                "  markup: contentElement.innerHTML,",
                "};",
            ],
        )
        settings_hash = f"#/manualbackups/{self.target.id}/configuracion"
        # Exactly one PATCH to the documented route with exactly the
        # documented payload shape.
        self.assertEqual(len(result["patchCalls"]), 1)
        self.assertEqual(result["patchCalls"][0]["path"], f"/api/v1/manual-backup-targets/{self.target.id}")
        self.assertEqual(
            result["patchCalls"][0]["payload"],
            {"name": "edge-router", "retention_policy_id": None, "enabled": False},
        )
        # The route stays on Configuración and the result lands on the live
        # pane, never on the node captured before the re-render.
        self.assertEqual(result["hash"], settings_hash)
        self.assertIn("Cambios guardados", result["liveStatus"])
        self.assertEqual(result["staleStatus"], "")
        self.assertEqual(result["markup"].count('aria-current="page"'), 1)
        self.assertIn(
            f'<a class="manual-detail-tab manual-detail-tab-settings" href="{settings_hash}" aria-current="page">Configuración</a>',
            result["markup"],
        )
        self.assertIn('id="manualTargetConfigSection"', result["markup"])

    def test_legacy_conversion_and_role_mode_send_only_role_grants(self):
        self.require_node()
        result = run_node_json(self.ui_script(self.ui_page("admin1"), r'''
const legacy = {id: "target-a", name: "Router", enabled: true, allowed_usernames: ["alice"]};
const managed = {...legacy, allowed_usernames: [], allowed_roles: ["operator", "viewer"]};
let submit, change;
elementsRegistry.manualTargetEditForm = fakeElement({addEventListener: (_, fn) => {submit = fn;}});
elementsRegistry.manualEditConvert = fakeElement({checked: false, addEventListener: (_, fn) => {change = fn;}});
elementsRegistry.manualEditRoles = fakeElement({hidden: true});
elementsRegistry.manualEditUsers = fakeElement({value: "alice"});
elementsRegistry.manualEditRole_operator = fakeElement({checked: true});
elementsRegistry.manualEditRole_viewer = fakeElement({checked: true});
elementsRegistry.manualEditName = fakeElement({value: "Router"});
elementsRegistry.manualEditRetention = fakeElement({value: ""});
elementsRegistry.manualEditEnabled = fakeElement({checked: true});
elementsRegistry.manualEditError = fakeElement();
elementsRegistry.manualEditSubmit = fakeElement();
const patches = [];
apiRouter = (path, payload) => {
  if (payload) patches.push({path, payload});
  return {items: []};
};
const legacyMarkup = manualTargetConfigMarkup(legacy);
const roleMarkup = manualTargetConfigMarkup(managed);
const roleCard = manualTargetCardMarkup(managed, true);
const memberCard = manualTargetCardMarkup(managed, false);
const adminOnlyCard = manualTargetCardMarkup({...managed, allowed_roles: []}, true);
bindManualDetail(legacy);
if (change) {
  elementsRegistry.manualEditConvert.checked = true;
  change();
}
const rolesRevealed = elementsRegistry.manualEditRoles.hidden === false;
await handleManualEditSubmit(legacy);
elementsRegistry.manualEditConvert.checked = false;
elementsRegistry.manualEditRole_operator.checked = false;
elementsRegistry.manualEditRole_viewer.checked = false;
await handleManualEditSubmit(managed);
elementsRegistry.manualEditUsers.value = " alice, bob ";
await handleManualEditSubmit(legacy);
return {legacyMarkup, roleMarkup, roleCard, memberCard, adminOnlyCard, rolesRevealed, patches,
        bound: Boolean(submit), error: elementsRegistry.manualEditError.textContent};
'''))
        self.assertIn("alice", result["legacyMarkup"])
        self.assertIn("Autorizar por rol", result["legacyMarkup"])
        self.assertIn("reemplaza", result["legacyMarkup"])
        self.assertIn("historial existente", result["legacyMarkup"])
        self.assertTrue(result["rolesRevealed"])
        self.assertTrue(result["bound"])
        self.assertNotIn("manualEditConvert", result["roleMarkup"])
        for markup in (result["roleMarkup"], result["roleCard"]):
            self.assertIn("Perfiles autorizados", markup)
            self.assertIn("Operador, Lector", markup)
        self.assertNotIn("Perfiles autorizados", result["memberCard"])
        self.assertIn("Solo administradores", result["adminOnlyCard"])
        self.assertEqual(result["error"], "")
        self.assertEqual(result["patches"], [
            {"path": "/api/v1/manual-backup-targets/target-a",
             "payload": {"name": "Router", "retention_policy_id": None, "enabled": True, "allowed_roles": roles}}
            for roles in (["operator", "viewer"], [])
        ] + [{"path": "/api/v1/manual-backup-targets/target-a",
              "payload": {"name": "Router", "retention_policy_id": None, "enabled": True,
                          "allowed_usernames": ["alice", "bob"]}}])

    def test_rendering_settings_stops_the_prior_submission_watcher(self):
        self.require_node()
        page = self.ui_page("admin1")
        result = self.render_settings_script(
            page,
            [
                "state.currentRole = 'admin';",
                "state.currentView = 'manualbackups';",
                "state.manualTargets = [" + json.dumps({"id": self.target.id, "name": "edge-router", "enabled": True}) + "];",
                "apiRouter = () => ({ items: [] });",
                "elementsRegistry['manualTargetSubmissionStatus'] = fakeElement({ innerHTML: '' });",
                "const statusFetchCalls = [];",
                "let statusAborted = false;",
                "manualSubmissionRequestTimeoutMs = 100000;",
                "manualSubmissionPollIntervalMs = 20;",
                "globalThis.fetch = async (path, init) => {",
                "  if (init && init.signal) init.signal.addEventListener('abort', () => {",
                "    if (path.indexOf('/submission-status') !== -1) statusAborted = true;",
                "  });",
                "  if (path.indexOf('/submission-status') !== -1) {",
                "    statusFetchCalls.push(path);",
                "    return { ok: true, status: 200, json: () => new Promise(() => {}) };",
                "  }",
                "  throw new Error('unexpected fetch path: ' + path);",
                "};",
                "await startManualSubmissionWatch(" + json.dumps(self.target.id) + ", { delayMs: 0 });",
                "await new Promise(resolve => setTimeout(resolve, 12));",
                "const callsOnHistory = statusFetchCalls.length;",
                "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + " + '/configuracion';",
                "await renderManualBackups(contentElement);",
                "const settingsMarkup = contentElement.innerHTML;",
                "await new Promise(resolve => setTimeout(resolve, 120));",
                "return {",
                "  callsOnHistory, callsAfterSettings: statusFetchCalls.length, statusAborted,",
                "  settingsMarkup, statusRegion: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,",
                "};",
            ],
        )
        # The watcher polls once on the history route and never again after
        # the settings pane renders; its in-flight request is aborted.
        self.assertEqual(result["callsOnHistory"], 1)
        self.assertEqual(result["callsAfterSettings"], 1)
        self.assertTrue(result["statusAborted"])
        self.assertNotIn('id="manualTargetSubmissionStatus"', result["settingsMarkup"])

    def test_served_css_styles_the_visible_settings_tab(self):
        status, css, _headers = self.request("GET", "/styles/components.css")
        self.assertEqual(status, 200)
        self.assertEqual(css.count("{"), css.count("}"))
        # The visible tab row exists with the token-based white settings
        # control, a selected page state distinct from keyboard focus, and a
        # narrow-screen reflow.
        for rule in (
            ".manual-detail-tabs {",
            ".manual-detail-tab {",
            ".manual-detail-tab:hover",
            ".manual-detail-tab:focus-visible { outline: 2px solid var(--ring); outline-offset: 3px; }",
            ".manual-detail-tab[aria-current=\"page\"] { outline: 2px solid var(--foreground); outline-offset: 2px; }",
            ".manual-detail-tab-settings {",
            "background: var(--primary);",
            "color: var(--primary-foreground);",
        ):
            self.assertIn(rule, css)
        settings_block = css.split(".manual-detail-tab-settings {", 1)[1].split("}", 1)[0]
        self.assertIn("background: var(--primary);", settings_block)
        self.assertIn("color: var(--primary-foreground);", settings_block)
        reflow = css.split("@media (max-width: 640px)", 1)[1]
        self.assertIn(".manual-detail-tab", reflow)

    def test_settings_layout_keeps_metadata_and_form_aligned(self):
        status, css, _headers = self.request("GET", "/styles/components.css")
        self.assertEqual(status, 200)
        for selector, declarations in (
            (".manual-settings-workspace", ("width: 100%", "min-width: 0")),
            (".manual-config-meta-row", ("display: grid", "grid-template-columns:")),
            (".manual-config-value", ("text-align: start", "overflow-wrap: anywhere")),
            ("#manualTargetEditForm .form-grid", ("repeat(2, minmax(0, 1fr))",)),
            (".manual-config-enabled", ("min-height:",)),
            (".manual-config-enabled input:checked + .manual-config-switch-track", ("background: var(--primary)",)),
            (".manual-config-enabled input:focus-visible + .manual-config-switch-track", ("outline:",)),
            (".manual-config-retention", ("display: flex", "flex-wrap: wrap")),
        ):
            rule = re.search(re.escape(selector) + r"\s*\{([^}]+)\}", css)
            self.assertIsNotNone(rule, selector)
            for declaration in declarations:
                self.assertIn(declaration, rule.group(1))
            if selector == ".manual-settings-workspace":
                self.assertNotIn("max-width", rule.group(1))
        self.assertRegex(css, r"@media \(max-width: 640px\)\s*\{\s*\.manual-config-meta-row,\s*#manualTargetEditForm \.form-grid\s*\{\s*grid-template-columns: minmax\(0, 1fr\)")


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

    def test_upload_without_ticket_omits_the_key_and_keeps_the_note(self):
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
  "pegado desde el ticket 42",
  { fetchImpl: submitImpl }
);
const metadata = calls[0].init.headers["X-Manual-Backup-Metadata"];
return atob(metadata.replace(/-/g, "+").replace(/_/g, "/"));
'''
        result = run_node_json(self.ui_script(page, body))
        self.assertEqual(json.loads(result), {"filename": "pasted.cfg", "note": "pegado desde el ticket 42"})

    def test_upload_helper_requires_a_trimmed_nonblank_note(self):
        self.require_node()
        page = self.ui_page("operator1")
        body = r'''
const calls = [];
const submitImpl = async (path, init) => { calls.push({ path, init }); return { ok: true, status: 202, json: async () => ({}) }; };
const outcomes = [];
for (const note of [undefined, null, "", "   ", "\t\n"]) {
  try {
    await submitManualBackup("target-1", new TextEncoder().encode("paste"), "pasted.cfg", "", note, { fetchImpl: submitImpl });
    outcomes.push("resolved");
  } catch (caught) { outcomes.push(caught.message); }
}
// A padded note is trimmed into the canonical header.
const headers = [];
const capture = async (path, init) => { headers.push(init.headers["X-Manual-Backup-Metadata"]); return { ok: true, status: 202, json: async () => ({}) }; };
await submitManualBackup("target-1", new TextEncoder().encode("paste"), "pasted.cfg", "  ", "  cambio real  ", { fetchImpl: capture });
const firstHeaderBody = atob(headers[0].replace(/-/g, "+").replace(/_/g, "/"));
return { outcomes, postCalls: calls.length, note: JSON.parse(firstHeaderBody).note, ticketEmpty: firstHeaderBody.indexOf("change_ticket") };
'''
        script = self.ui_script(page, body)
        result = run_node_json(script)
        # Every blank/missing note is rejected before any request; the padded
        # note is trimmed into the metadata.
        self.assertEqual(result["postCalls"], 0)
        self.assertEqual(len(result["outcomes"]), 5)
        self.assertEqual(len(set(result["outcomes"])), 1)
        self.assertIn("obligatoria", result["outcomes"][0])
        self.assertIn("cambió", result["outcomes"][0])
        self.assertEqual(result["note"], "cambio real")
        self.assertEqual(result["ticketEmpty"], -1, "a padded empty ticket stays omitted")

    def test_upload_note_required_api_error_maps_to_spanish_message(self):
        self.require_node()
        page = self.ui_page("operator1")
        body = r'''
const submitImpl = async () => ({
  ok: false,
  status: 400,
  statusText: "Bad Request",
  json: async () => ({ error: "note is required" }),
});
let error = null;
let status = null;
try {
  await submitManualBackup("target-1", new TextEncoder().encode("x"), "y.cfg", "", "cambio", { fetchImpl: submitImpl });
} catch (caught) { error = caught.message; status = caught.status; }
return { error, status };
'''
        result = run_node_json(self.ui_script(page, body))
        self.assertEqual(result["status"], 400)
        # The raw server literal is never surfaced; the required-note notice
        # is the visible Spanish message.
        self.assertNotIn("note is required", result["error"])
        self.assertIn("obligatoria", result["error"])

    def test_upload_sends_one_post_and_keeps_form_data_on_validation_failure(self):
        """S3/S2: missing note blocks the submit with the visible Spanish
        notice, keeps every field value, and never changes any state."""
        self.require_node()
        page = self.ui_page("operator1")
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                    "apiRouter = () => ({ items: [] });",
                    "const uploadCalls = [];",
                    "const statusFetchCalls = [];",
                    "globalThis.fetch = async (path, init) => {",
                    "  if (path.indexOf('/submission-status') !== -1) { statusFetchCalls.push(path); return { ok: true, status: 200, json: async () => ({ status: null }) }; }",
                    "  uploadCalls.push({ path, method: init && init.method });",
                    "  return { ok: true, status: 202, json: async () => ({ job_id: 'job-x' }) };",
                    "};",
                    "elementsRegistry['manualUploadForm'] = fakeElement({ reset: () => {} });",
                    "elementsRegistry['manualUploadError'] = fakeElement();",
                    "elementsRegistry['manualUploadStatus'] = fakeElement();",
                    "let noteFocused = false;",
                    "elementsRegistry['manualNote'] = fakeElement({ value: '   ', focus: () => { noteFocused = true; } });",
                    "elementsRegistry['manualUploadSubmit'] = fakeElement();",
                    "elementsRegistry['manualUploadFile'] = fakeElement({ files: [] });",
                    "elementsRegistry['manualSourceText'] = fakeElement({ checked: true });",
                    "elementsRegistry['manualPasteText'] = fakeElement({ value: 'set snmp community public' });",
                    "elementsRegistry['manualPasteFilename'] = fakeElement({ value: 'pasted.cfg' });",
                    "elementsRegistry['manualChangeTicket'] = fakeElement({ value: 'CHG-9' });",
                    "elementsRegistry['manualTargetSubmissionStatus'] = fakeElement({ innerHTML: '' });",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "const initialEntryProbes = statusFetchCalls.length;",
                    "try { await handleManualUploadSubmit(state.manualTargets[0]); } catch (caught) { void caught; }",
                    "return {",
                    "  labelText: contentElement.innerHTML.indexOf('¿Qué cambió? (obligatorio)') !== -1,",
                    "  errorText: elementsRegistry['manualUploadError'].textContent,",
                    "  errorVisible: elementsRegistry['manualUploadError'].style.display !== 'none',",
                    "  postCalls: uploadCalls.length, entryProbes: initialEntryProbes, statusProbes: statusFetchCalls.length,",
                    "  noteFocused, regionAfter: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,",
                    "  pastedValue: elementsRegistry['manualPasteText'].value, ticketValue: elementsRegistry['manualChangeTicket'].value };",
                )
            ),
        )
        result = run_node_json(script)
        # The label is required and the Spanish notice is shown inline.
        self.assertTrue(result["labelText"])
        self.assertIn("obligatoria", result["errorText"])
        self.assertTrue(result["errorVisible"])
        # No POST for a blank note; the old watcher is not replaced by a
        # sending state either.
        self.assertEqual(result["postCalls"], 0)
        self.assertEqual(result["statusProbes"], result["entryProbes"])
        # The focus lands on the note field for direct correction.
        self.assertTrue(result["noteFocused"])

    def test_upload_flow_shows_queue_state_without_the_job_id(self):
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
                    "elementsRegistry['manualUploadFile'] = fakeElement({ files: [{ name: 'inactive.cfg', arrayBuffer: () => { throw Error('Inactive file read'); } }] });",
                    "elementsRegistry['manualSourceText'] = fakeElement({ checked: true });",
                    "elementsRegistry['manualPasteText'] = fakeElement({ value: 'set service dns forwarder address 10.0.0.1' });",
                    "elementsRegistry['manualPasteFilename'] = fakeElement({ value: 'pasted.cfg' });",
                    "elementsRegistry['manualChangeTicket'] = fakeElement({ value: 'CHG-42' });",
                    "elementsRegistry['manualNote'] = fakeElement({ value: 'revisar luego' });",
                    "elementsRegistry['manualTargetSubmissionStatus'] = fakeElement({ innerHTML: '' });",
                    "state.manualTargets = [{ id: %s, name: 'edge-router', enabled: true }];" % json.dumps(self.target.id),
                    "let uploadPath = null; let uploadHeaders = null; let uploadLength = null; let regionAtPost = '';",
                    "apiRouter = path => ({ items: [] });",
                    "globalThis.fetch = async (path, init) => {",
                    "  if (path.indexOf('/submissions') !== -1) {",
                    "    uploadPath = path; uploadHeaders = init.headers; uploadLength = init.body.length;",
                    "    regionAtPost = elementsRegistry['manualTargetSubmissionStatus'].innerHTML;",
                    "    return { ok: true, status: 202, statusText: 'Accepted', json: async () => ({ job_id: 'job-queued-7' }) };",
                    "  }",
                    "  return { ok: true, status: 200, json: () => new Promise(() => {}) };",
                    "};",
                    "await renderManualBackups(contentElement);",
                    "const detailMarkup = contentElement.innerHTML;",
                    "await handleManualUploadSubmit(state.manualTargets[0]);",
                    "return { detail: detailMarkup, regionAtPost,",
                    "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,",
                    "  status: elementsRegistry['manualUploadStatus'].innerHTML,",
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
        # The status region owns the truth: immediate sending state at the
        # POST, queued feedback right after, never a raw job id anywhere.
        self.assertIn("Enviando archivo…", result["regionAtPost"])
        self.assertIn("snap-spinner-sm", result["regionAtPost"])
        self.assertIn("Subida en cola", result["region"])
        self.assertNotIn("job-queued-7", result["region"])
        self.assertNotIn('data-manual-job-id', result["region"])
        self.assertEqual(result["status"], "")
        self.assertEqual(result["errorHidden"], "none")
        # Detail route: only this target's panel, back link, no management
        # controls for a member and no create accordion.
        self.assertIn('href="#/manualbackups"', result["detail"])
        self.assertIn('id="manualUploadForm"', result["detail"])
        self.assertNotIn("manualTargetEditForm", result["detail"])
        self.assertNotIn("manualTargetCreateForm", result["detail"])

    def test_upload_preparing_state_before_file_read_with_gate_and_size_pregate(self):
        """S2/S3: the sending state and the per-target gate are visible before
        any async file read; an oversized reported size is rejected without
        reading; a duplicate click reuses the in-flight upload without a
        second transport; the gate releases after completion."""
        self.require_node()
        page = self.ui_page("operator1")
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "manualSubmissionPollIntervalMs = 5;",
                    "manualSubmissionPollMaxAttempts = 50;",
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                    "apiRouter = path => ({ items: [] });",
                    "const uploadCalls = [];",
                    "const statusFetchCalls = [];",
                    "let readCalls = 0;",
                    "let settleRead = null;",
                    "let resetCount = 0;",
                    "const submissionsStub = async (path, init) => {",
                    "  uploadCalls.push({ path, method: init && init.method });",
                    "  return { ok: true, status: 202, statusText: 'Accepted', json: async () => ({ job_id: 'job-gate-1' }) };",
                    "};",
                    "globalThis.fetch = async (path, init) => {",
                    "  if (path.indexOf('/submission-status') !== -1) { statusFetchCalls.push(path); return { ok: true, status: 200, json: async () => ({ status: null }) }; }",
                    "  if (path.indexOf('/submissions') !== -1) return submissionsStub(path, init);",
                    "  throw new Error('unexpected fetch path: ' + path);",
                    "};",
                    "elementsRegistry['manualUploadForm'] = fakeElement({ reset: () => { resetCount += 1; } });",
                    "elementsRegistry['manualUploadError'] = fakeElement();",
                    "elementsRegistry['manualUploadStatus'] = fakeElement();",
                    "elementsRegistry['manualUploadSubmit'] = fakeElement({ innerHTML: 'Subir version', disabled: false });",
                    "elementsRegistry['manualChangeTicket'] = fakeElement({ value: '' });",
                    "elementsRegistry['manualNote'] = fakeElement({ value: 'cambio con archivo' });",
                    "elementsRegistry['manualTargetSubmissionStatus'] = fakeElement({ innerHTML: '' });",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "await new Promise(resolve => setTimeout(resolve, 10));",
                    "// 1) Oversized reported size: no read at all.",
                    "const hugeFile = { name: 'huge.cfg', size: " + str(MANUAL_MAX_BYTES) + " + 1, arrayBuffer: async () => { readCalls += 1; return new ArrayBuffer(0); } };",
                    "elementsRegistry['manualUploadFile'] = fakeElement({ files: [hugeFile] });",
                    "let oversizeError = null;",
                    "try { await handleManualUploadSubmit(state.manualTargets[0]); } catch (caught) { oversizeError = caught.message; }",
                    "const readCallsAfterOversize = readCalls;",
                    "const postsAfterOversize = uploadCalls.length;",
                    "const regionAfterOversize = elementsRegistry['manualTargetSubmissionStatus'].innerHTML;",
                    "const buttonAfterOversize = elementsRegistry['manualUploadSubmit'].innerHTML;",
                    "// 2) Deferred read: preparing state visible from the click.",
                    "const smallFile = { name: 'small.cfg', size: 10, arrayBuffer: () => new Promise(resolve => { settleRead = () => resolve(new ArrayBuffer(10)); }) };",
                    "elementsRegistry['manualUploadFile'] = fakeElement({ files: [smallFile] });",
                    "const inFlight = handleManualUploadSubmit(state.manualTargets[0]);",
                    "const stateDuringRead = {",
                    "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,",
                    "  disabled: elementsRegistry['manualUploadSubmit'].disabled,",
                    "  label: elementsRegistry['manualUploadSubmit'].innerHTML,",
                    "};",
                    "const duplicate = handleManualUploadSubmit(state.manualTargets[0]);",
                    "// The deferred read already started (settleRead assigned) before",
                    "// the duplicate; no second read can start behind the gate.",
                    "const readStartedBeforeDuplicate = typeof settleRead === 'function';",
                    "settleRead();",
                    "await inFlight; await duplicate;",
                    "const postsAfterOneUpload = uploadCalls.length;",
                    "const regionAfterQueued = elementsRegistry['manualTargetSubmissionStatus'].innerHTML;",
                    "const resetsAfterUpload = resetCount;",
                    "// 3) Gate released: a new submit posts again.",
                    "elementsRegistry['manualUploadFile'] = fakeElement({ files: [] });",
                    "elementsRegistry['manualSourceText'] = fakeElement({ checked: true });",
                    "elementsRegistry['manualPasteText'] = fakeElement({ value: 'set snmp community public' });",
                    "elementsRegistry['manualPasteFilename'] = fakeElement({ value: 'pasted.cfg' });",
                    "await handleManualUploadSubmit(state.manualTargets[0]);",
                    "return { oversizeError, readCallsAfterOversize, postsAfterOversize, regionAfterOversize,",
                    "  buttonAfterOversize, stateDuringRead, readStartedBeforeDuplicate, postsAfterOneUpload, regionAfterQueued,",
                    "  resetsAfterUpload, postsFinal: uploadCalls.length, statusCallsFinal: statusFetchCalls.length,",
                    "  alerts };",
                )
            ),
        ).replace("const alert = () => {};", "const alerts = []; const alert = message => alerts.push(message);", 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        # Oversized reported size is rejected before the read with the same
        # clear 16 MiB message; region cleared and button restored.
        self.assertEqual(result["readCallsAfterOversize"], 0)
        self.assertEqual(result["postsAfterOversize"], 0)
        self.assertIn("16 MiB", result["oversizeError"])
        self.assertEqual(result["regionAfterOversize"], "")
        self.assertEqual(result["buttonAfterOversize"], "Subir version")
        # Deferred read: sending region and busy button before the read
        # settles; the duplicate click shares the single transport.
        self.assertIn("Enviando archivo…", result["stateDuringRead"]["region"])
        self.assertIn("snap-spinner-sm", result["stateDuringRead"]["region"])
        self.assertTrue(result["stateDuringRead"]["disabled"])
        self.assertIn("Subiendo…", result["stateDuringRead"]["label"])
        self.assertTrue(result["readStartedBeforeDuplicate"])
        self.assertEqual(result["postsAfterOneUpload"], 1)
        self.assertEqual(result["resetsAfterUpload"], 1)
        self.assertIn("Subida en cola", result["regionAfterQueued"])
        # The gate released: the follow-up submit posts again (no stuck gate).
        self.assertEqual(result["postsFinal"], 2)

    def test_deferred_upload_completion_after_navigation_leaves_other_target_untouched(self):
        """An accepted POST that settles after navigating to another target
        neither stops that target's watcher nor renders, resets or clears
        detached UI; the upload itself is never aborted."""
        self.require_node()
        page = self.ui_page("operator1")
        target_b = self.disabled_target.id
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "manualSubmissionPollIntervalMs = 5;",
                    "manualSubmissionPollMaxAttempts = 1000;",
                    "manualSubmissionRequestTimeoutMs = 100000;",
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [",
                    "  { id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true },",
                    "  { id: " + json.dumps(target_b) + ", name: 'legacy-router', enabled: true },",
                    "];",
                    "apiRouter = path => ({ items: [] });",
                    "const uploadCalls = [];",
                    "const statusCalls = [];",
                    "let settleUpload = null;",
                    "let resetCount = 0;",
                    "globalThis.fetch = async (path, init) => {",
                    "  if (path.indexOf('/submissions') !== -1) {",
                    "    uploadCalls.push({ path });",
                    "    return new Promise(resolve => {",
                    "      settleUpload = () => resolve({ ok: true, status: 202, statusText: 'Accepted', json: async () => ({ job_id: 'job-stale-1' }) });",
                    "    });",
                    "  }",
                    "  statusCalls.push(path);",
                    "  return { ok: true, status: 200, json: async () => ({ status: 'pending' }) };",
                    "};",
                    "elementsRegistry['manualUploadForm'] = fakeElement({ reset: () => { resetCount += 1; } });",
                    "elementsRegistry['manualUploadError'] = fakeElement();",
                    "elementsRegistry['manualUploadStatus'] = fakeElement();",
                    "elementsRegistry['manualUploadSubmit'] = fakeElement({ innerHTML: 'Subir version', disabled: false });",
                    "elementsRegistry['manualUploadFile'] = fakeElement({ files: [] });",
                    "elementsRegistry['manualSourceText'] = fakeElement({ checked: true });",
                    "elementsRegistry['manualPasteText'] = fakeElement({ value: 'config del destino a' });",
                    "elementsRegistry['manualPasteFilename'] = fakeElement({ value: 'a.cfg' });",
                    "elementsRegistry['manualChangeTicket'] = fakeElement({ value: '' });",
                    "elementsRegistry['manualNote'] = fakeElement({ value: 'cambio destino a' });",
                    "elementsRegistry['manualTargetSubmissionStatus'] = fakeElement({ innerHTML: '' });",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "await new Promise(resolve => setTimeout(resolve, 12));",
                    "const entryCalls = statusCalls.slice();",
                    "const uploadPromise = handleManualUploadSubmit(state.manualTargets[0]);",
                    "await new Promise(resolve => setTimeout(resolve, 5));",
                    "// Navigate to the other target while the upload is in flight.",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(target_b) + ";",
                    "await renderManualBackups(contentElement);",
                    "const callsAtArrival = statusCalls.slice();",
                    "await new Promise(resolve => setTimeout(resolve, 15));",
                    "const bCallsBeforeSettle = statusCalls.slice();",
                    "// The accepted upload settles after the navigation.",
                    "settleUpload();",
                    "await uploadPromise;",
                    "await new Promise(resolve => setTimeout(resolve, 25));",
                    "const callsFinal = statusCalls.slice();",
                    "return { entryCalls, callsAtArrival, statusAfterSettle: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,",
                    "  resetCount, pasteValue: elementsRegistry['manualPasteText'].value, uploadCalls,",
                    "  bCalls: callsFinal.length - bCallsBeforeSettle.length + bCallsBeforeSettle.length - callsAtArrival.length,",
                    "  bWatcherAlive: callsFinal.length > bCallsBeforeSettle.length,",
                    "  allStatusAfterEntryOnB: callsFinal.slice(entryCalls.length).every(p => p.indexOf('" + target_b + "') !== -1),",
                    "  alerts };",
                )
            ),
        ).replace("const alert = () => {};", "const alerts = []; const alert = message => alerts.push(message);", 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        # One transport total; the accepted upload is never aborted.
        self.assertEqual(len(result["uploadCalls"]), 1)
        # The deferred completion did not reset the detached form or drop its
        # data, and never rendered its queued state over the other target.
        self.assertEqual(result["resetCount"], 0)
        self.assertEqual(result["pasteValue"], "config del destino a")
        self.assertNotIn("Subida en cola", result["statusAfterSettle"])
        self.assertNotIn("Enviando archivo", result["statusAfterSettle"])
        # Target B's entry watcher kept running across the stale completion.
        self.assertTrue(result["bWatcherAlive"])
        self.assertTrue(result["allStatusAfterEntryOnB"])

    def test_upload_post_failure_shows_inline_error_without_alert(self):
        """A POST failure surfaces the safe inline error on the live form,
        clears the sending state, preserves form data and fires no global
        alert; the gate releases for an immediate retry."""
        self.require_node()
        page = self.ui_page("operator1")
        script = self.ui_script(
            page,
            "\n".join(
                (
                    "manualSubmissionPollIntervalMs = 5;",
                    "manualSubmissionPollMaxAttempts = 50;",
                    "state.currentRole = 'operator';",
                    "state.manualTargets = [{ id: " + json.dumps(self.target.id) + ", name: 'edge-router', enabled: true }];",
                    "apiRouter = path => ({ items: [] });",
                    "const uploadCalls = [];",
                    "let resetCount = 0;",
                    "globalThis.fetch = async (path, init) => {",
                    "  if (path.indexOf('/submission-status') !== -1) return { ok: true, status: 200, json: async () => ({ status: null }) };",
                    "  uploadCalls.push({ path, method: init && init.method });",
                    "  return { ok: false, status: 400, statusText: 'Bad Request', json: async () => ({ error: 'manual backup target is disabled' }) };",
                    "};",
                    "elementsRegistry['manualUploadForm'] = fakeElement({ reset: () => { resetCount += 1; } });",
                    "elementsRegistry['manualUploadError'] = fakeElement();",
                    "elementsRegistry['manualUploadStatus'] = fakeElement();",
                    "elementsRegistry['manualUploadSubmit'] = fakeElement({ innerHTML: 'Subir version', disabled: false });",
                    "elementsRegistry['manualUploadFile'] = fakeElement({ files: [] });",
                    "elementsRegistry['manualSourceText'] = fakeElement({ checked: true });",
                    "elementsRegistry['manualPasteText'] = fakeElement({ value: 'config a conservar' });",
                    "elementsRegistry['manualPasteFilename'] = fakeElement({ value: 'kept.cfg' });",
                    "elementsRegistry['manualChangeTicket'] = fakeElement({ value: '' });",
                    "elementsRegistry['manualNote'] = fakeElement({ value: 'cambio con fallo' });",
                    "elementsRegistry['manualTargetSubmissionStatus'] = fakeElement({ innerHTML: '' });",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.target.id) + ";",
                    "await renderManualBackups(contentElement);",
                    "let firstError = null;",
                    "try { await handleManualUploadSubmit(state.manualTargets[0]); } catch (caught) { firstError = caught.message; }",
                    "const afterFirst = {",
                    "  uploads: uploadCalls.length,",
                    "  errorText: elementsRegistry['manualUploadError'].textContent,",
                    "  errorVisible: elementsRegistry['manualUploadError'].style.display !== 'none',",
                    "  region: elementsRegistry['manualTargetSubmissionStatus'].innerHTML,",
                    "  resets: resetCount,",
                    "  pasteValue: elementsRegistry['manualPasteText'].value,",
                    "  buttonLabel: elementsRegistry['manualUploadSubmit'].innerHTML,",
                    "  buttonEnabled: !elementsRegistry['manualUploadSubmit'].disabled,",
                    "};",
                    "// The gate released: an immediate retry reaches the transport again.",
                    "let secondError = null;",
                    "try { await handleManualUploadSubmit(state.manualTargets[0]); } catch (caught) { secondError = caught.message; }",
                    "return { firstError, afterFirst, uploadsFinal: uploadCalls.length, secondError, alerts };",
                )
            ),
        ).replace("const alert = () => {};", "const alerts = []; const alert = message => alerts.push(message);", 1)
        result = run_node_json(script)
        self.assertEqual(result["alerts"], [])
        after = result["afterFirst"]
        self.assertEqual(after["uploads"], 1)
        self.assertEqual(result["firstError"], "manual backup target is disabled")
        self.assertEqual(after["errorText"], "manual backup target is disabled")
        self.assertTrue(after["errorVisible"])
        # Terminal local state: the sending state is cleared, form data and
        # button state are preserved.
        self.assertEqual(after["region"], "")
        self.assertEqual(after["resets"], 0)
        self.assertEqual(after["pasteValue"], "config a conservar")
        self.assertEqual(after["buttonLabel"], "Subir version")
        self.assertTrue(after["buttonEnabled"])
        # Gate released: exactly one transport per attempt, no silent retry.
        self.assertEqual(result["uploadsFinal"], 2)
        self.assertEqual(result["secondError"], "manual backup target is disabled")

    def test_oversized_upload_rejected_client_side_with_clear_message(self):
        self.require_node()
        page = self.ui_page("operator1")
        body = r'''
const calls = [];
const submitImpl = async (path, init) => { calls.push({ path, init }); return { ok: true, status: 202, json: async () => ({}) }; };
const NOTE = "cambio de tamaño";
const oversized = new Uint8Array({ length: MANUAL_MAX_BYTES_PLACEHOLDER + 1 });
let error = null;
try {
  await submitManualBackup("target-1", oversized, "big.cfg", "", NOTE, { fetchImpl: submitImpl });
} catch (caught) { error = caught.message; }
let empty = null;
try {
  await submitManualBackup("target-1", new Uint8Array(0), "empty.cfg", "", NOTE, { fetchImpl: submitImpl });
} catch (caught) { empty = caught.message; }
const rejectedFetchCalls = calls.length;
let exactlyAtBound = null;
try {
  await submitManualBackup("target-1", new Uint8Array({ length: MANUAL_MAX_BYTES_PLACEHOLDER }), "big.cfg", "", NOTE, { fetchImpl: submitImpl });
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
            self.target.id, "operator1",
            {"filename": "huge.cfg", "change_ticket": "CHG-H1", "note": "cambio enorme"},
            MANUAL_MAX_BYTES + 1,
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
  await submitManualBackup("target-1", new TextEncoder().encode("x"), "y.cfg", "", "cambio valido", { fetchImpl: submitImpl });
} catch (caught) { error = caught.message; status = caught.status; }
return { error, status };
'''
        result = run_node_json(self.ui_script(page, body))
        self.assertEqual(result, {"error": "manual backup target is disabled", "status": 400})

    def test_disabled_target_submission_rejected_400_via_real_http(self):
        status, raw = self.raw_upload(
            self.disabled_target.id, "operator1",
            {"filename": "legacy.cfg", "note": "cambio congelado"}, 12, b"legacy bytes"
        )
        self.assertEqual(status, 400)
        payload = json.loads(raw)
        self.assertEqual(list(payload), ["error"])
        # History remains readable for members (S3: disabled stays readable).
        history = self.history_for(self.disabled_target.id, actor="admin1")
        self.assertEqual([item["filename"] for item in history["items"]], [])

    def test_unauthorized_viewer_cannot_submit(self):
        status, raw = self.raw_upload(
            self.target.id, "viewer1",
            {"filename": "viewer.cfg", "note": "cambio rechazado"}, 12, b"viewer bytes"
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw), {"error": "forbidden"})
        self.assertEqual(list(self.versions._items), [])


class ManualBackupUIHistoryTests(ManualBackupUIFixture):
    """Real end-to-end history over two uploads plus its rendering."""

    def test_two_real_uploads_become_newest_first_history_with_snapshot_links(self):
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
        # Second, pasted-configuration upload (S5 shape: no ticket, note per
        # T2). A real spacing over the clock tick keeps submitted_at strictly
        # ordered: the newest-first history must never depend on a job ID
        # tie-breaker between back-to-back uploads.
        time.sleep(0.05)
        status, second, _ = self.request(
            "POST",
            f"/api/v1/manual-backup-targets/{self.target.id}/submissions",
            body=b"# config pegada a mano\nlinea=2\npega=3\n",
            actor="operator1",
            content_type="application/octet-stream",
            headers={"X-Manual-Backup-Metadata": self.metadata_header(
                {"filename": "pega.txt", "note": "config pegada de referencia"}
            )},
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
            headers={"X-Manual-Backup-Metadata": self.metadata_header(
                {"filename": "failed.cfg", "note": "cambio queda en cola"}
            )},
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
                    "snapshot_short_id",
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
const markup = manualHistoryMarkup(targetId, history.items);
const versionLinks = history.items.map(item => `#/manualbackups/${encodeURIComponent(targetId)}/versions/${encodeURIComponent(item.job_id)}`);
return {
  markup,
  versionLinks,
  entries: (markup.match(/<li class="manual-snapshot-entry"/g) || []).length,
};
'''
        )
        result = run_node_json(self.ui_script(page, body))
        self.assertEqual(result["entries"], 2)
        self.assertEqual(
            result["versionLinks"],
            [
                f"#/manualbackups/{self.target.id}/versions/{job_b}",
                f"#/manualbackups/{self.target.id}/versions/{job_a}",
            ],
        )
        self.assertIn(result["versionLinks"][0], result["markup"])
        self.assertIn(result["versionLinks"][1], result["markup"])
        markup_rows = result["markup"].split('<li class="manual-snapshot-entry"')
        first_row, second_row = markup_rows[1], markup_rows[2]
        # The newest confirmed upload is the first rendered entry; the list
        # itself carries no download or preview controls.
        self.assertIn("pega.txt", first_row)
        self.assertIn("router.cfg", second_row)
        self.assertIn("operator1", first_row)
        self.assertIn("CHG-1", second_row)
        self.assertIn("antes del cambio", second_row)
        self.assertNotIn("/download", result["markup"])
        self.assertNotIn("Ver contenido", result["markup"])
        self.assertNotIn("Descargar", result["markup"])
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
                    "state.storageProfiles = " + json.dumps([{"id": self.alt_profile_id, "name": "Rclone secundario"}]) + ";",
                    "state.currentRole = 'operator';",
                    "await renderManualBackups(contentElement);",
                    "const operatorMarkup = contentElement.innerHTML;",
                    "const operatorHistory = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "state.currentRole = 'admin';",
                    "window.location.hash = '#/manualbackups/' + " + json.dumps(self.disabled_target.id) + " + '/configuracion';",
                    "await renderManualBackups(contentElement);",
                    "const adminMarkup = contentElement.innerHTML;",
                    "const adminHistory = elementsRegistry['manualTargetDetailHistory'].innerHTML;",
                    "// The public catalog still links to disabled destinations.",
                    "window.location.hash = '#/manualbackups';",
                    "await renderManualBackups(contentElement);",
                    "const catalogMarkup = contentElement.innerHTML;",
                    "return { operatorMarkup, adminMarkup, operatorHistory, adminHistory, catalogMarkup };",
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
        # The disabled target's history lists the snapshot with a scoped
        # version link; content actions stay inside the snapshot route.
        self.assertIn(
            f'href="#/manualbackups/{self.disabled_target.id}/versions/ui-disabled-job-1"',
            operator_history,
        )
        self.assertNotIn("/download", operator_history)
        # Operator never sees management controls anywhere.
        self.assertNotIn("manualTargetEditForm", operator_markup)
        self.assertNotIn("manualRetentionRun", operator_markup)
        # Admin keeps management controls; retention needs a policy.
        self.assertIn("manualTargetEditForm", admin_markup)
        self.assertIn("manualRetentionRun", admin_markup)
        self.assertIn(" disabled", admin_markup)
        # The disabled detail is reachable via its hash route and read-only:
        # crumb back to the list, no upload form or version trigger (no submit),
        # admin settings on the dedicated configuracion route for the admin
        # role only.
        self.assertIn('class="manual-detail-crumb" href="#/manualbackups"', operator_markup)
        self.assertNotIn('id="manualNewVersionButton"', operator_markup)
        self.assertNotIn('id="manualUploadForm"', operator_markup)
        self.assertNotIn('id="manualUploadDetails"', operator_markup)
        self.assertIn('id="manualTargetSubmissionStatus"', operator_markup)
        self.assertIn('id="manualTargetConfigSection"', admin_markup)
        self.assertNotIn("<details", admin_markup)
        self.assertNotIn("<summary", admin_markup)
        self.assertIn("Rclone secundario", admin_markup)
        self.assertNotIn(self.alt_profile_id, admin_markup)
        self.assertNotIn("worker-a", admin_markup)
        # The settings tab pane carries only the management panel: no history
        # fetch, no upload and no status region on it.
        self.assertNotIn('id="manualTargetDetailHistory"', admin_markup)
        self.assertNotIn('id="manualTargetSubmissionStatus"', admin_markup)
        self.assertEqual(admin_markup.count("<h2"), 1)
        self.assertNotIn("manual-target-meta-table", admin_markup)
        self.assertNotIn("manual-target-meta-table", operator_markup)
        self.assertNotIn("manualTargetCreateForm", admin_markup)
        self.assertNotIn('id="manualUploadForm"', operator_markup)
        self.assertNotIn('id="manualUploadForm"', admin_markup)
        # A disabled destination still opens its read-only detail from its card.
        card = re.search(
            rf'<a class="card manual-target-card" href="#/manualbackups/{re.escape(self.disabled_target.id)}">(.*?)</a>',
            result["catalogMarkup"],
            re.S,
        )
        self.assertIsNotNone(card)
        self.assertNotIn("data-manual-history=", card.group(1))
        self.assertIn('<span class="pill muted">Deshabilitado</span>', card.group(1))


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


class ManualBackupUIDeleteTests(ManualBackupUIFixture):
    """T2 (S1/S2): admin-only `Eliminar destino` affordance in the detail
    settings tab (destination Configuración route), verified exclusively
    against stubs (the live app DELETE is never called).

    - the danger-zone trigger renders for admins on enabled and disabled
      targets only, and the modal opener is role-gated a second time;
    - the accessible confirmation names the target through textContent,
      documents that only Vaultline's destination registry record is removed
      (no Restic data, no storage profile change) and defaults focus to
      `Cancelar`;
    - both Cancelar and Escape close and restore focus without ever issuing
      the DELETE request;
    - a confirmed action sends exactly one request (duplicates suppressed
      while pending), navigates to `#/manualbackups` and reloads the list
      only after the 204-shaped resolution;
    - 409 codes map to clear static Spanish inline notices (never raw server
      messages), and missing/other statuses degrade safely in place;
    - a success resolved after the user navigated elsewhere never overrides
      the new route.
    """

    DELETE_DIALOG_ENV_JS = r'''
    const dialogLog = { classAdded: 0, classRemoved: 0, innerHtmlWrites: [], focusOrder: [] };
    let overlayInner = "";
    elementsRegistry["modalOverlay"] = fakeElement({
      classList: {
        add: () => { dialogLog.classAdded += 1; },
        remove: () => { dialogLog.classRemoved += 1; },
        contains: () => false,
      },
    });
    Object.defineProperties(elementsRegistry["modalOverlay"], {
      innerHTML: {
        get: () => overlayInner,
        set: value => { overlayInner = value; dialogLog.innerHtmlWrites.push(value); },
      },
    });
    const cancelClickHandlers = [];
    const closeClickHandlers = [];
    const confirmClickHandlers = [];
    const registerDialogElement = (id, extra = {}) => {
      elementsRegistry[id] = fakeElement(extra);
    };
    registerDialogElement("manualDeleteClose", {
      addEventListener: (type, handler) => { if (type === "click") closeClickHandlers.push(handler); },
    });
    registerDialogElement("manualDeleteCancel", {
      focus: () => { dialogLog.focusOrder.push("cancel"); },
      addEventListener: (type, handler) => { if (type === "click") cancelClickHandlers.push(handler); },
    });
    registerDialogElement("manualDeleteConfirm", {
      addEventListener: (type, handler) => { if (type === "click") confirmClickHandlers.push(handler); },
    });
    registerDialogElement("manualDeleteError", { style: { display: "none" } });
    registerDialogElement("manualDeleteTargetName");
    '''

    SAFE_NAME_JS = json.dumps('<img src=x onerror=alert(1)> &amp; destino')

    def delete_script(self, page_html, target_id, extra):
        target_js = (
            "state.manualTargets = [{ id: " + json.dumps(target_id)
            + ", name: " + self.SAFE_NAME_JS
            + ", enabled: true, worker_id: 'worker-a', storage_profile_id: 'profile-1',"
            " retention_policy_id: null, allowed_usernames: [] }];"
        )
        body = "\n".join(
            (
                "apiRouter = () => ({ items: [] });",
                target_js,
                self.DELETE_DIALOG_ENV_JS,
                extra,
            )
        )
        return run_node_json(self.ui_script(page_html, body))

    def test_delete_affordance_is_admin_only_and_covers_disabled_targets(self):
        self.require_node()
        page = self.ui_page("admin1")
        button_handlers = None
        extra = r'''
    state.currentRole = 'admin';
    const disabledTarget = { id: 't-2', name: 'legacy-router', enabled: false, worker_id: 'worker-a', storage_profile_id: 'profile-1', retention_policy_id: null, allowed_usernames: [] };
    // Capture the trigger binding done by bindManualDetail.
    const deleteButtonClicks = [];
    elementsRegistry['manualDeleteTargetButton'] = fakeElement({
      addEventListener: (type, handler) => { if (type === 'click') deleteButtonClicks.push(handler); },
    });
    const detailFor = async target => {
      state.manualTargets = [state.manualTargets[0], disabledTarget];
      window.location.hash = '#/manualbackups/' + target.id + '/configuracion';
      await renderManualBackups(contentElement);
      return contentElement.innerHTML;
    };
    // Operators never see the affordance, even when rendering their own detail.
    state.currentRole = 'operator';
    window.location.hash = '#/manualbackups/t-1';
    await renderManualBackups(contentElement);
    const operatorEnabled = contentElement.innerHTML;
    window.location.hash = '#/manualbackups/t-2';
    await renderManualBackups(contentElement);
    const operatorDisabled = contentElement.innerHTML;
    // The opener is role-gated independently of the markup.
    state.currentRole = 'admin';
    window.location.hash = '#/manualbackups/t-1';
    await renderManualBackups(contentElement);
    state.currentRole = 'operator';
    const beforeGate = dialogLog.classAdded;
    openManualTargetDeleteModal(state.manualTargets[0], null);
    const gateOpenCount = dialogLog.classAdded - beforeGate;
    state.currentRole = 'admin';
    const adminEnabled = await detailFor(state.manualTargets[0]);
    const adminDisabled = await detailFor(disabledTarget);
    window.location.hash = '#/manualbackups';
    await renderManualBackups(contentElement);
    const listMarkup = contentElement.innerHTML;
    deleteButtonClicks[deleteButtonClicks.length - 1]();
    return {
      operatorEnabled,
      operatorDisabled,
      adminEnabled,
      adminDisabled,
      listMarkup,
      gateOpenCount,
      dialogOpened: dialogLog.classAdded - beforeGate === 1,
      overlayMarkup: overlayInner,
    };
'''
        result = self.delete_script(page, 't-1', extra)
        operator_enabled = result["operatorEnabled"]
        operator_disabled = result["operatorDisabled"]
        admin_enabled = result["adminEnabled"]
        admin_disabled = result["adminDisabled"]
        # Operator never sees the danger zone in any detail, enabled or not.
        for markup in (operator_enabled, operator_disabled):
            self.assertNotIn("manualDeleteTargetButton", markup)
            self.assertNotIn("Eliminar destino", markup)
        # Admin sees it on both enabled and disabled targets inside the
        # existing Configuración area, and only there.
        for markup in (admin_enabled, admin_disabled):
            self.assertIn("manualDangerZone", markup)
            self.assertIn('id="manualDeleteTargetButton"', markup)
            self.assertIn("Eliminar destino", markup)
            self.assertIn('id="manualTargetConfigSection"', markup)
            config_index = markup.find('id="manualTargetConfigSection"')
            button_index = markup.find('id="manualDeleteTargetButton"')
            self.assertTrue(0 <= config_index < button_index)
            self.assertIn("Restic", markup)
            self.assertIn("perfil de almacenamiento", markup)
        # The list view never carries the affordance.
        self.assertNotIn("manualDeleteTargetButton", result["listMarkup"])
        # Clicking the rendered trigger opens the accessible dialog.
        self.assertTrue(result["dialogOpened"])
        self.assertIn('role="dialog"', result["overlayMarkup"])
        self.assertIn('aria-modal="true"', result["overlayMarkup"])
        self.assertIn('aria-labelledby="manualDeleteTitle"', result["overlayMarkup"])
        # Second, in-function role gate: operator role cannot open the dialog.
        self.assertEqual(result["gateOpenCount"], 0)

    def test_confirmation_dialog_names_target_safely_and_focuses_cancel(self):
        self.require_node()
        page = self.ui_page("admin1")
        extra = r'''
    state.currentRole = 'admin';
    const trigger = fakeElement({ focus: () => { dialogLog.focusOrder.push('trigger'); } });
    window.location.hash = '#/manualbackups/t-1';
    openManualTargetDeleteModal(state.manualTargets[0], trigger);
    const nameText = elementsRegistry['manualDeleteTargetName'].textContent;
    const cancelFocusedFirst = dialogLog.focusOrder[0] === 'cancel';
    // Cancelar: closes, restores focus, no DELETE at all.
    cancelClickHandlers[0]();
    const afterCancel = {
      classRemoved: dialogLog.classRemoved,
      focusOrder: dialogLog.focusOrder.slice(),
      overlayCleared: overlayInner === '',
      hash: window.location.hash,
    };
    // Escape behaves the same and never sends the request.
    dialogLog.classRemoved = 0;
    dialogLog.focusOrder.length = 0;
    openManualTargetDeleteModal(state.manualTargets[0], trigger);
    let escapePrevented = null;
    elementsRegistry['modalOverlay'].onkeydown({
      key: 'Escape',
      preventDefault: () => { escapePrevented = true; },
    });
    dialogLog.focusOrder.length = 0;
    trigger.focus = () => { dialogLog.focusOrder.push('trigger'); };
    // Overlay backdrop click also cancels without any DELETE.
    openManualTargetDeleteModal(state.manualTargets[0], trigger);
    dialogLog.classRemoved = 0;
    elementsRegistry['modalOverlay'].onclick({ target: elementsRegistry['modalOverlay'] });
    return {
      overlayMarkup: dialogLog.innerHtmlWrites[0],
      nameText,
      cancelFocusedFirst,
      afterCancel,
      escapePrevented,
      escapeRemoved: dialogLog.classRemoved === 1,
      backdropRemoved: dialogLog.classRemoved === 1,
    };
'''
        result = self.delete_script(page, 't-1', extra)
        markup = result["overlayMarkup"]
        # Accessible dialog contract.
        self.assertIn('role="dialog"', markup)
        self.assertIn('aria-modal="true"', markup)
        self.assertIn('aria-labelledby="manualDeleteTitle"', markup)
        self.assertIn('id="manualDeleteHelp"', markup)
        self.assertIn('id="manualDeleteError"', markup)
        self.assertIn("Cancelar", markup)
        self.assertIn("Eliminar destino", markup)
        # The destination name is named safely: textContent, never markup.
        self.assertEqual(
            result["nameText"], '<img src=x onerror=alert(1)> &amp; destino'
        )
        self.assertNotIn('<img', markup)
        self.assertNotIn('onerror', markup)
        # Scope statement: only Vaultline's destination, never Restic, never
        # the profile, irreversible.
        self.assertIn("Restic", markup)
        self.assertIn("perfil de almacenamiento", markup)
        self.assertIn("no se puede deshacer", markup)
        # Default focus lands on Cancelar, focus is restored on cancel.
        self.assertTrue(result["cancelFocusedFirst"])
        self.assertEqual(
            result["afterCancel"]["focusOrder"], ["cancel", "trigger"]
        )
        self.assertEqual(result["afterCancel"]["classRemoved"], 1)
        self.assertTrue(result["afterCancel"]["overlayCleared"])
        self.assertEqual(result["afterCancel"]["hash"], "#/manualbackups/t-1")
        # Escape and backdrop clicks cancel without sending DELETE.
        self.assertTrue(result["escapePrevented"])
        self.assertTrue(result["escapeRemoved"])

    def test_confirmed_delete_sends_one_request_and_navigates_after_204(self):
        self.require_node()
        page = self.ui_page("admin1")
        extra = r'''
    state.currentRole = 'admin';
    state.currentView = 'manualbackups';
    window.location.hash = '#/manualbackups/t-1';
    const listCalls = [];
    apiRouter = path => { listCalls.push(path); return { items: [] }; };
    const deleteCalls = [];
    let resolveDelete;
    const deleteImpl = path => new Promise(resolve => {
      deleteCalls.push(path);
      resolveDelete = resolve;
    });
    const otherImpl = path => { otherCalls.push(path); return { deleted: true }; };
    const otherCalls = [];
    openManualTargetDeleteModal(state.manualTargets[0], null, { deleteImpl });
    const confirmButton = elementsRegistry['manualDeleteConfirm'];
    const pendingClick = confirmClickHandlers[0]();
    // While pending, a second confirmation click is suppressed entirely.
    confirmClickHandlers[0]();
    const beforeResolveCalls = deleteCalls.length;
    // Helper-level suppression: the in-flight promise is reused, the second
    // injected transport is never invoked.
    const duplicate = deleteManualTarget('t-1', { deleteImpl: otherImpl });
    const duplicateOutcome = duplicate.then(v => ({ result: v, otherCallsAfter: otherCalls.slice() }));
    resolveDelete();
    await pendingClick;
    const duplicateResult = await duplicateOutcome;
    return {
      deleteCalls,
      beforeResolveCalls,
      otherCalls,
      listCalls,
      duplicateResult,
      pendingDisabled: confirmButton.disabled === true,
      hash: window.location.hash,
      listRendered: contentElement.innerHTML.indexOf('Targets manuales') !== -1,
      overlayCleared: overlayInner === '',
    };
'''
        result = self.delete_script(page, 't-1', extra)
        # Exactly one DELETE request for the scoped route, encoded.
        self.assertEqual(result["beforeResolveCalls"], 1)
        self.assertEqual(result["deleteCalls"], ["/api/v1/manual-backup-targets/t-1"])
        self.assertEqual(result["otherCalls"], [])
        # Success only after the 204-shaped resolution: the navigation and
        # reload below only happen once the stub resolved.
        self.assertEqual(result["duplicateResult"]["result"], { "deleted": True })
        self.assertEqual(result["duplicateResult"]["otherCallsAfter"], [])
        self.assertTrue(result["pendingDisabled"])
        # Successful 204: navigate to the list and reload it.
        self.assertEqual(result["listCalls"], ["/api/v1/manual-backup-targets"])
        self.assertEqual(result["hash"], "#/manualbackups")
        self.assertTrue(result["listRendered"])
        self.assertTrue(result["overlayCleared"])

    def test_conflicts_map_to_static_inline_notices_and_stay_open(self):
        self.require_node()
        page = self.ui_page("admin1")
        extra = r'''
    state.currentRole = 'admin';
    state.currentView = 'manualbackups';
    window.location.hash = '#/manualbackups/t-1';
    const listCalls = [];
    apiRouter = path => { listCalls.push(path); return { items: [] }; };
    const attempt = async (stubError, stubCode) => {
      let handlerError;
      dialogLog.classRemoved = 0;
      dialogLog.innerHtmlWrites.length = 0;
      listCalls.length = 0;
      const deleteImpl = async () => { throw stubError; };
      openManualTargetDeleteModal(state.manualTargets[0], null, { deleteImpl });
      const currentHandler = confirmClickHandlers[confirmClickHandlers.length - 1];
      const errorBox = elementsRegistry['manualDeleteError'];
      errorBox.textContent = '';
      errorBox.style.display = 'none';
      try { await currentHandler(); } catch (error) { handlerError = error && error.message; }
      const notice = {
        text: errorBox.textContent,
        display: errorBox.style.display,
        confirmEnabled: elementsRegistry['manualDeleteConfirm'].disabled === false,
        dialogStillOpen: dialogLog.classRemoved === 0,
        hash: window.location.hash,
        listCalls: listCalls.slice(),
        handlerError: handlerError === undefined ? null : handlerError,
      };
      return notice;
    };
    const makeError = (message, status, code) => {
      const error = new Error(message);
      error.status = status;
      if (code) error.code = code;
      return error;
    };
    const raw = 'raw-server-oops';
    const hasVersions = await attempt(makeError(raw, 409, 'manual_backup_target_has_versions'));
    const hasJobs = await attempt(makeError(raw, 409, 'manual_backup_target_has_active_jobs'));
    const missing = await attempt(makeError(raw, 404, null));
    const forbidden = await attempt(makeError(raw, 403, null));
    const serverError = await attempt(makeError(raw, 502, null));
    const network = await attempt(new Error(raw));
    return { hasVersions, hasJobs, missing, forbidden, serverError, network, raw };
'''
        result = self.delete_script(page, 't-1', extra)
        has_versions = result["hasVersions"]
        has_jobs = result["hasJobs"]
        missing = result["missing"]
        forbidden = result["forbidden"]
        server_error = result["serverError"]
        network = result["network"]
        raw = result["raw"]
        # L3 codes map to clear static Spanish inline notices, never a raw
        # server echo.
        self.assertEqual(
            has_versions["text"],
            "El destino todavía tiene versiones confirmadas: no se puede eliminar.",
        )
        self.assertEqual(
            has_jobs["text"],
            "El destino tiene trabajos en curso: espera a que finalicen antes de eliminarlo.",
        )
        self.assertEqual(
            missing["text"],
            "Este destino ya no existe. Vuelve a la lista de destinos y actualízala.",
        )
        self.assertEqual(forbidden["text"], "No tienes permiso para eliminar destinos.")
        generic = "No se pudo eliminar el destino. Inténtalo de nuevo."
        self.assertEqual(server_error["text"], generic)
        self.assertEqual(network["text"], generic)
        for notice in (has_versions, has_jobs, missing, forbidden, server_error, network):
            self.assertNotIn(raw, notice["text"])
            self.assertEqual(notice["display"], "")
            # In place: dialog stays open, no navigation and no list reload.
            self.assertTrue(notice["dialogStillOpen"])
            self.assertEqual(notice["hash"], "#/manualbackups/t-1")
            self.assertEqual(notice["listCalls"], [])
            # The confirm stays available for a later retry.
            self.assertTrue(notice["confirmEnabled"])
            # The handler itself never escapes the failure to the caller.
            self.assertIsNone(notice["handlerError"])

    def test_dismiss_paths_wait_for_pending_delete_then_recover(self):
        """Verified regression: Cancel/×/backdrop/Escape must not dismiss the
        dialog while the DELETE transport is pending (nor send another
        request) — dismissing early hid the later error notice. After the
        failure, the existing notice shows and the dismiss paths (and the
        confirm) are re-enabled; Cancel then closes and restores focus."""
        self.require_node()
        page = self.ui_page("admin1")
        extra = r'''
    state.currentRole = 'admin';
    window.location.hash = '#/manualbackups/t-1';
    const deleteCalls = [];
    let rejectDelete;
    let resolveDelete;
    const deleteImpl = path => new Promise((resolve, reject) => {
      deleteCalls.push(path);
      rejectDelete = reject;
      resolveDelete = resolve;
    });
    const makeError = (status, code) => {
      const error = new Error('raw-server-oops');
      error.status = status;
      error.code = code;
      return error;
    };
    const trigger = fakeElement({ focus: () => { dialogLog.focusOrder.push('trigger'); } });
    openManualTargetDeleteModal(state.manualTargets[0], trigger, { deleteImpl });
    const pendingClick = confirmClickHandlers[0]();
    const beforeDismiss = deleteCalls.length;
    // Direct Cancel during pending: no dismiss, no second request.
    cancelClickHandlers[0]();
    const cancelWhilePending = {
      removed: dialogLog.classRemoved,
      calls: deleteCalls.length,
      disabled: elementsRegistry['manualDeleteCancel'].disabled === true,
    };
    // × close button: same.
    closeClickHandlers[0]();
    const closeWhilePending = {
      removed: dialogLog.classRemoved,
      calls: deleteCalls.length,
      disabled: elementsRegistry['manualDeleteClose'].disabled === true,
    };
    // Backdrop click: same.
    if (typeof elementsRegistry['modalOverlay'].onclick === 'function') {
      elementsRegistry['modalOverlay'].onclick({ target: elementsRegistry['modalOverlay'] });
    }
    const backdropWhilePending = { removed: dialogLog.classRemoved, calls: deleteCalls.length };
    // Escape: same, route untouched.
    if (typeof elementsRegistry['modalOverlay'].onkeydown === 'function') {
      elementsRegistry['modalOverlay'].onkeydown({ key: 'Escape', preventDefault: () => {} });
    }
    const escapeWhilePending = {
      removed: dialogLog.classRemoved,
      calls: deleteCalls.length,
      hash: window.location.hash,
    };
    // The failure resolves: the existing notice shows and dismiss recovers.
    rejectDelete(makeError(409, 'manual_backup_target_has_versions'));
    await pendingClick;
    const notice = {
      text: elementsRegistry['manualDeleteError'].textContent,
      display: elementsRegistry['manualDeleteError'].style.display,
      confirmEnabled: elementsRegistry['manualDeleteConfirm'].disabled === false,
      cancelEnabled: elementsRegistry['manualDeleteCancel'].disabled === false,
      closeEnabled: elementsRegistry['manualDeleteClose'].disabled === false,
      calls: deleteCalls.length,
    };
    // Dismiss works again: Cancel closes, clears the overlay, restores focus.
    cancelClickHandlers[0]();
    return {
      beforeDismiss,
      cancelWhilePending,
      closeWhilePending,
      backdropWhilePending,
      escapeWhilePending,
      notice,
      dismissAfterFailure: dialogLog.classRemoved === 1,
      overlayCleared: overlayInner === '',
      focusRestored: dialogLog.focusOrder.indexOf('trigger') !== -1,
    };
'''
        result = self.delete_script(page, "t-1", extra)
        self.assertEqual(result["beforeDismiss"], 1)
        # All four dismiss paths hold while pending: dialog stays, no request.
        self.assertEqual(result["cancelWhilePending"]["removed"], 0)
        self.assertEqual(result["cancelWhilePending"]["calls"], 1)
        self.assertTrue(result["cancelWhilePending"]["disabled"])
        self.assertEqual(result["closeWhilePending"]["removed"], 0)
        self.assertEqual(result["closeWhilePending"]["calls"], 1)
        self.assertTrue(result["closeWhilePending"]["disabled"])
        self.assertEqual(result["backdropWhilePending"]["removed"], 0)
        self.assertEqual(result["backdropWhilePending"]["calls"], 1)
        self.assertEqual(result["escapeWhilePending"]["removed"], 0)
        self.assertEqual(result["escapeWhilePending"]["calls"], 1)
        self.assertEqual(result["escapeWhilePending"]["hash"], "#/manualbackups/t-1")
        # Still exactly one DELETE request for the whole episode.
        self.assertEqual(result["notice"]["calls"], 1)
        # The existing conflict notice shows after the failure.
        self.assertEqual(
            result["notice"]["text"],
            "El destino todavía tiene versiones confirmadas: no se puede eliminar.",
        )
        self.assertEqual(result["notice"]["display"], "")
        # The failure re-enables every control.
        self.assertTrue(result["notice"]["confirmEnabled"])
        self.assertTrue(result["notice"]["cancelEnabled"])
        self.assertTrue(result["notice"]["closeEnabled"])
        # Dismiss is functional again and restores focus.
        self.assertTrue(result["dismissAfterFailure"])
        self.assertTrue(result["overlayCleared"])
        self.assertTrue(result["focusRestored"])

    def test_success_after_navigation_never_overrides_the_new_route(self):
        self.require_node()
        page = self.ui_page("admin1")
        extra = r'''
    state.currentRole = 'admin';
    const makePending = () => {
      let resolve;
      const promise = new Promise(done => { resolve = done; });
      return { promise, resolve: () => resolve() };
    };
    // User left to another view entirely.
    const first = makePending();
    openManualTargetDeleteModal(state.manualTargets[0], null, { deleteImpl: () => first.promise });
    const firstClick = confirmClickHandlers[0]();
    window.location.hash = '#/targets';
    state.currentView = 'targets';
    first.resolve();
    await firstClick;
    const hashAfterLeave = window.location.hash;
    // User switched to a different target detail.
    let secondResolve;
    const secondImpl = () => new Promise(done => { secondResolve = done; });
    dialogLog.classAdded = 0;
    openManualTargetDeleteModal(state.manualTargets[0], null, { deleteImpl: secondImpl });
    const secondClick = confirmClickHandlers[1]();
    window.location.hash = '#/manualbackups/t-2';
    secondResolve();
    await secondClick;
    return {
      hashAfterLeave,
      hashAfterOtherTarget: window.location.hash,
    };
'''
        result = self.delete_script(page, 't-1', extra)
        self.assertEqual(result["hashAfterLeave"], "#/targets")
        self.assertEqual(result["hashAfterOtherTarget"], "#/manualbackups/t-2")

    def test_default_transport_maps_statuses_without_raw_echo(self):
        self.require_node()
        page = self.ui_page("admin1")
        extra = r'''
    const fetchCalls = [];
    const stubFetch = (body, status) => {
      globalThis.fetch = async (path, init) => {
        fetchCalls.push({ path, method: init && init.method });
        return { status, json: async () => body };
      };
    };
    const run = async () => {
      stubFetch({}, 204);
      const ok = await deleteManualTarget('t 1');
      stubFetch({ error: 'anything' }, 401);
      let authError = null;
      try { await deleteManualTarget('t 1'); } catch (error) { authError = error; }
      stubFetch({ code: 'manual_backup_target_has_versions', error: 'boom' }, 409);
      let conflict = null;
      try { await deleteManualTarget('t 1'); } catch (error) { conflict = error; }
      stubFetch({ error: 'manual backup version not found' }, 404);
      let absent = null;
      try { await deleteManualTarget('t 1'); } catch (error) { absent = error; }
      stubFetch({ error: 'backend details' }, 500);
      let other = null;
      try { await deleteManualTarget('t 1'); } catch (error) { other = error; }
      globalThis.fetch = async () => { throw new TypeError('json body broken'); };
      let badBody = null;
      try { await deleteManualTarget('t 1'); } catch (error) { badBody = error; }
      return {
        ok,
        authHref: window.location.href,
        authMessage: authError && authError.message,
        conflict: conflict && { status: conflict.status, code: conflict.code, message: conflict.message },
        absent: absent && { status: absent.status, code: absent.code, message: absent.message },
        other: other && { status: other.status, message: other.message },
        badBody: badBody && { status: badBody.status, message: badBody.message },
        fetchCalls,
      };
    };
    return await run();
'''
        result = self.delete_script(page, 't-1', extra)
        # Encoded scoped route, exactly one fetch per call, DELETE method.
        self.assertEqual(
            [(call["path"], call["method"]) for call in result["fetchCalls"]],
            [("/api/v1/manual-backup-targets/t%201", "DELETE")] * 5,
        )
        self.assertEqual(result["ok"], {"deleted": True})
        self.assertEqual(result["authHref"], "/login")
        self.assertEqual(result["authMessage"], "auth")
        self.assertEqual(
            result["conflict"],
            {"status": 409, "code": "manual_backup_target_has_versions", "message": "manual-delete-failed"},
        )
        self.assertEqual(
            result["absent"],
            {"status": 404, "code": None, "message": "manual-delete-failed"},
        )
        self.assertEqual(
            result["other"],
            {"status": 500, "message": "manual-delete-failed"},
        )
        self.assertEqual(result["badBody"]["message"], "manual-delete-failed")
        # No raw server message is ever carried through the error surface.
        for case in (result["conflict"], result["absent"], result["other"], result["badBody"]):
            self.assertNotIn("boom", case["message"])
            self.assertNotIn("backend details", case["message"])
            self.assertNotIn("not found", case["message"])


if __name__ == "__main__":
    unittest.main()
