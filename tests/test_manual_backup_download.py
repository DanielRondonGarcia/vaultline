"""Authorized manual backup downloads, history and retention (T5, S3/S4/S5/S6).

Behavior-level tests over real HTTP against the real
``ControlPlaneRequestHandler`` and the real manual-backup wiring (memory
mode), plus real, isolated Restic/rclone repositories where marked. The
contract:

- ``GET /api/v1/manual-backup-targets/{id}/versions`` lists only that
  target's confirmed versions, newest first, scoped by the T7 view gate; a
  nonmember and an absent target are the same uniform ``404``; disabled
  targets stay readable for their members.
- ``GET /api/v1/manual-backup-targets/{id}/versions/{job_id}/download``
  returns the exact bytes of the confirmed snapshot's ``manual-export``
  object through a dedicated volatile in-memory download lane; no byte and
  no ``b64_content`` field ever enters a Control Plane-persisted record, and
  no content is ever logged. Repository identity changes fail closed before
  anything is dispatched and a failed dump never serves or publishes.
- ``POST /api/v1/manual-backup-targets/{id}/retention-run`` dispatches a
  manual retention job only for administrators with a configured policy
  (never implicitly); the worker applies ``restic forget`` so snapshots not
  addressed by the policy stay unchanged.
- ``GET /api/v1/manual-backup-targets/{id}/submission-status`` is a
  metadata-only projection of the newest manual-backup write attempt: the
  same T7 view gate and uniform 404 as the history route, ``no-store``, a
  body of exactly ``{"status": ...}`` and nothing else (T4, S3).
"""

import base64
import http.client
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import traceback
import unittest
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from src.control_plane.application.services.manual_backup_download import (
    MANUAL_BACKUP_VERSION_DUMP_COMMAND,
    MANUAL_BACKUP_VERSION_RETENTION_COMMAND,
    ManualBackupDownloadCapacity,
    ManualBackupDownloadInvalidResult,
    ManualBackupDownloadMiss,
    ManualBackupDownloadStorageChanged,
    ManualBackupDownloadUnavailable,
    ManualBackupDumpLane,
    ManualBackupRetentionAccessDenied,
    ManualBackupRetentionMissingPolicy,
    build_manual_backup_download_service,
)
from src.control_plane.application.services.manual_backup_targets import (
    ManualBackupTargetDeleteBlocked,
    ManualBackupTargetService,
)
from src.control_plane.application.services.manual_backup_transfer_runtime import (
    resolve_manual_backup_repository_identity,
)
from src.control_plane.domain.manual_backup_versions import ManualBackupVersionRecord
from src.control_plane.domain.models import JobRecord, JobStatus, SecretRecord, SettingsRecord
from src.manual_backup_limits import MANUAL_BACKUP_WRITE_COMMAND
from src.control_plane.infrastructure.repositories.manual_backup_targets import (
    InMemoryManualBackupTargetRepository,
)
from src.control_plane.infrastructure.repositories.manual_backup_versions import (
    InMemoryManualBackupVersionRepository,
    SQLiteManualBackupVersionRepository,
)
from src.control_plane.infrastructure.repositories.sqlite import SQLiteJobRepository
from src.worker_agent.infrastructure.api_client.control_plane_client import (
    MANUAL_BACKUP_ENVIRONMENT_HEADER,
)

import src.control_plane.main as main_module

from src.worker_agent.application.services.worker_agent_service import (
    MANUAL_BACKUP_VERSION_DUMP_COMMAND as WORKER_DUMP_COMMAND,
    MANUAL_BACKUP_VERSION_RETENTION_COMMAND as WORKER_RETENTION_COMMAND,
)

MASTER_KEY = base64.urlsafe_b64encode(b"0" * 32).decode()
WORKER_ID = "worker-a"
WORKER_ID_B = "worker-b"
WORKER_SECRET = "download-worker-secret-0123456789ab"
WORKER_SECRET_B = "download-worker-secret-b-0123456789c"
SNAPSHOT_A = "a" * 64
SNAPSHOT_B = "b" * 64
VERSION_A_BYTES = b"version-a\x00\r\n\x80\xff-original-bytes"
VERSION_B_BYTES = b"version-b-newer-bytes"
PASSWORD_VALUE = "download-fixture-password"

VERSIONS_PATH_FMT = "/api/v1/manual-backup-targets/{target}/versions"
SUBMISSION_PATH_FMT = "/api/v1/manual-backup-targets/{target}/submissions"
DOWNLOAD_PATH_FMT = "/api/v1/manual-backup-targets/{target}/versions/{job}/download"
RETENTION_PATH_FMT = "/api/v1/manual-backup-targets/{target}/retention-run"
STATUS_PATH_FMT = "/api/v1/manual-backup-targets/{target}/submission-status"
CLAIM_PATH_FMT = "/api/v1/workers/{worker}/manual-backup-versions/{job}/dump"
RESULT_PATH_FMT = "/api/v1/workers/{worker}/manual-backup-versions/{job}/result"
ENVIRONMENT_PATH_FMT = "/api/v1/workers/{worker}/manual-backup-jobs/{job}/environment"
METADATA_HEADER = "X-Manual-Backup-Metadata"


def encode_environment_header(environment):
    return base64.urlsafe_b64encode(json.dumps(environment).encode("utf-8")).rstrip(b"=").decode("ascii")


def encode_metadata(payload):
    return base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")


def decode_environment_header(value):
    raw = value.strip()
    return json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8"))


def fingerprint_of(targets, target):
    return resolve_manual_backup_repository_identity(targets, target)


def sign_for(secret, method, path, body, timestamp, nonce, worker_id):
    from src.security.hmac_protocol import digest_secret, sign_request

    return sign_request(digest_secret(secret), method, path, body, timestamp, nonce, worker_id, "1")


class _Clock:
    def __init__(self):
        self.moment = datetime.now(timezone.utc)

    def advance(self, seconds: float):
        self.moment = self.moment + timedelta(seconds=seconds)

    def __call__(self):
        return self.moment


class ManualBackupDownloadFixture(unittest.TestCase):
    """Memory-mode application fixture shared by service and HTTP tests."""

    WAIT_SECONDS = 5.0
    WITH_SERVER = True

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="manual-download-tests-")
        self.addCleanup(tmp.cleanup)
        users_path = Path(tmp.name) / "users.json"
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
                "CONTROL_PLANE_DB_PATH": str(Path(tmp.name) / "memory.db"),
                "CONTROL_PLANE_MASTER_KEY": MASTER_KEY,
                "CONTROL_PLANE_USERS_FILE": str(users_path),
                "CONTROL_PLANE_USERS_JSON": "",
                "CONTROL_PLANE_SESSION_KEY": "download-test-session-key",
            }
        )
        self.application = main_module.build_application()
        self.application.dashboard_read_service = None
        self.cp = self.application.control_plane_service
        self.cp.register_worker(WORKER_ID, "worker-a-host", worker_id=WORKER_ID)
        self.cp.register_worker(WORKER_ID_B, "worker-b-host", worker_id=WORKER_ID_B)
        self.cp.heartbeat(WORKER_ID)
        self.cp.heartbeat(WORKER_ID_B)
        from src.control_plane.infrastructure.security.worker_auth import WorkerAuthState

        auth = WorkerAuthState()
        for worker_id, secret in ((WORKER_ID, WORKER_SECRET), (WORKER_ID_B, WORKER_SECRET_B)):
            auth.create_enrollment(worker_id, "host", {}, secret, worker_id=worker_id)
            auth.complete(secret)
        self.cp.worker_auth = auth
        self.password_secret = self.cp.secret_repository.save(
            SecretRecord(
                name="download-password",
                scope="storage_profiles",
                secret_type="generic",
                ciphertext=self.cp.secret_codec.encrypt(PASSWORD_VALUE),
            )
        )
        self.profile_id = self.cp.create_storage_profile(
            name="download-profile",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": "rclone:download:manual-a"},
            secret_refs={"RESTIC_PASSWORD": self.password_secret.id},
        ).id
        self.profile_b_id = self.cp.create_storage_profile(
            name="download-profile-b",
            backend_type="rclone",
            environment={"RESTIC_REPOSITORY": "rclone:other:manual-b"},
            secret_refs={"RESTIC_PASSWORD": self.password_secret.id},
        ).id
        self.configure_extra_storage()
        self.targets = ManualBackupTargetService(
            manual_targets=InMemoryManualBackupTargetRepository(),
            workers=self.cp.worker_repository,
            storage_profiles=self.cp.storage_profile_repository,
            retention_policies=self.cp.retention_policy_repository,
            secrets=self.cp.secret_repository,
            legacy_targets=self.cp.target_repository,
        )
        self.application.manual_backup_target_service = self.targets
        self.clock = _Clock()
        self.versions = InMemoryManualBackupVersionRepository()
        self.download_service = build_manual_backup_download_service(
            self.cp,
            targets=self.targets,
            versions=self.versions,
            clock=self.clock,
            wait_seconds=self.WAIT_SECONDS,
        )
        self.application.manual_backup_download_service = self.download_service
        self.target = self.targets.create_target(
            "admin1", "admin", name="edge-router", worker_id=WORKER_ID,
            storage_profile_id=self.profile_id, allowed_usernames=["operator1", "viewer1"],
        )
        self.other_target = self.targets.create_target(
            "admin1", "admin", name="other-router", worker_id=WORKER_ID,
            storage_profile_id=self.profile_b_id, allowed_usernames=["operator2"],
        )
        if getattr(self, "create_extra_targets", None):
            self.create_extra_targets()
        self.cookies = {
            name: "cp_session="
            + self.application.auth_service.issue_session_token(self.application.auth_service.get_user(name))
            for name in ("admin1", "operator1", "operator2", "viewer1")
        }
        self.dump_outputs = {}
        if self.WITH_SERVER:
            self._server = ThreadingHTTPServer(("127.0.0.1", 0), main_module.ControlPlaneRequestHandler)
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

    # --- extension hooks for the Restic fixture ------------------------------

    def configure_extra_storage(self):
        pass

    def create_extra_targets(self):
        pass

    # --- shared fixture helpers ------------------------------------------------

    def confirm_version(
        self,
        target,
        job_id,
        filename,
        snapshot_id,
        *,
        uploader="operator1",
        change_ticket=None,
        note=None,
        confirmed=True,
    ):
        record = ManualBackupVersionRecord(
            job_id=job_id,
            target_id=target.id,
            uploader_username=uploader,
            filename=filename,
            repository_fingerprint=fingerprint_of(self.targets, target),
            change_ticket=change_ticket,
            note=note,
        )
        self.versions.register(record)
        if confirmed:
            self.clock.advance(1)
            return self.versions.confirm(job_id, snapshot_id, self.clock())
        return record

    def jobs_for_command(self, command):
        return [job for job in self.download_service.jobs.list() if job.command == command]

    def pending_dump_jobs(self):
        return [
            job
            for job in self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND)
            if JobStatus.normalize(job.status) == JobStatus.PENDING
        ]

    def download_laned(self, service, target, job_id, contents, *, worker_ok=True):
        """Run ``service.download`` with the worker side driven in a thread.

        The worker claim uses the durable lease claim and the service gates,
        exactly the production path minus the HTTP transport; ``worker_ok``
        reports a dump failure instead of delivering bytes. The worker thread
        never dies silently: any failure is recorded and re-raised after the
        download step so the test result names the real cause.
        """
        result = {}

        def worker():
            try:
                job = None
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    claimed = service.jobs.claim_pending_for_worker(
                        WORKER_ID, priority_commands=(MANUAL_BACKUP_VERSION_DUMP_COMMAND,)
                    )
                    if claimed:
                        job = claimed[0]
                        break
                    time.sleep(0.05)
                if job is None:
                    result["missed"] = True
                    return
                result["claim"] = service.claim_dump(WORKER_ID, job.id, job.lease_token)
                if worker_ok:
                    service.accept_dump_result(WORKER_ID, job.id, job.lease_token, contents)
                    result["accepted"] = True
            except Exception:
                result["error"] = traceback.format_exc()

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            data, filename = service.download("operator1", "operator", target.id, job_id)
            result["download"] = (data, filename)
        finally:
            thread.join(timeout=60)
        if result.get("error"):
            self.fail("simulated manual download worker failed:\n" + result["error"])
        return result

    # --- HTTP helpers ----------------------------------------------------------

    def request(self, method, path, body=None, actor=None, extra_headers=None, timeout=30):
        headers = {}
        if actor:
            headers["Cookie"] = self.cookies[actor]
        headers.update(extra_headers or {})
        connection = http.client.HTTPConnection(*self._server.server_address, timeout=timeout)
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        raw = response.read()
        result = (response.status, raw, dict(response.getheaders()))
        connection.close()
        return result

    def signed_request(self, method, path, raw_body=b"", worker=WORKER_ID, content_type="application/octet-stream", extra_headers=None):
        secret = WORKER_SECRET_B if worker != WORKER_ID else WORKER_SECRET
        timestamp = str(int(time.time()))
        nonce = f"nonce-{uuid.uuid4().hex}"
        signature = sign_for(secret, method, path, raw_body, timestamp, nonce, worker)
        headers = {
            "Content-Type": content_type,
            "X-Worker-ID": worker,
            "X-Worker-Credential-Version": "1",
            "X-Worker-Timestamp": timestamp,
            "X-Worker-Nonce": nonce,
            "X-Worker-Signature": signature,
        }
        headers.update(extra_headers or {})
        connection = http.client.HTTPConnection(*self._server.server_address, timeout=30)
        connection.request(method, path, raw_body, headers)
        response = connection.getresponse()
        raw = response.read()
        result = (response.status, raw, dict(response.getheaders()))
        connection.close()
        return result

    def raw_length_probe(self, path, declared, worker=WORKER_ID):
        """Announce an oversized Content-Length without transmitting the body."""
        sock = socket.create_connection(self._server.server_address, timeout=10)
        try:
            request_head = (
                f"POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                f"Content-Type: application/octet-stream\r\nContent-Length: {declared}\r\n\r\n"
            )
            sock.sendall(request_head.encode("ascii"))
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
        head, _, body = response.partition(b"\r\n\r\n")
        if not head:
            return None, b""
        return int(head.split(b" ")[1]), body

    def http_claim_job(self, worker=WORKER_ID):
        status, raw, _ = self.signed_request(
            "POST", f"/api/v1/workers/{worker}/jobs/fetch", b"{}", worker=worker, content_type="application/json"
        )
        self.assertEqual(status, 200, raw)
        items = json.loads(raw)["items"]
        return items[0] if items else None

    def worker_claim_dump(self, job, worker=WORKER_ID, lease=None):
        lease = lease if lease is not None else job["lease_token"]
        status, raw, headers = self.signed_request(
            "POST",
            CLAIM_PATH_FMT.format(worker=worker, job=job["id"]),
            json.dumps({"lease_token": lease}).encode("utf-8"),
            worker=worker,
            content_type="application/json",
        )
        return status, raw, headers

    def worker_post_result(self, job, data, worker=WORKER_ID, lease=None):
        extra = {METADATA_HEADER: encode_metadata({"lease_token": lease or job["lease_token"]})}
        return self.signed_request(
            "POST",
            RESULT_PATH_FMT.format(worker=worker, job=job["id"]),
            data,
            worker=worker,
            content_type="application/octet-stream",
            extra_headers=extra,
        )

    def report_job_terminal(self, job, *, status="succeeded", worker=WORKER_ID, result_summary=None, log_lines=None):
        payload = {
            "status": status,
            "result_summary": result_summary or {"state": status},
            "log_lines": log_lines if log_lines is not None else ["manual backup version dump transferred"],
            "lease_token": job["lease_token"],
        }
        return self.signed_request(
            "POST",
            f"/api/v1/workers/{worker}/jobs/{job['id']}/status",
            json.dumps(payload).encode("utf-8"),
            worker=worker,
            content_type="application/json",
        )

    def wait_for_pending_dump_job(self, timeout=60.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            jobs = self.pending_dump_jobs()
            if jobs:
                return jobs[0]
            time.sleep(0.02)
        self.fail("no dump job appeared")

    def serve_download(self, actor, target, job_id, *, worker_success=True):
        """Drive one download GET with the signed worker lane in a thread.

        The simulated worker never dies silently: its failure is recorded and
        re-raised after the GET so the assertion names the real cause, and
        its claim/dispatch budget tolerates slow hosts without changing any
        bounded service wait.
        """
        result = {}

        def worker():
            try:
                job = None
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    job = self.http_claim_job()
                    if job:
                        break
                    time.sleep(0.05)
                if job is None:
                    result["missed"] = True
                    return
                result["claim"] = (job["id"], job["command"], job["payload"])
                if not worker_success:
                    result["terminal"] = self.report_job_terminal(
                        job, status="failed",
                        result_summary={"state": "failed"},
                        log_lines=["manual backup version dump failed"],
                    )
                    return
                lease, snapshot_id, environment = self.worker_dump_data(job)
                data = self.dump_outputs[snapshot_id]
                result["post"] = self.worker_post_result(job, data, lease=lease)
                result["terminal"] = self.report_job_terminal(job)
            except Exception:
                result["error"] = traceback.format_exc()

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            status, raw, headers = self.request(
                "GET", DOWNLOAD_PATH_FMT.format(target=target.id, job=job_id), actor=actor, timeout=90
            )
        finally:
            thread.join(timeout=60)
        if result.get("error"):
            self.fail("simulated manual download worker failed:\n" + result["error"])
        return status, raw, headers, result

    def worker_dump_data(self, job, worker=WORKER_ID):
        status, raw, headers = self.worker_claim_dump(job, worker=worker)
        return job["lease_token"], json.loads(raw)["snapshot_id"], None


class ManualBackupDownloadServiceTests(ManualBackupDownloadFixture):
    WITH_SERVER = False

    def download(self, target, job_id, contents):
        return self.download_laned(self.download_service, target, job_id, contents)

    def claim_download_job(self, worker_id=WORKER_ID):
        """Claim the pending dump job through the durable job repository."""
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            claimed = self.download_service.jobs.claim_pending_for_worker(
                worker_id, priority_commands=(MANUAL_BACKUP_VERSION_DUMP_COMMAND,)
            )
            if claimed:
                return claimed[0]
            time.sleep(0.02)
        self.fail("no pending dump job became claimable")

    def dispatch_download(self, target, job_id):
        """Run only the dispatch part of a download (authorization included)."""
        view = self.download_service.targets.view_target("operator1", "operator", target.id)
        self.assertIsNotNone(view)
        record = self.download_service.versions.get_confirmed(target.id, job_id)
        self.assertIsNotNone(record)
        job = self.download_service._dispatch_dump_job(view.worker_id, record.job_id)
        return job

    def activate_dump_job(self, job, worker_id=WORKER_ID):
        job.status = JobStatus.IN_PROGRESS
        job.owner_worker_id = worker_id
        self.download_service.jobs.save(job)
        return job

    # ---- history (S3) ------------------------------------------------------------

    def test_history_is_confirmed_only_scoped_and_newest_first(self):
        self.confirm_version(self.target, "job-pending", "pending.cfg", SNAPSHOT_A, confirmed=False)
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A, note="older")
        self.confirm_version(self.target, "job-b", "edge-router-v2.cfg", SNAPSHOT_B, change_ticket="CHG-2")
        history = self.download_service.list_versions("operator1", "operator", self.target.id)
        self.assertEqual([item["job_id"] for item in history], ["job-b", "job-a"])
        self.assertEqual([item["filename"] for item in history], ["edge-router-v2.cfg", "edge-router.cfg"])
        self.assertEqual(history[0]["change_ticket"], "CHG-2")
        self.assertEqual(history[1]["note"], "older")
        for item in history:
            self.assertEqual(
                set(item),
                {"job_id", "filename", "uploader", "submitted_at", "confirmed_at", "change_ticket", "note", "snapshot_short_id"},
            )

    def test_history_uniform_miss_for_nonmember_absent_and_unknown_target(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        for username, role, target_id in (
            ("operator2", "operator", self.target.id),
            ("operator1", "operator", self.other_target.id),
            ("viewer1", "viewer", "missing-target"),
        ):
            with self.subTest(username=username, target_id=target_id):
                self.assertIsNone(self.download_service.list_versions(username, role, target_id))

    def test_disabled_target_history_remains_readable(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        self.targets.update_target("admin1", "admin", self.target.id, enabled=False)
        self.assertEqual(
            [item["job_id"] for item in self.download_service.list_versions("operator1", "operator", self.target.id)],
            ["job-a"],
        )
        self.assertEqual(
            [item["job_id"] for item in self.download_service.list_versions("admin1", "admin", self.target.id)],
            ["job-a"],
        )

    # ---- authorized download (S3/S4/S5) ---------------------------------------------

    def test_download_returns_exact_bytes_for_each_version_once(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        self.confirm_version(self.target, "job-b", "edge-router.cfg", SNAPSHOT_B)
        self.dump_outputs = {SNAPSHOT_A: VERSION_A_BYTES, SNAPSHOT_B: VERSION_B_BYTES}
        for job_id, expected in (("job-a", VERSION_A_BYTES), ("job-b", VERSION_B_BYTES)):
            with self.subTest(job_id=job_id):
                self.download_service.lane = type(self.download_service.lane)()
                record = self.download_service.versions.get_confirmed(self.target.id, job_id)
                self.dump_outputs[record.snapshot_id] = expected
                outcome = self.download(self.target, job_id, expected)
                self.assertEqual(outcome["download"], (expected, "edge-router.cfg"))
                # The lane entry was consumed exactly once by this download.
                for job in self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND):
                    self.assertIsNone(self.download_service.lane.take(job.id))

    def test_download_misses_are_uniform_and_dispatch_nothing(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        for username, role, target_id, job_id in (
            ("operator2", "operator", self.target.id, "job-a"),
            ("operator1", "operator", self.target.id, "unknown-job"),
            ("operator1", "operator", self.other_target.id, "job-a"),
        ):
            with self.subTest(job_id=job_id):
                with self.assertRaises((ManualBackupDownloadMiss, AssertionError)):
                    self.download_service.download(username, role, target_id, job_id)
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND), [])

    def test_download_fails_closed_when_storage_changed(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        profile = self.cp.storage_profile_repository.get(self.profile_id)
        profile.environment = {
            **profile.environment,
            "RESTIC_REPOSITORY": "rclone:download:manual-a-changed",
        }
        self.cp.storage_profile_repository.save(profile)
        with self.assertRaises(ManualBackupDownloadStorageChanged):
            self.download_service.download("operator1", "operator", self.target.id, "job-a")
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND), [])

    def test_download_is_unavailable_when_worker_never_answers(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        service = build_manual_backup_download_service(
            self.cp, targets=self.targets, versions=self.versions,
            clock=self.clock, wait_seconds=0.15,
        )
        with self.assertRaises(ManualBackupDownloadUnavailable):
            service.download("operator1", "operator", self.target.id, "job-a")

    def test_download_is_unavailable_when_dump_fails_and_versions_stay(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        confirmed_before = self.versions.list_confirmed(self.target.id)
        job = self.activate_dump_job(self.dispatch_download(self.target, "job-a"))
        result = {}

        def download():
            with self.assertRaises(ManualBackupDownloadUnavailable):
                self.download_service.download("operator1", "operator", self.target.id, "job-a")
            result["done"] = True

        thread = threading.Thread(target=download, daemon=True)
        thread.start()
        job.status = JobStatus.FAILED
        self.download_service.jobs.save(job)
        thread.join(timeout=60)
        self.assertTrue(result.get("done"))
        self.assertEqual(self.versions.list_confirmed(self.target.id), confirmed_before)

    # ---- worker gates -------------------------------------------------------------------

    def test_claim_gates_worker_token_expiry_and_result(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        self.dispatch_download(self.target, "job-a")
        job = self.claim_download_job()
        self.assertIsNone(self.download_service.claim_dump(WORKER_ID_B, job.id, job.lease_token))
        self.assertIsNone(self.download_service.claim_dump(WORKER_ID, job.id, "wrong-token"))
        claim = self.download_service.claim_dump(WORKER_ID, job.id, job.lease_token)
        self.assertEqual(claim["snapshot_id"], SNAPSHOT_A)
        self.clock.advance(3600)
        self.assertIsNone(self.download_service.claim_dump(WORKER_ID, job.id, job.lease_token))

    def test_claim_fails_closed_when_fingerprint_changed_after_confirmation(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        self.dispatch_download(self.target, "job-a")
        job = self.claim_download_job()
        profile = self.cp.storage_profile_repository.get(self.profile_id)
        profile.environment = {
            **profile.environment,
            "RESTIC_REPOSITORY": "rclone:download:manual-a-changed",
        }
        self.cp.storage_profile_repository.save(profile)
        self.assertIsNone(self.download_service.claim_dump(WORKER_ID, job.id, job.lease_token))

    def test_accept_result_gates_and_bounded_capacity(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        self.dispatch_download(self.target, "job-a")
        job = self.claim_download_job()
        with self.assertRaises(ManualBackupDownloadMiss):
            self.download_service.accept_dump_result(WORKER_ID, job.id, "wrong", b"x")
        with self.assertRaises(ManualBackupDownloadMiss):
            self.download_service.accept_dump_result(WORKER_ID_B, job.id, job.lease_token, b"x")
        with self.assertRaises(ManualBackupDownloadInvalidResult):
            self.download_service.accept_dump_result(
                WORKER_ID, job.id, job.lease_token, b"x" * (18 * 1024 * 1024)
            )
        self.assertTrue(
            self.download_service.accept_dump_result(WORKER_ID, job.id, job.lease_token, VERSION_A_BYTES)
        )
        with self.assertRaises(ManualBackupDownloadCapacity):
            self.download_service.accept_dump_result(WORKER_ID, job.id, job.lease_token, b"duplicate")
        self.assertEqual(self.download_service.lane.take(job.id), VERSION_A_BYTES)
        self.assertIsNone(self.download_service.lane.take(job.id))

    # ---- persisted records never carry bytes -------------------------------------------

    def test_persisted_manual_job_results_stay_free_of_bytes_and_b64(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        outcome = self.download(self.target, "job-a", VERSION_A_BYTES)
        self.assertEqual(outcome["download"], (VERSION_A_BYTES, "edge-router.cfg"))
        for dump_job in self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND):
            dump_job.status = JobStatus.SUCCEEDED
            dump_job.result_summary = {"state": "succeeded"}
            dump_job.log_lines = ["manual backup version dump transferred"]
            self.download_service.jobs.save(dump_job)
        for stored in self.download_service.jobs.list():
            blob = json.dumps(stored.result_summary or {}) + "\n".join(stored.log_lines or [])
            self.assertNotIn("b64_content", blob)
            self.assertNotIn("version-a", blob)
            if stored.command == MANUAL_BACKUP_VERSION_DUMP_COMMAND:
                self.assertEqual(stored.result_summary, {"state": "succeeded"})

    def test_sqlite_persisted_manual_results_never_carry_bytes_or_b64(self):
        database_path = str(
            Path(tempfile.mkdtemp(prefix="manual-download-sqlite-", dir=tempfile.gettempdir())) / "manual.db"
        )
        jobs = SQLiteJobRepository(database_path)
        versions = SQLiteManualBackupVersionRepository(database_path)
        service = build_manual_backup_download_service(
            self.cp, targets=self.targets, versions=versions, clock=self.clock, wait_seconds=0.5,
        )
        service.jobs = jobs
        record = ManualBackupVersionRecord(
            job_id="job-sqlite",
            target_id=self.target.id,
            uploader_username="operator1",
            filename="edge-router.cfg",
            repository_fingerprint=fingerprint_of(self.targets, self.target),
        )
        versions.register(record)
        versions.confirm("job-sqlite", SNAPSHOT_A, self.clock())
        view = self.targets.view_target("operator1", "operator", self.target.id)
        dump_job = service._dispatch_dump_job(view.worker_id, "job-sqlite")
        dump_job.status = JobStatus.SUCCEEDED
        dump_job.result_summary = {"state": "succeeded"}
        dump_job.log_lines = ["manual backup version dump transferred"]
        jobs.save(dump_job)
        with sqlite3.connect(database_path) as connection:
            rows = connection.execute(
                "SELECT command, result_summary_json, log_lines_json FROM jobs WHERE command LIKE 'manual_backup%'"
            ).fetchall()
        self.assertTrue(rows)
        for command, result_summary_json, log_lines_json in rows:
            blob = " ".join(str(value) for value in (result_summary_json, log_lines_json))
            self.assertNotIn("b64_content", blob)
            self.assertNotIn("version-a", blob)
            self.assertIn("succeeded", blob)

    # ---- explicit retention (S2: no silent auto-enable) ------------------------------------

    def test_retention_dispatch_requires_a_configured_policy(self):
        with self.assertRaises(ManualBackupRetentionMissingPolicy):
            self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND), [])

    def test_retention_dispatch_is_admin_only(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        with self.assertRaises(ManualBackupRetentionAccessDenied):
            self.download_service.dispatch_retention("operator1", "operator", self.target.id)
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND), [])

    def test_retention_dispatch_never_touches_unknown_or_disabled_targets(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        with self.assertRaises(ManualBackupDownloadMiss):
            self.download_service.dispatch_retention("admin1", "admin", "missing-target")
        self.targets.update_target("admin1", "admin", self.target.id, enabled=False)
        with self.assertRaises(ManualBackupDownloadUnavailable):
            self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND), [])

    def test_inflight_retention_pins_the_target_against_deletion(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        job_id = self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        self.assertIsNotNone(self.download_service.jobs.get(job_id))
        # The deletion guard reads the same bounded projections the dispatch
        # wrote: an in-flight retention job blocks even with zero confirmed
        # versions, and the refusal mutates nothing.
        delete_service = self.delete_capable_targets()
        for attempt in "first", "second":
            with self.assertRaises(ManualBackupTargetDeleteBlocked) as blocked:
                delete_service.delete_target("admin1", "admin", self.target.id)
            self.assertEqual(
                blocked.exception.code, "manual_backup_target_has_active_jobs"
            )
        self.assertIsNotNone(self.targets.manual_targets.get(self.target.id))
        self.assertEqual(
            self.download_service.jobs.get(job_id).command,
            MANUAL_BACKUP_VERSION_RETENTION_COMMAND,
        )

    def test_a_deleted_target_fails_retention_dispatch_closed(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        delete_service = self.delete_capable_targets()
        delete_service.delete_target("admin1", "admin", self.target.id)
        with self.assertRaises(ManualBackupDownloadMiss):
            self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND), [])

    def delete_capable_targets(self):
        """The T7 service extended with the deletion guard collaborators."""
        return ManualBackupTargetService(
            manual_targets=self.targets.manual_targets,
            workers=self.cp.worker_repository,
            storage_profiles=self.cp.storage_profile_repository,
            retention_policies=self.cp.retention_policy_repository,
            secrets=self.cp.secret_repository,
            legacy_targets=self.cp.target_repository,
            manual_versions=self.versions,
            manual_jobs=self.download_service.jobs,
        )

    def test_retention_dispatch_builds_policy_forget_payload(self):
        policy = self.cp.create_retention_policy("keep-two", keep_last=2, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        job_id = self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        job = self.download_service.jobs.get(job_id)
        self.assertEqual(job.command, MANUAL_BACKUP_VERSION_RETENTION_COMMAND)
        self.assertEqual(job.payload["manual_target_id"], self.target.id)
        self.assertEqual(job.payload["forget_args"], ["forget", "--keep-last", "2"])
        self.assertIsNone(job.target_id)

    def test_retention_dispatch_refs_known_confirmed_version_fingerprint_mismatch(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        # Known confirmed versions under the verified current identity keep
        # dispatch valid (only fingerprints are read — never content).
        self.confirm_version(self.target, "job-current-fingerprint", "edge-router.cfg", SNAPSHOT_A)
        job_id = self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        self.assertIsNotNone(self.download_service.jobs.get(job_id))
        retention_job_count = len(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND))
        # A confirmed version recorded under a different (older) storage
        # identity makes the known history mismatch: retention fails closed,
        # permanently, before dispatch and nothing else is read or changed.
        stale = ManualBackupVersionRecord(
            job_id="job-stale-fingerprint",
            target_id=self.target.id,
            uploader_username="operator1",
            filename="edge-router-stale.cfg",
            repository_fingerprint="0" * 64,
        )
        self.versions.register(stale)
        self.clock.advance(1)
        self.versions.confirm("job-stale-fingerprint", SNAPSHOT_B, self.clock())
        with self.assertRaises(ManualBackupDownloadUnavailable):
            self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        self.assertEqual(
            len(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND)),
            retention_job_count,
            "a mismatching known version adds no new retention job",
        )
        stale_record = self.versions.get_confirmed(self.target.id, "job-stale-fingerprint")
        self.assertIsNotNone(stale_record)
        self.assertEqual(stale_record.repository_fingerprint, "0" * 64)

    def test_retention_claim_refs_a_later_confirmed_version_fingerprint_mismatch(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        job_id = self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        job = self.download_service.jobs.claim_pending_for_worker(
            WORKER_ID, priority_commands=(MANUAL_BACKUP_VERSION_RETENTION_COMMAND,)
        )[0]
        environment = self.download_service.resolve_retention_environment(WORKER_ID, job_id, job.lease_token)
        self.assertEqual(environment["RESTIC_REPOSITORY"], "rclone:download:manual-a")
        # A version confirmed meanwhile under the same verified identity keeps
        # the live lease valid...
        self.confirm_version(self.target, "job-claim-current", "edge-router.cfg", SNAPSHOT_A)
        environment = self.download_service.resolve_retention_environment(WORKER_ID, job_id, job.lease_token)
        self.assertEqual(environment["RESTIC_REPOSITORY"], "rclone:download:manual-a")
        # ...but a confirmed version whose fingerprint mismatches the current
        # verified storage identity must close the same claim.
        stale = ManualBackupVersionRecord(
            job_id="job-claim-stale",
            target_id=self.target.id,
            uploader_username="operator1",
            filename="edge-router-stale.cfg",
            repository_fingerprint="0" * 64,
        )
        self.versions.register(stale)
        self.clock.advance(1)
        self.versions.confirm("job-claim-stale", SNAPSHOT_B, self.clock())
        self.assertIsNone(
            self.download_service.resolve_retention_environment(WORKER_ID, job_id, job.lease_token)
        )

    def test_retention_environment_gate(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        jobs = self.download_service.jobs
        job_id = self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        job = jobs.claim_pending_for_worker(WORKER_ID, priority_commands=(MANUAL_BACKUP_VERSION_RETENTION_COMMAND,))[0]
        self.assertIsNone(self.download_service.resolve_retention_environment(WORKER_ID, job_id, "wrong"))
        self.assertIsNone(self.download_service.resolve_retention_environment(WORKER_ID_B, job_id, job.lease_token))
        environment = self.download_service.resolve_retention_environment(WORKER_ID, job_id, job.lease_token)
        self.assertEqual(set(environment), {"RESTIC_REPOSITORY", "RESTIC_PASSWORD"})
        self.assertEqual(environment["RESTIC_REPOSITORY"], "rclone:download:manual-a")

    def test_retention_dispatch_pins_the_storage_fingerprint_in_the_payload(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        job_id = self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        job = self.download_service.jobs.get(job_id)
        self.assertEqual(job.payload["repository_fingerprint"], fingerprint_of(self.targets, self.target))

    def test_retention_claim_fails_closed_after_storage_changes_between_dispatch_and_claim(self):
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        job_id = self.download_service.dispatch_retention("admin1", "admin", self.target.id)
        job = self.download_service.jobs.claim_pending_for_worker(
            WORKER_ID, priority_commands=(MANUAL_BACKUP_VERSION_RETENTION_COMMAND,)
        )[0]
        environment = self.download_service.resolve_retention_environment(WORKER_ID, job_id, job.lease_token)
        self.assertEqual(environment["RESTIC_REPOSITORY"], "rclone:download:manual-a")
        # A storage edit moves the repository identity after dispatch; the claim
        # must fail closed instead of acting on an unauthorized repository.
        self.cp.update_storage_profile(
            self.profile_id, environment={"RESTIC_REPOSITORY": "rclone:download:changed"}
        )
        self.assertIsNone(self.download_service.resolve_retention_environment(WORKER_ID, job_id, job.lease_token))
        # An unresolvable storage identity after the change also stays closed.
        self.cp.update_storage_profile(self.profile_id, secret_refs={})
        self.assertIsNone(self.download_service.resolve_retention_environment(WORKER_ID, job_id, job.lease_token))

    # ---- volatile lane bounds ----------------------------------------------------------------

    def test_lane_expiry_duplicate_and_discard(self):
        lane = ManualBackupDumpLane(ttl_seconds=0.05, capacity=2)
        self.assertTrue(lane.offer("job-1", b"data"))
        self.assertFalse(lane.offer("job-1", b"duplicate"))
        self.assertTrue(lane.offer("job-2", b"data-2"))
        self.assertFalse(lane.offer("job-3", b"over-capacity"))
        time.sleep(0.3)
        self.assertTrue(lane.offer("job-4", b"capacity-recovered"))
        self.assertIsNone(lane.take("job-1"))
        self.assertEqual(lane.take("job-4"), b"capacity-recovered")
        lane.discard("job-2")
        self.assertIsNone(lane.take("job-2"))

    def test_command_strings_match_between_control_plane_and_worker(self):
        self.assertEqual(MANUAL_BACKUP_VERSION_DUMP_COMMAND, WORKER_DUMP_COMMAND)
        self.assertEqual(MANUAL_BACKUP_VERSION_RETENTION_COMMAND, WORKER_RETENTION_COMMAND)


class ManualBackupVersionDownloadHTTPTests(ManualBackupDownloadFixture):
    def seed_two(self):
        self.confirm_version(self.target, "job-a", "edge-router.cfg", SNAPSHOT_A)
        self.confirm_version(self.target, "job-b", "edge-router-v2.cfg", SNAPSHOT_B, change_ticket="CHG-9")
        self.dump_outputs = {SNAPSHOT_A: VERSION_A_BYTES, SNAPSHOT_B: VERSION_B_BYTES}

    def test_history_route_scope_fields_and_private_headers(self):
        self.seed_two()
        status, raw, headers = self.request(
            "GET", VERSIONS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        items = json.loads(raw)["items"]
        self.assertEqual([item["job_id"] for item in items], ["job-b", "job-a"])
        self.assertEqual(items[0]["uploader"], "operator1")
        self.assertEqual(items[0]["change_ticket"], "CHG-9")
        self.assertTrue(all("snapshot_id" not in item for item in items))
        self.assertEqual([item["snapshot_short_id"] for item in items], [SNAPSHOT_B[:8], SNAPSHOT_A[:8]])
        self.confirm_version(self.target, "job-pending", "pending.cfg", SNAPSHOT_A, confirmed=False)
        _, raw, _ = self.request("GET", VERSIONS_PATH_FMT.format(target=self.target.id), actor="operator1")
        self.assertNotIn("job-pending", [item["job_id"] for item in json.loads(raw)["items"]])

    def test_history_route_uniform_miss(self):
        self.seed_two()
        for actor, target_id in (
            ("operator2", self.target.id),
            ("viewer1", self.other_target.id),
            ("operator1", "missing-target"),
        ):
            status, raw, headers = self.request(
                "GET", VERSIONS_PATH_FMT.format(target=target_id), actor=actor
            )
            self.assertEqual(status, 404, (actor, raw))
            self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_snapshot_detail_exposes_exact_restic_id_only_for_the_selected_version(self):
        self.seed_two()
        list_path = VERSIONS_PATH_FMT.format(target=self.target.id)
        status, raw, _ = self.request("GET", list_path, actor="operator1")
        self.assertEqual(status, 200)
        versions = {item["job_id"]: item for item in json.loads(raw)["items"]}
        for actor, job_id, snapshot_id in (
            ("admin1", "job-a", SNAPSHOT_A),
            ("operator1", "job-b", SNAPSHOT_B),
            ("viewer1", "job-a", SNAPSHOT_A),
        ):
            with self.subTest(actor=actor, job_id=job_id):
                path = f"{list_path}/{job_id}"
                status, raw, headers = self.request("GET", path, actor=actor)
                self.assertEqual(status, 200, raw)
                self.assertEqual(headers.get("Cache-Control"), "no-store")
                self.assertEqual(json.loads(raw), {**versions[job_id], "snapshot_id": snapshot_id})
                status, raw, headers = self.request("HEAD", path, actor=actor)
                self.assertEqual((status, raw, headers.get("Cache-Control")), (200, b"", "no-store"))

    def test_snapshot_detail_returns_uniform_miss_outside_the_confirmed_target_scope(self):
        self.seed_two()
        self.confirm_version(self.target, "job-pending", "pending.cfg", SNAPSHOT_A, confirmed=False)
        self.confirm_version(self.other_target, "job-other", "other.cfg", SNAPSHOT_B)
        for actor, target_id, job_id in (
            ("operator2", self.target.id, "job-a"),
            ("operator1", "missing-target", "job-a"),
            ("operator1", self.target.id, "missing-job"),
            ("operator1", self.target.id, "job-pending"),
            ("admin1", self.target.id, "job-other"),
        ):
            with self.subTest(actor=actor, target_id=target_id, job_id=job_id):
                path = f"{VERSIONS_PATH_FMT.format(target=target_id)}/{job_id}"
                status, raw, headers = self.request("GET", path, actor=actor)
                self.assertEqual(status, 404)
                self.assertEqual(headers.get("Cache-Control"), "no-store")
                self.assertEqual(json.loads(raw), {"error": "manual backup version not found"})
        path = f"{VERSIONS_PATH_FMT.format(target=self.target.id)}/job-a"
        status, raw, _ = self.request("GET", path)
        self.assertEqual(status, 401)
        self.assertNotIn(SNAPSHOT_A.encode("ascii"), raw)

    def test_download_route_exact_bytes_from_older_version(self):
        self.seed_two()
        status, raw, headers, result = self.serve_download("operator1", self.target, "job-a")
        self.assertEqual(status, 200, raw)
        self.assertEqual(raw, VERSION_A_BYTES)
        self.assertEqual(headers.get("Content-Type"), "application/octet-stream")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertIn('edge-router.cfg"', headers.get("Content-Disposition", ""))
        claimed_job_id, claimed_command, claimed_payload = result["claim"]
        self.assertEqual(claimed_command, MANUAL_BACKUP_VERSION_DUMP_COMMAND)
        self.assertIn("version_job_id", claimed_payload)
        self.assertEqual(result["post"][0], 200)
        self.assertEqual(result["terminal"][0], 200)

    def test_download_route_member_viewer_success(self):
        self.seed_two()
        status, raw, headers, result = self.serve_download("viewer1", self.target, "job-b")
        self.assertEqual(status, 200, raw)
        self.assertEqual(raw, VERSION_B_BYTES)

    def test_download_route_uniform_misses(self):
        self.seed_two()
        self.confirm_version(self.target, "job-pending", "pending.cfg", SNAPSHOT_A, confirmed=False)
        for actor, target_id, job_id in (
            ("operator2", self.target.id, "job-a"),
            ("operator1", self.other_target.id, "job-a"),
            ("operator1", self.target.id, "unknown-job"),
            ("operator1", self.target.id, "job-pending"),
        ):
            status, raw, headers = self.request(
                "GET", DOWNLOAD_PATH_FMT.format(target=target_id, job=job_id), actor=actor
            )
            self.assertEqual(status, 404, (actor, job_id, raw))
            self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(self.pending_dump_jobs(), [])

    def test_download_route_fails_closed_when_storage_changed(self):
        self.seed_two()
        profile = self.cp.storage_profile_repository.get(self.profile_id)
        profile.environment = {
            **profile.environment,
            "RESTIC_REPOSITORY": "rclone:download:manual-a-changed",
        }
        self.cp.storage_profile_repository.save(profile)
        status, raw, headers = self.request(
            "GET", DOWNLOAD_PATH_FMT.format(target=self.target.id, job="job-a"), actor="operator1"
        )
        self.assertEqual(status, 409, raw)
        self.assertEqual(json.loads(raw)["error"], "manual backup repository configuration changed")
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND), [])

    def test_download_route_maps_failed_dump_to_static_503(self):
        self.seed_two()
        status, raw, headers, result = self.serve_download(
            "operator1", self.target, "job-a", worker_success=False
        )
        self.assertEqual(status, 503, raw)
        self.assertEqual(json.loads(raw)["error"], "manual backup version download failed")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(
            [item["job_id"] for item in self.download_service.list_versions("operator1", "operator", self.target.id)],
            ["job-b", "job-a"],
        )

    def test_download_route_is_unavailable_when_worker_never_answers(self):
        self.seed_two()
        service = self.download_service
        saved_wait = service.wait_seconds
        service.wait_seconds = 0.2
        try:
            status, raw, headers = self.request(
                "GET", DOWNLOAD_PATH_FMT.format(target=self.target.id, job="job-a"), actor="operator1"
            )
        finally:
            service.wait_seconds = saved_wait
        self.assertEqual(status, 503, raw)
        self.assertEqual(json.loads(raw)["error"], "manual backup version download failed")

    def test_download_route_never_leaks_download_slots(self):
        self.seed_two()
        before = self.download_service._slots._value
        self.serve_download("operator1", self.target, "job-a")
        self.assertEqual(self.download_service._slots._value, before)

    def test_worker_claim_and_result_route_gates(self):
        self.seed_two()
        response = {}
        job_id = None

        def download():
            response["result"] = self.request(
                "GET", DOWNLOAD_PATH_FMT.format(target=self.target.id, job="job-a"), actor="operator1"
            )

        thread = threading.Thread(target=download, daemon=True)
        thread.start()
        try:
            self.wait_for_pending_dump_job()
            job = self.http_claim_job()
            self.assertIsNotNone(job)
            job_id = job["id"]
            lease = job["lease_token"]
            claim_path = CLAIM_PATH_FMT.format(worker=WORKER_ID, job=job_id)
            # Wrong lease and wrong worker: uniform miss.
            status, raw, headers = self.worker_claim_dump(job, lease="wrong")
            self.assertEqual(status, 404, raw)
            status, raw, headers = self.signed_request(
                "POST",
                CLAIM_PATH_FMT.format(worker=WORKER_ID_B, job=job_id),
                json.dumps({"lease_token": lease}).encode("utf-8"),
                worker=WORKER_ID_B,
                content_type="application/json",
            )
            self.assertEqual(status, 404, raw)
            # Malformed claim body.
            status, raw, headers = self.signed_request(
                "POST", claim_path, b"{}", content_type="application/json"
            )
            self.assertEqual(status, 400, raw)
            # Result without the metadata header is a body-shape rejection.
            result_path = RESULT_PATH_FMT.format(worker=WORKER_ID, job=job_id)
            status, raw, headers = self.signed_request("POST", result_path, b"junk")
            self.assertEqual(status, 400, raw)
            # Wrong lease in metadata: miss and nothing buffered.
            status, raw, headers = self.worker_post_result(job, VERSION_A_BYTES, lease="wrong")
            self.assertEqual(status, 404, raw)
            # Oversized result: announced length above the ceiling without
            # transmitting the body (framing rejection happens before HMAC).
            status, raw_body = self.raw_length_probe(result_path, 18 * 1024 * 1024, worker=WORKER_ID)
            self.assertEqual(status, 413, raw_body)
            self.assertEqual(status, 413)
            # Correct result with the lease metadata: accepted once.
            status, raw, headers = self.worker_post_result(job, VERSION_A_BYTES)
            self.assertEqual(status, 200, raw)
            self.assertTrue(json.loads(raw)["accepted"])
            self.assertEqual(self.report_job_terminal(job)[0], 200)
            # Unauthenticated claim: the shared 401 shape.
            connection = http.client.HTTPConnection(*self._server.server_address, timeout=10)
            connection.request("POST", claim_path, b"{}", headers={"Content-Type": "application/json"})
            auth_response = connection.getresponse()
            auth_response.read()
            connection.close()
            self.assertEqual(auth_response.status, 401)
        finally:
            thread.join(timeout=60)
            if job_id is not None:
                self.download_service.lane.discard(job_id)
        status, raw, headers = response["result"]
        self.assertEqual(status, 200, raw)
        self.assertEqual(raw, VERSION_A_BYTES)

    def test_worker_claim_environment_unresolvable_is_static_503(self):
        self.seed_two()
        # Fingerprint inputs (identifiers only) stay valid; the resolved
        # credential becomes undecryptable, so the environment resolver fails
        # closed while the download still dispatches.
        self.cp.secret_repository.save(
            SecretRecord(
                id=self.password_secret.id,
                name=self.password_secret.name,
                scope=self.password_secret.scope,
                secret_type=self.password_secret.secret_type,
                ciphertext=b"corrupted-not-fernet",
            )
        )
        connection = http.client.HTTPConnection(*self._server.server_address, timeout=30)
        connection.request(
            "GET",
            DOWNLOAD_PATH_FMT.format(target=self.target.id, job="job-a"),
            headers={"Cookie": self.cookies["operator1"]},
        )
        activated = None
        try:
            job = None
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and job is None:
                pending = self.pending_dump_jobs()
                if pending:
                    job = pending[0]
                    break
                time.sleep(0.05)
            self.assertIsNotNone(job)
            claimed = self.download_service.jobs.claim_pending_for_worker(
                WORKER_ID, priority_commands=(MANUAL_BACKUP_VERSION_DUMP_COMMAND,)
            )
            activated = claimed[0]
            status, raw, headers = self.worker_claim_dump(
                {"id": activated.id, "lease_token": activated.lease_token}
            )
            self.assertEqual(status, 503, raw)
            self.assertEqual(json.loads(raw)["error"], "manual backup environment is unavailable")
            self.assertEqual(headers.get("Cache-Control"), "no-store")
        finally:
            connection.getresponse().read()
            connection.close()
            if activated is not None:
                self.download_service.lane.discard(activated.id)

    def test_without_download_service_every_new_route_is_uniformly_closed(self):
        self.seed_two()
        self.application.manual_backup_download_service = None
        for method, path, actor in (
            ("GET", VERSIONS_PATH_FMT.format(target=self.target.id), "operator1"),
            ("GET", DOWNLOAD_PATH_FMT.format(target=self.target.id, job="job-a"), "operator1"),
            ("POST", RETENTION_PATH_FMT.format(target=self.target.id), "admin1"),
        ):
            status, raw, headers = self.request(method, path, b"{}", actor=actor)
            self.assertEqual(status, 404, (method, path, raw))
        self.application.manual_backup_download_service = self.download_service

    # ---- retention on the HTTP boundary ------------------------------------------------------

    def test_retention_routes(self):
        self.seed_two()
        status, raw, headers = self.request(
            "POST", RETENTION_PATH_FMT.format(target=self.target.id), b"{}", actor="operator1"
        )
        self.assertEqual(status, 403, raw)
        status, raw, headers = self.request(
            "POST", RETENTION_PATH_FMT.format(target=self.target.id), b"{}", actor="admin1"
        )
        self.assertEqual(status, 400, raw)
        self.assertEqual(
            json.loads(raw)["error"], "manual backup target has no retention policy configured"
        )
        status, raw, headers = self.request(
            "POST", RETENTION_PATH_FMT.format(target="missing-target"), b"{}", actor="admin1"
        )
        self.assertEqual(status, 404, raw)
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND), [])
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        status, raw, headers = self.request(
            "POST", RETENTION_PATH_FMT.format(target=self.target.id), b"{}", actor="admin1"
        )
        self.assertEqual(status, 202, raw)
        job = self.download_service.jobs.get(json.loads(raw)["job_id"])
        self.assertEqual(job.command, MANUAL_BACKUP_VERSION_RETENTION_COMMAND)
        self.assertEqual(self.pending_dump_jobs(), [])

    def test_retention_route_rejects_disabled_target(self):
        self.seed_two()
        policy = self.cp.create_retention_policy("keep-one", keep_last=1, prune=False)
        self.targets.update_target("admin1", "admin", self.target.id, retention_policy_id=policy.id)
        self.targets.update_target("admin1", "admin", self.target.id, enabled=False)
        status, raw, headers = self.request(
            "POST", RETENTION_PATH_FMT.format(target=self.target.id), b"{}", actor="admin1"
        )
        self.assertEqual(status, 503, raw)
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND), [])

    # ---- submission status metadata (T4, S3) -----------------------------------

    def seed_write_job(self, job_id, status, *, command=MANUAL_BACKUP_WRITE_COMMAND, target=None):
        """Synthetic manual write job; the payload stays empty like production."""
        job = JobRecord(
            worker_id=(target or self.target).worker_id,
            command=command,
            payload={},
            requested_by="manual_backups",
            target_id=None,
            trigger="manual_backups",
            id=job_id,
            status=status,
        )
        self.download_service.jobs.save(job)
        return job

    def test_submission_status_reports_write_job_states_synthetically(self):
        cases = (
            (JobStatus.PENDING, "pending"),
            (JobStatus.IN_PROGRESS, "running"),
            (JobStatus.FAILED, "failed"),
            (JobStatus.CANCELED, "failed"),
            (JobStatus.SUCCEEDED, "unconfirmed"),
            (JobStatus.UNCONFIRMED, "unconfirmed"),
        )
        for attempt, (job_status, expected) in enumerate(cases):
            # Preserve submission order even when the clock ties between attempts.
            job_id = f"status-{attempt:02d}-{expected}-{job_status}"
            self.confirm_version(self.target, job_id, "edge-router.cfg", SNAPSHOT_A, confirmed=False)
            self.seed_write_job(job_id, job_status)
            status, raw, headers = self.request(
                "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
            )
            self.assertEqual(status, 200, raw)
            self.assertEqual(headers.get("Cache-Control"), "no-store")
            self.assertEqual(json.loads(raw), {"status": expected}, raw)
            self.assertEqual(set(json.loads(raw)), {"status"})

    def test_submission_status_checks_the_confirmed_version_not_the_job(self):
        self.confirm_version(self.target, "status-no-job", "edge-router.cfg", SNAPSHOT_A)
        status, raw, headers = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "confirmed"}), raw)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.confirm_version(self.target, "status-done-job", "edge-router.cfg", SNAPSHOT_A)
        self.seed_write_job("status-done-job", JobStatus.SUCCEEDED)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "confirmed"}), raw)
        self.confirm_version(self.target, "status-fail-job", "edge-router.cfg", SNAPSHOT_A)
        self.seed_write_job("status-fail-job", JobStatus.FAILED)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "confirmed"}), raw)

    def test_submission_status_fails_safe_for_missing_or_incompatible_job(self):
        self.confirm_version(self.target, "status-orphan", "edge-router.cfg", SNAPSHOT_A, confirmed=False)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "unconfirmed"}), raw)
        self.confirm_version(self.target, "status-wrong", "edge-router.cfg", SNAPSHOT_A, confirmed=False)
        self.seed_write_job("status-wrong", JobStatus.IN_PROGRESS, command="backup.run")
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "unconfirmed"}), raw)

    def test_submission_status_reports_null_without_visible_attempts(self):
        status, raw, headers = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.other_target.id), actor="operator2"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": None}), raw)
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_submission_status_member_never_sees_another_members_attempt(self):
        self.confirm_version(
            self.target, "only-viewer", "edge-router.cfg", SNAPSHOT_A, confirmed=False, uploader="viewer1"
        )
        self.seed_write_job("only-viewer", JobStatus.PENDING)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": None}), raw)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="viewer1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "pending"}), raw)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="admin1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "pending"}), raw)

    def test_submission_status_newest_attempt_wins_per_viewer_scope(self):
        base = datetime.now(timezone.utc)

        def seed(job_id, uploader, offset, *, confirmed):
            record = ManualBackupVersionRecord(
                job_id=job_id,
                target_id=self.target.id,
                uploader_username=uploader,
                filename="edge-router.cfg",
                repository_fingerprint=fingerprint_of(self.targets, self.target),
                submitted_at=base + timedelta(seconds=offset),
            )
            self.versions.register(record)
            if confirmed:
                self.versions.confirm(job_id, SNAPSHOT_A, base + timedelta(seconds=offset + 1))

        seed("st-old", "operator1", 0, confirmed=True)
        seed("st-new", "viewer1", 60, confirmed=False)
        self.seed_write_job("st-new", JobStatus.PENDING)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="viewer1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "pending"}), raw)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        # operator1 sees only their own newest attempt: the older confirmed one.
        self.assertEqual((status, json.loads(raw)), (200, {"status": "confirmed"}), raw)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="admin1"
        )
        # admin sees the newest attempt on the target regardless of uploader.
        self.assertEqual((status, json.loads(raw)), (200, {"status": "pending"}), raw)

    def test_submission_status_is_a_metadata_only_projection(self):
        record = ManualBackupVersionRecord(
            job_id="proj-private-job",
            target_id=self.target.id,
            uploader_username="operator1",
            filename="edge-router.cfg",
            repository_fingerprint=fingerprint_of(self.targets, self.target),
        )
        self.versions.register(record)
        self.seed_write_job("proj-private-job", JobStatus.PENDING)
        status, raw, headers = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "pending"}), raw)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        blob = raw.decode()
        for fragment in ("proj-private-job", "edge-router.cfg", "operator1", SNAPSHOT_A):
            self.assertNotIn(fragment, blob)

    def test_submission_status_head_is_private_and_bodyless(self):
        self.confirm_version(self.target, "status-head", "edge-router.cfg", SNAPSHOT_A, confirmed=False)
        self.seed_write_job("status-head", JobStatus.IN_PROGRESS)
        status, raw, headers = self.request(
            "HEAD", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(raw, b"")
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_submission_status_uniform_miss_auth_and_absent_service(self):
        self.seed_two()
        for actor, target_id in (
            ("operator2", self.target.id),
            ("viewer1", self.other_target.id),
            ("operator1", "missing-target"),
        ):
            status, raw, headers = self.request(
                "GET", STATUS_PATH_FMT.format(target=target_id), actor=actor
            )
            self.assertEqual(
                (status, json.loads(raw)),
                (404, {"error": "manual backup version not found"}),
                (actor, raw),
            )
            self.assertEqual(headers.get("Cache-Control"), "no-store")
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor=None
        )
        self.assertEqual((status, json.loads(raw)), (401, {"error": "authentication required"}), raw)
        self.application.manual_backup_download_service = None
        try:
            status, raw, _ = self.request(
                "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
            )
            self.assertEqual((status, json.loads(raw)), (404, {"error": "not found"}), raw)
        finally:
            self.application.manual_backup_download_service = self.download_service

    def test_submission_status_on_sqlite_versions_repository(self):
        tmp = tempfile.TemporaryDirectory(prefix="manual-status-sqlite-")
        self.addCleanup(tmp.cleanup)
        versions = SQLiteManualBackupVersionRepository(
            str(Path(tmp.name) / "manual.db")
        )
        service = build_manual_backup_download_service(
            self.cp, targets=self.targets, versions=versions, clock=self.clock
        )
        self.application.manual_backup_download_service = service
        self.addCleanup(setattr, self.application, "manual_backup_download_service", self.download_service)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": None}), raw)
        versions.register(
            ManualBackupVersionRecord(
                job_id="st-sql",
                target_id=self.target.id,
                uploader_username="operator1",
                filename="edge-router.cfg",
                repository_fingerprint=fingerprint_of(self.targets, self.target),
            )
        )
        self.seed_write_job("st-sql", JobStatus.PENDING)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "pending"}), raw)
        self.seed_write_job("st-sql", JobStatus.SUCCEEDED)
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "unconfirmed"}), raw)
        versions.confirm("st-sql", SNAPSHOT_A, self.clock())
        status, raw, _ = self.request(
            "GET", STATUS_PATH_FMT.format(target=self.target.id), actor="operator1"
        )
        self.assertEqual((status, json.loads(raw)), (200, {"status": "confirmed"}), raw)


class StubDumpClient:
    """Stands in for ``ControlPlaneClient`` at the manual dump transports."""

    is_job_cancelled = None

    def __init__(self, *, environment=None, snapshot_id=SNAPSHOT_A, claim_error=None):
        self.environment = environment or {
            "RESTIC_REPOSITORY": "rclone:remote:manual",
            "RESTIC_PASSWORD": "dump-worker-password",
        }
        self.snapshot_id = snapshot_id
        self.claim_error = claim_error
        self.claim_paths = []
        self.result_posts = []

    def _post_binary(self, path, data, content_type="application/octet-stream"):
        self.claim_paths.append(path)
        if self.claim_error is not None:
            raise self.claim_error
        if path.endswith("/dump"):
            return (
                json.dumps({"snapshot_id": self.snapshot_id}).encode("utf-8"),
                {MANUAL_BACKUP_ENVIRONMENT_HEADER: encode_environment_header(self.environment)},
            )
        if path.endswith("/environment"):
            return b"{}", {MANUAL_BACKUP_ENVIRONMENT_HEADER: encode_environment_header(self.environment)}
        raise AssertionError(f"unexpected path {path}")

    def _post(self, path, payload, extra_headers=None):
        self.result_posts.append((path, bytes(payload), extra_headers))
        return {"accepted": True}


class WorkerDumpHarness(unittest.TestCase):
    WORKER_LOGGER = "src.worker_agent.application.services.worker_agent_service"

    def make_service(self, client):
        from src.worker_agent.domain.models import WorkerAgentConfig
        from src.worker_agent.application.services.worker_agent_service import WorkerAgentService

        config = WorkerAgentConfig(
            control_plane_url="http://control-plane",
            name="worker-a",
            host_name="host",
            worker_id=WORKER_ID,
        )
        return WorkerAgentService(config, client, Mock())

    @staticmethod
    def dump_job():
        return {
            "id": "dump-job-1",
            "command": WORKER_DUMP_COMMAND,
            "lease_token": "lease-token-1",
            "status": JobStatus.IN_PROGRESS,
            "payload": {"version_job_id": "job-a"},
        }

    @staticmethod
    def retention_job():
        return {
            "id": "retention-job-1",
            "command": WORKER_RETENTION_COMMAND,
            "lease_token": "lease-token-2",
            "status": JobStatus.IN_PROGRESS,
            "payload": {"manual_target_id": "target-1", "forget_args": ["forget", "--keep-last", "1"]},
        }


class ManualBackupDumpWorkerTests(WorkerDumpHarness):
    def test_dump_success_posts_exact_bytes_once_with_static_report(self):
        from src.worker_agent.application.services import worker_agent_service as module

        dumped = b"dumped-bytes-\x00\xff-\x80"
        client = StubDumpClient()
        service = self.make_service(client)
        with patch.object(module, "manual_dump_bytes", return_value=dumped) as dump, self.assertLogs(
            self.WORKER_LOGGER, level="DEBUG"
        ) as logs:
            execution = service.execute_job(self.dump_job())
        self.assertEqual(dump.call_args[0][0], SNAPSHOT_A)
        self.assertEqual(dump.call_args[0][1]["RESTIC_REPOSITORY"], "rclone:remote:manual")
        expected_metadata = encode_metadata({"lease_token": "lease-token-1"})
        self.assertEqual(
            client.result_posts,
            [
                (
                    "/api/v1/workers/worker-a/manual-backup-versions/dump-job-1/result",
                    dumped,
                    {"X-Manual-Backup-Metadata": expected_metadata},
                )
            ],
        )
        self.assertEqual(execution.status, JobStatus.SUCCEEDED)
        self.assertEqual(execution.result_summary, {"state": "succeeded"})
        self.assertEqual(execution.log_lines, ["manual backup version dump transferred"])
        joined = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn("dump-worker-password", joined)
        self.assertNotIn("dumped-bytes", joined)
        blob = json.dumps(execution.result_summary) + "".join(execution.log_lines)
        self.assertNotIn("dumped-bytes", blob)

    def test_claim_failure_is_a_single_static_failure_with_no_dump_or_post(self):
        from src.worker_agent.infrastructure.api_client.control_plane_client import (
            ControlPlaneHTTPError,
        )
        from src.worker_agent.application.services import worker_agent_service as module

        client = StubDumpClient(
            claim_error=ControlPlaneHTTPError(
                "POST", "/manual-versions/x/dump", 404, "manual backup version not found"
            )
        )
        service = self.make_service(client)
        with patch.object(module, "manual_dump_bytes") as dump, patch.object(
            module, "manual_version_result_post"
        ) as post:
            execution = service.execute_job(self.dump_job())
        self.assertEqual(execution.status, JobStatus.FAILED)
        self.assertEqual(execution.result_summary, {"state": "failed"})
        self.assertEqual(execution.log_lines, ["manual backup version download unavailable"])
        dump.assert_not_called()
        post.assert_not_called()

    def test_dump_failure_never_posts_and_reports_the_static_failure(self):
        from src.worker_agent.application.services import worker_agent_service as module

        service = self.make_service(StubDumpClient())
        with patch.object(module, "manual_dump_bytes", side_effect=RuntimeError("restic failure")), patch.object(
            module, "manual_version_result_post"
        ) as post, self.assertLogs(self.WORKER_LOGGER, level="DEBUG") as logs:
            execution = service.execute_job(self.dump_job())
        self.assertEqual(execution.status, JobStatus.FAILED)
        self.assertEqual(execution.result_summary, {"state": "failed"})
        self.assertEqual(execution.log_lines, ["manual backup version dump failed"])
        post.assert_not_called()
        # No Restic diagnostic ever reaches the worker logs.
        self.assertNotIn("restic failure", "\n".join(record.getMessage() for record in logs.records))

    def test_result_unavailable_is_a_single_static_failure(self):
        from src.worker_agent.application.services import worker_agent_service as module

        class PostingClient(StubDumpClient):
            def _post(self, path, payload, extra_headers=None):
                self.result_posts.append((path, bytes(payload)))
                raise ConnectionError("control plane unreachable")
        client = PostingClient()
        service = self.make_service(client)
        with patch.object(module, "manual_dump_bytes", return_value=b"transferred-bytes"), self.assertLogs(
            self.WORKER_LOGGER, level="DEBUG"
        ) as logs:
            execution = service.execute_job(self.dump_job())
        self.assertEqual(execution.status, JobStatus.FAILED)
        self.assertEqual(execution.result_summary, {"state": "failed"})
        self.assertEqual(execution.log_lines, ["manual backup version result unavailable"])
        self.assertEqual(len(client.result_posts), 1)
        self.assertNotIn("transferred-bytes", "\n".join(record.getMessage() for record in logs.records))

    def test_retention_success_reports_the_static_summary_only(self):
        from src.worker_agent.application.services import worker_agent_service as module

        service = self.make_service(StubDumpClient())
        with patch.object(module, "run_manual_retention", return_value=None) as forget, self.assertLogs(
            self.WORKER_LOGGER, level="DEBUG"
        ) as logs:
            execution = service.execute_job(self.retention_job())
        self.assertEqual(execution.status, JobStatus.SUCCEEDED)
        self.assertEqual(execution.result_summary, {"state": "succeeded"})
        self.assertEqual(execution.log_lines, ["manual backup retention applied"])
        self.assertEqual(
            forget.call_args[0][0],
            ["forget", "--keep-last", "1"],
        )

    def test_retention_failure_reports_the_static_summary_only(self):
        from src.worker_agent.application.services import worker_agent_service as module

        service = self.make_service(StubDumpClient())
        with patch.object(module, "run_manual_retention", side_effect=RuntimeError("restic failed")):
            execution = service.execute_job(self.retention_job())
        self.assertEqual(execution.status, JobStatus.FAILED)
        self.assertEqual(execution.result_summary, {"state": "failed"})
        self.assertEqual(execution.log_lines, ["manual backup retention failed"])


class ManualBackupRetentionArgumentTests(unittest.TestCase):
    """The worker revalidates policy arguments before any Restic run."""

    def test_valid_arguments_pass(self):
        from src.worker_agent.application.services.worker_agent_service import _validated_forget_args

        self.assertEqual(
            _validated_forget_args(["forget", "--keep-last", "2", "--prune"]),
            ["forget", "--keep-last", "2", "--prune"],
        )

    def test_malformed_arguments_are_rejected_before_any_process(self):
        from src.worker_agent.application.services.worker_agent_service import (
            ManualBackupVersionDumpError,
            _validated_forget_args,
        )

        cases = [
            None,
            [],
            "restic forget",
            ["backup", "--keep-last", "2"],
            ["forget", "--keep-last;2"],
            ["forget", "x" * 300],
            ["forget", "--keep-last", 5],
            ["forget"] + ["--keep-X"] * 64,
        ]
        for case in cases:
            with self.subTest(case=case if not isinstance(case, list) else case[:2]):
                with self.assertRaises(ManualBackupVersionDumpError):
                    _validated_forget_args(case)


class ManualBackupDumpEnvironmentTests(unittest.TestCase):
    """The transient rclone configuration is materialized privately and removed."""

    def test_conf_content_materializes_a_private_temp_file(self):
        from src.worker_agent.application.services.worker_agent_service import (
            _manual_rclone_environment,
        )

        prepared, temp_dir = _manual_rclone_environment(
            {
                "RESTIC_REPOSITORY": "rclone:remote:manual",
                "RESTIC_PASSWORD": "pw",
                "RCLONE_CONF_CONTENT": "[local]\ntype = local\n",
            }
        )
        try:
            self.assertTrue(temp_dir and Path(temp_dir).exists())
            self.assertEqual(
                (Path(temp_dir) / "rclone.conf").read_text(encoding="utf-8"),
                "[local]\ntype = local\n",
            )
        finally:
            if temp_dir:
                shutil.rmtree(temp_dir, ignore_errors=True)

    def test_existing_rclone_config_path_is_not_materialized_again(self):
        from src.worker_agent.application.services.worker_agent_service import (
            _manual_rclone_environment,
        )

        prepared, temp_dir = _manual_rclone_environment(
            {"RCLONE_CONFIG": "/run/secrets/rclone.conf", "RCLONE_CONF_CONTENT": "x"}
        )
        try:
            self.assertIsNone(temp_dir)
            self.assertEqual(prepared["RCLONE_CONFIG"], "/run/secrets/rclone.conf")
        finally:
            if temp_dir:
                shutil.rmtree(temp_dir, ignore_errors=True)


@unittest.skipUnless(
    shutil.which("restic") and shutil.which("rclone"),
    "Restic and rclone executables are required",
)
class ManualBackupDownloadResticRoundtripTests(ManualBackupDownloadFixture):
    """Real Restic/rclone: two versions, the older one exact, explicit retention."""

    WAIT_SECONDS = 30.0
    REAL_CONF_CONTENT = "[local]\ntype = local\n"

    def setUp(self):
        self._restic_root = tempfile.TemporaryDirectory(prefix="manual-download-restic-", dir=tempfile.gettempdir())
        self.addCleanup(self._restic_root.cleanup)
        self.repository_dir = Path(self._restic_root.name) / "repo"
        self.derived_base = (Path(self._restic_root.name) / "derived").resolve().as_posix()
        self.derived_repository = None  # resolved by the derived end-to-end test
        self.conf_path = Path(self._restic_root.name) / "worker-rclone.conf"
        self.conf_path.write_text(self.REAL_CONF_CONTENT, encoding="utf-8")
        self.real_profile_id = None
        super().setUp()
        self.restic("init")

    def configure_extra_storage(self):
        self.conf_secret = self.cp.secret_repository.save(
            SecretRecord(
                name="download-rclone-conf",
                scope="storage_profiles",
                secret_type="file",
                ciphertext=self.cp.secret_codec.encrypt(self.REAL_CONF_CONTENT),
            )
        )
        self.real_profile_id = self.cp.create_storage_profile(
            name="download-real-profile",
            backend_type="rclone",
            environment={
                "RESTIC_REPOSITORY": f"rclone:local:{self.repository_dir.resolve().as_posix()}"
            },
            secret_refs={"RESTIC_PASSWORD": self.password_secret.id},
            file_secret_refs={"/run/secrets/rclone.conf": self.conf_secret.id},
        ).id

    def create_extra_targets(self):
        self.real_target = self.targets.create_target(
            "admin1", "admin", name="real-router", worker_id=WORKER_ID,
            storage_profile_id=self.real_profile_id, allowed_usernames=["operator1"],
        )

    def real_environment(self):
        return {
            **{
                key: value
                for key, value in os.environ.items()
                if not key.upper().startswith(("RESTIC_", "RCLONE_"))
            },
            "RESTIC_REPOSITORY": f"rclone:local:{self.repository_dir.resolve().as_posix()}",
            "RESTIC_PASSWORD": PASSWORD_VALUE,
            "RCLONE_CONFIG": str(self.conf_path),
        }

    def restic(self, *args):
        result = subprocess.run(
            ["restic", "--repo", self.real_environment()["RESTIC_REPOSITORY"], *args],
            env=self.real_environment(),
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def derived_restic_environment(self, repository=None):
        """Direct CLI access to the (managed-initialized) derived repository."""
        if repository is None:
            repository = self.derived_repository
        return {
            **{
                key: value for key, value in os.environ.items()
                if not key.upper().startswith(("RESTIC_", "RCLONE_"))
            },
            "RESTIC_REPOSITORY": repository,
            "RESTIC_PASSWORD": PASSWORD_VALUE,
            "RCLONE_CONFIG": str(self.conf_path),
        }

    def derived_restic(self, *args, assert_ok=True):
        result = subprocess.run(
            ["restic", *args], env=self.derived_restic_environment(), capture_output=True, timeout=120,
        )
        if assert_ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def real_snapshot(self, contents):
        from src.worker_agent.infrastructure.adapters.manual_backup_runtime import (
            write_manual_snapshot,
        )

        environment = self.real_environment()
        environment["RCLONE_CONF_CONTENT"] = self.REAL_CONF_CONTENT
        return write_manual_snapshot(contents, environment)

    def start_worker_engine(self):
        """Start a real worker loop with Linux-friendly synchronization.

        The engine is awaited ready (one successful job fetch) before it can
        hand control back to the test; per-job processing is individually
        bounded and failures are recorded on ``self.engine_errors`` so a
        flake names its real cause instead of leaving a download waiting on
        a dead worker. Polling cadence is fixture-only tolerance; no
        production wait or poll is relaxed.
        """
        import traceback

        from src.worker_agent.application.services.worker_agent_service import WorkerAgentService
        from src.worker_agent.infrastructure.api_client.control_plane_client import ControlPlaneClient
        from src.worker_agent.infrastructure.security.credential_store import WorkerCredentialStore
        from src.worker_agent.domain.models import WorkerAgentConfig

        base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        store = WorkerCredentialStore(str(Path(self._restic_root.name) / "credentials.json"))
        store.save(WORKER_ID, WORKER_SECRET, "1")
        client = ControlPlaneClient(base_url, timeout_seconds=60, credential_store=store, worker_id=WORKER_ID)
        config = WorkerAgentConfig(
            control_plane_url=base_url, name="worker-a", host_name="host", worker_id=WORKER_ID
        )
        service = WorkerAgentService(config, client, Mock())
        stop = threading.Event()
        ready = threading.Event()
        self.engine_errors = []
        self.engine_ready = ready
        status_published = self.engine_status_published = threading.Condition()
        reported_ids = self.engine_reported_ids = set()

        def engine():
            # Readiness via a signed, NON-claiming heartbeat: a claiming
            # ``jobs/fetch`` here would silently swallow any pending manual
            # job whose dump is dispatched while the engine starts. Retry
            # tolerance is generous but bounded.
            while not stop.is_set() and not ready.is_set():
                try:
                    client.send_heartbeat(WORKER_ID, "dev", {})
                    ready.set()
                except Exception:
                    self.engine_errors.append(traceback.format_exc())
                    stop.wait(0.1)
            while not stop.is_set():
                try:
                    jobs = client.fetch_jobs(WORKER_ID)
                except Exception:
                    # Transport errors are recorded: a silent gap must stay
                    # diagnosable (a claimed-but-lost job is visible here).
                    self.engine_errors.append(traceback.format_exc())
                    if not stop.wait(0.1):
                        continue
                    break
                for job in jobs:
                    if stop.is_set():
                        break
                    try:
                        execution = service.execute_job(job)
                        client.update_job_status(
                            WORKER_ID,
                            job["id"],
                            execution.status,
                            execution.result_summary,
                            execution.log_lines,
                            lease_token=job.get("lease_token"),
                        )
                        with status_published:
                            reported_ids.add(job["id"])
                            status_published.notify_all()
                    except Exception:
                        # A single job attempt failure is recorded; the loop
                        # keeps serving later jobs so the flake always names
                        # its real cause and never leaves a silent gap.
                        self.engine_errors.append(traceback.format_exc())
                if not jobs:
                    stop.wait(0.05)

        thread = threading.Thread(target=engine, daemon=True)
        thread.start()
        self.addCleanup(lambda: (stop.set(), thread.join(timeout=30)))

    def assert_engine_serving(self, timeout=60.0):
        """Explicitly await the engine's transport readiness before dispatch."""
        if not (self.engine_ready and self.engine_ready.wait(timeout)):
            self.fail(
                "the simulated worker engine never became ready"
                + ("\n".join(self.engine_errors) if getattr(self, "engine_errors", None) else "")
            )
        if self.engine_errors:
            self.fail("simulated worker engine errors:\n" + "\n".join(self.engine_errors))

    def dump_download_diagnostic(self):
        """Static terminal state of every dump job plus engine errors, for
        test failure messages only (never for a response or production log)."""
        parts = []
        if getattr(self, "engine_errors", None):
            parts.append("engine_errors:\n" + "\n".join(self.engine_errors))
        for job in self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND):
            parts.append(
                f"dump job {job.id}: status={JobStatus.normalize(job.status)} "
                f"summary={json.dumps(job.result_summary or {})} "
                f"log_lines={list(job.log_lines or [])}"
            )
        return "\n".join(parts)

    def download_assert(self, expected_status, target, job_id, actor="operator1"):
        """One download GET whose failure message carries the dump diagnosis."""
        status, raw, headers = self.request(
            "GET", DOWNLOAD_PATH_FMT.format(target=target.id, job=job_id),
            actor=actor, timeout=120,
        )
        self.assertEqual(
            status, expected_status,
            f"{raw!r}\n{self.dump_download_diagnostic()}",
        )
        return raw, headers

    def test_two_versions_exact_bytes_with_older_version_download(self):
        snapshot_a = self.real_snapshot(VERSION_A_BYTES)
        snapshot_b = self.real_snapshot(VERSION_B_BYTES)
        self.assertNotEqual(snapshot_a, snapshot_b)
        self.confirm_version(self.real_target, "job-a", "edge-router.cfg", snapshot_a)
        self.confirm_version(self.real_target, "job-b", "edge-router.cfg", snapshot_b)
        self.start_worker_engine()
        self.assert_engine_serving()
        raw, headers = self.download_assert(200, self.real_target, "job-a")
        self.assertEqual(raw, VERSION_A_BYTES)
        self.assertEqual(headers.get("Content-Type"), "application/octet-stream")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        raw, headers = self.download_assert(200, self.real_target, "job-b")
        self.assertEqual(raw, VERSION_B_BYTES)
        dump_jobs = self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND)
        self.assertEqual(len(dump_jobs), 2)
        expected_ids = {job.id for job in dump_jobs}
        # Download bytes can arrive before the separate worker status update.
        with self.engine_status_published:
            reported = self.engine_status_published.wait_for(
                lambda: expected_ids <= self.engine_reported_ids, timeout=self.WAIT_SECONDS,
            )
        if not reported:
            self.fail("dump statuses were not published:\n" + self.dump_download_diagnostic())
        for job in self.jobs_for_command(MANUAL_BACKUP_VERSION_DUMP_COMMAND):
            self.assertEqual(job.result_summary.get("state"), "succeeded")
            blob = json.dumps(job.result_summary or {}) + "".join(job.log_lines or [])
            self.assertNotIn("b64_content", blob)
            self.assertNotIn("version-", blob)

    def test_derived_managed_repository_auto_init_write_confirm_and_download(self):
        """T2/S2 real end-to-end: profile-only rclone file plus Settings base
        and default password resolve a fresh derived repository; the actual
        signed worker auto-initializes it, writes and confirms two versions
        through real Restic, and the authorized download serves the exact
        original bytes via real dump claims."""
        import uuid as uuid_module
        from src.control_plane.application.services.manual_backup_transfer_runtime import (
            build_manual_backup_transfer_runtime,
        )

        settings = self.cp.settings_repository.get() or SettingsRecord()
        # A well-formed rclone base in Settings keeps the drive-letter host
        # path out of the other-scheme rejection, exactly as S1 documents.
        self.cp.settings_repository.save(replace(settings, **{
            "restic_repository_base": f"rclone:local:{self.derived_base}",
            "restic_password_secret_id": self.password_secret.id,
        }))
        # The same trusted resolvers main.build_application wires for S1.
        self.targets.profile_rclone_remote_resolver = main_module._profile_rclone_remote_alias_resolver(self.cp)
        self.targets.settings_provider = self.cp.get_settings
        self.targets.legacy_effective_repository_resolver = main_module._legacy_effective_repository_resolver(self.cp)

        conf_secret = self.cp.secret_repository.save(SecretRecord(
            name="derived-rclone-conf", scope="storage_profiles", secret_type="file",
            ciphertext=self.cp.secret_codec.encrypt(self.REAL_CONF_CONTENT),
        ))
        derived_profile = self.cp.create_storage_profile(
            name="derived-profile", backend_type="rclone", environment={}, secret_refs={},
            file_secret_refs={"/run/secrets/rclone.conf": conf_secret.id},
        )
        derived_target = self.targets.create_target(
            "admin1", "admin", name="derived-router", worker_id=WORKER_ID,
            storage_profile_id=derived_profile.id, allowed_usernames=["operator1"],
        )
        uuid_module.UUID(derived_target.id)  # the generated immutable id drives the namespace
        expected_repository = f"rclone:local:{self.derived_base}/manual-targets/{derived_target.id}"
        self.derived_repository = expected_repository
        identity = self.targets.resolve_storage_identity(derived_target.id)
        self.assertTrue(identity.derived)
        self.assertEqual(identity.repository, expected_repository)

        # Rebind the write/export responder to the fixture's own version store
        # and trusted target service (the app-internal build used its own
        # memory collaborators); the confirmation hook follows.
        self.cp._manual_backup_confirmation_hooked = False
        self.application.manual_backup_transfer_runtime = build_manual_backup_transfer_runtime(
            self.cp, targets=self.targets, versions=self.versions, clock=self.clock,
        )
        self.assertTrue(self.cp._manual_backup_confirmation_hooked)

        payloads = (b"derived-original-\x00\x80\xff-bytes", b"derived-revised-bytes\r\n")
        self.start_worker_engine()
        self.assert_engine_serving()

        def upload(payload):
            status, raw, _ = self.request(
                "POST", SUBMISSION_PATH_FMT.format(target=derived_target.id), payload,
                actor="operator1",
                extra_headers={"Content-Type": "application/octet-stream", METADATA_HEADER: encode_metadata({"filename": "derived.cfg", "note": "derived volume snapshot"})},
            )
            self.assertEqual(status, 202, raw)
            return json.loads(raw)["job_id"]

        def await_snapshot(job_id, timeout=180.0):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if self.engine_errors:
                    self.fail("simulated worker engine errors:\n" + "\n".join(self.engine_errors))
                job = self.download_service.jobs.get(job_id)
                record = self.versions.get_submission(job_id)
                if (
                    job is not None
                    and JobStatus.normalize(job.status) == JobStatus.SUCCEEDED
                    and record is not None and not record.is_pending
                    and isinstance(record.snapshot_id, str) and len(record.snapshot_id) == 64
                ):
                    return record.snapshot_id
                if job is not None and JobStatus.normalize(job.status) == JobStatus.FAILED:
                    self.fail(
                        "manual write job failed: "
                        + json.dumps(job.result_summary or {})
                        + f" log_lines={list(job.log_lines or [])}"
                    )
                time.sleep(0.1)
            self.fail(f"manual write job {job_id} never confirmed")

        job_id_a = upload(payloads[0])
        job_id_b = upload(payloads[1])
        snapshot_a = await_snapshot(job_id_a)
        snapshot_b = await_snapshot(job_id_b)
        self.assertNotEqual(snapshot_a, snapshot_b)

        # Exactly one managed repository under the namespace, and Restic sees
        # a correct-password config there.
        namespace = Path(self.derived_base) / "manual-targets"
        self.assertEqual([entry.name for entry in namespace.iterdir()], [derived_target.id])
        self.assertEqual(self.derived_restic("cat", "config").returncode, 0)
        snapshots = json.loads(self.derived_restic("snapshots", "--json").stdout)
        self.assertCountEqual((snapshot["id"] for snapshot in snapshots), (snapshot_a, snapshot_b))
        for snapshot_id, payload in ((snapshot_a, payloads[0]), (snapshot_b, payloads[1])):
            dumped = subprocess.run(
                ["restic", "dump", snapshot_id, "/manual-export"],
                env=self.derived_restic_environment(), capture_output=True, timeout=120,
            )
            self.assertEqual(dumped.returncode, 0, dumped.stderr)
            self.assertEqual(dumped.stdout, payload)

        # The authorized download serves each version's exact original bytes
        # through the real dump lane and the real worker.
        raw, _ = self.download_assert(200, derived_target, job_id_a)
        self.assertEqual(raw, payloads[0])
        raw, _ = self.download_assert(200, derived_target, job_id_b)
        self.assertEqual(raw, payloads[1])

    def test_retention_only_applies_when_explicitly_dispatched(self):
        payloads = [f"retention-check-{index}".encode("utf-8") for index in range(3)]
        snapshot_ids = [self.real_snapshot(payload) for payload in payloads]
        for index, snapshot_id in enumerate(snapshot_ids):
            self.confirm_version(self.real_target, f"job-{index}", "edge-router.cfg", snapshot_id)
        # Without a configured policy nothing is dispatched and nothing changes.
        status, raw, headers = self.request(
            "POST", RETENTION_PATH_FMT.format(target=self.real_target.id), b"{}", actor="admin1"
        )
        self.assertEqual(status, 400, raw)
        self.assertEqual(self.jobs_for_command(MANUAL_BACKUP_VERSION_RETENTION_COMMAND), [])
        self.assertEqual(len(json.loads(self.restic("snapshots", "--json"))), 3)
        policy = self.cp.create_retention_policy("keep-newest", keep_last=1, prune=False)
        self.targets.update_target(
            "admin1", "admin", self.real_target.id, retention_policy_id=policy.id
        )
        status, raw, headers = self.request(
            "POST", RETENTION_PATH_FMT.format(target=self.real_target.id), b"{}", actor="admin1"
        )
        self.assertEqual(status, 202, raw)
        job_id = json.loads(raw)["job_id"]
        self.start_worker_engine()
        self.assert_engine_serving()
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if self.engine_errors:
                self.fail("simulated worker engine errors:\n" + "\n".join(self.engine_errors))
            job = self.download_service.jobs.get(job_id)
            if job is not None and JobStatus.normalize(job.status) in (JobStatus.SUCCEEDED, JobStatus.FAILED):
                break
            time.sleep(0.1)
        job = self.download_service.jobs.get(job_id)
        self.assertEqual(JobStatus.normalize(job.status), JobStatus.SUCCEEDED, job.result_summary)
        remaining = json.loads(self.restic("snapshots", "--json"))
        self.assertEqual([snapshot["id"] for snapshot in remaining], [snapshot_ids[-1]])
        # Version metadata is durable: all three confirmations remain listed.
        history = self.download_service.list_versions("operator1", "operator", self.real_target.id)
        self.assertEqual(len(history), 3)
        # The forgotten snapshot fails closed; the surviving one is exact.
        raw, headers = self.download_assert(503, self.real_target, "job-0")
        self.assertEqual(json.loads(raw)["error"], "manual backup version download failed")
        raw, headers = self.download_assert(200, self.real_target, "job-2")
        self.assertEqual(raw, payloads[-1])
        if self.engine_errors:
            self.fail("simulated worker engine errors:\n" + "\n".join(self.engine_errors))


if __name__ == "__main__":
    unittest.main()
