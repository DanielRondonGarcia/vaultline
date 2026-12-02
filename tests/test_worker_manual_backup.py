"""Worker execution contract for the manual backup write command (T10, S2/S4/S6).

The worker handles ``manual_backup.write`` early in ``execute_job``: it fetches
the staged export bytes and the transient per-lease runtime environment through
the signed worker export transport (the bounded canonical
``X-Manual-Backup-Environment`` header next to the byte body), writes one
Restic snapshot with that exact environment and reports a static terminal
result. The durable job payload, the export bytes, the resolved credentials,
Restic stderr and diagnostics never enter the job results, the payloads or the
worker logs, failures are single attempts and never retried, and no snapshot is
confirmed unless Restic returns an exact full snapshot ID.
"""

import base64
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import urlsplit

from src.control_plane.domain.models import JobStatus
from src.security import hmac_protocol
from src.worker_agent.application.services.worker_agent_service import WorkerAgentService
from src.worker_agent.domain.models import WorkerAgentConfig
from src.worker_agent.infrastructure.adapters import manual_backup_runtime
from src.worker_agent.infrastructure.api_client.control_plane_client import (
    ControlPlaneClient,
    ControlPlaneHTTPError,
    ManualExportEnvironmentError,
    MANUAL_BACKUP_ENVIRONMENT_HEADER,
    MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES,
)

WORKER_LOGGER = "src.worker_agent.application.services.worker_agent_service"
WORKER_ID = "worker-a"
JOB_ID = "manual-job-1"
LEASE_TOKEN = "lease-token-1"
SNAPSHOT_ID = "a" * 64
PASSWORD = "manual-worker-secret-password"
CONF_CONTENT = "[remote]\ntype = local\n"
REPOSITORY = "rclone:remote:manual-backups"
EXPORT_MARKER = "manual-export-\x00\x80\xffmarker\r\n"

MANUAL_BACKUP_INIT_REPOSITORY_KEY = "MANUAL_BACKUP_INIT_REPOSITORY"
MANUAL_BACKUP_INIT_REPOSITORY_VALUE = "1"
MANAGED_REPOSITORY = f"rclone:local:base/manual-targets/{'c' * 8}-9b3c-4d6e-8f70-a1b2c3d4e5f6"

ENVIRONMENT = {
    "RESTIC_REPOSITORY": REPOSITORY,
    "RESTIC_PASSWORD": PASSWORD,
    "RCLONE_CONF_CONTENT": CONF_CONTENT,
}


def encode_environment_header(environment=None):
    payload = dict(ENVIRONMENT) if environment is None else environment
    return base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")


def manual_job(**overrides):
    job = {
        "id": JOB_ID,
        "command": "manual_backup.write",
        "lease_token": LEASE_TOKEN,
        "status": JobStatus.IN_PROGRESS,
        "payload": {},
    }
    job.update(overrides)
    return job


class StubExportClient:
    """Stands in for ``ControlPlaneClient`` at the export transport only."""

    is_job_cancelled = None

    def __init__(self, contents=EXPORT_MARKER.encode(), environment=ENVIRONMENT, error=None):
        self.contents = contents
        self.environment = environment
        self.error = error
        self.calls = []

    def fetch_manual_backup_export(self, worker_id, job_id, lease_token):
        self.calls.append((worker_id, job_id, lease_token))
        if self.error is not None:
            raise self.error
        return self.contents, self.environment


def make_service(client=None):
    config = WorkerAgentConfig(
        control_plane_url="http://control-plane",
        name="worker-a",
        host_name="host",
        worker_id=WORKER_ID,
    )
    runtime = Mock()
    service = WorkerAgentService(config, client if client is not None else StubExportClient(), runtime)
    return service


class ManualBackupWriteJobTests(unittest.TestCase):
    def test_success_reports_static_summary_and_log_only(self):
        client = StubExportClient()
        service = make_service(client)
        with patch(
            "src.worker_agent.application.services.worker_agent_service.write_manual_snapshot",
            return_value=SNAPSHOT_ID,
        ) as write, self.assertLogs(WORKER_LOGGER, level="DEBUG") as logs:
            execution = service.execute_job(manual_job())

        write.assert_called_once_with(EXPORT_MARKER.encode(), ENVIRONMENT, initialize_repository=False)
        self.assertEqual(client.calls, [(WORKER_ID, JOB_ID, LEASE_TOKEN)])
        self.assertEqual(execution.status, JobStatus.SUCCEEDED)
        self.assertEqual(
            execution.result_summary,
            {"snapshot_id": SNAPSHOT_ID, "state": "succeeded"},
        )
        self.assertEqual(execution.log_lines, ["manual backup snapshot written"])
        joined = "\n".join(record.getMessage() for record in logs.records)
        for marker in (PASSWORD, CONF_CONTENT, REPOSITORY, "manual-export"):
            self.assertNotIn(marker, joined)

    def test_missing_environment_header_is_the_missing_staged_data_failure(self):
        client = StubExportClient(environment=None, error=ManualExportEnvironmentError(
            "the manual backup environment header is missing or invalid"
        ))
        service = make_service(client)
        with patch(
            "src.worker_agent.application.services.worker_agent_service.write_manual_snapshot"
        ) as write, self.assertLogs(WORKER_LOGGER, level="DEBUG") as logs:
            execution = service.execute_job(manual_job())

        self.assertEqual(client.calls, [(WORKER_ID, JOB_ID, LEASE_TOKEN)])
        write.assert_not_called()
        self.assertEqual(execution.status, JobStatus.FAILED)
        self.assertEqual(execution.result_summary, {"state": "failed"})
        self.assertEqual(execution.log_lines, ["manual backup export unavailable"])
        joined = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn(EXPORT_MARKER, joined)

    def test_missing_staged_export_fails_closed_in_single_attempt(self):
        error = ControlPlaneHTTPError(
            "POST",
            f"/api/v1/workers/{WORKER_ID}/manual-backup-submissions/{JOB_ID}/export",
            404,
            "manual backup export not available",
        )
        client = StubExportClient(error=error)
        service = make_service(client)
        with patch(
            "src.worker_agent.application.services.worker_agent_service.write_manual_snapshot"
        ) as write, self.assertLogs(WORKER_LOGGER, level="DEBUG") as logs:
            execution = service.execute_job(manual_job())

        self.assertEqual(client.calls, [(WORKER_ID, JOB_ID, LEASE_TOKEN)])
        write.assert_not_called()
        self.assertEqual(execution.status, JobStatus.FAILED)
        self.assertEqual(execution.result_summary, {"state": "failed"})
        self.assertEqual(execution.log_lines, ["manual backup export unavailable"])
        joined = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn("manual backup export not available", joined)
        self.assertNotIn(EXPORT_MARKER, joined)

    def test_transport_connectivity_failure_fails_closed(self):
        client = StubExportClient(error=ConnectionError("refused"))
        service = make_service(client)
        execution = service.execute_job(manual_job())

        self.assertEqual(execution.status, JobStatus.FAILED)
        self.assertEqual(execution.result_summary, {"state": "failed"})
        self.assertEqual(execution.log_lines, ["manual backup export unavailable"])
        self.assertEqual(client.calls, [(WORKER_ID, JOB_ID, LEASE_TOKEN)])

    def test_runtime_failures_report_generic_static_failure_only(self):
        messages = (
            manual_backup_runtime.ManualBackupError("Manual backup did not confirm a snapshot."),
            subprocess.TimeoutExpired(["restic"], 1),
            RuntimeError("restic: password does not match"),
        )
        for failure in messages:
            with self.subTest(failure=type(failure).__name__):
                client = StubExportClient()
                service = make_service(client)
                with patch(
                    "src.worker_agent.application.services.worker_agent_service.write_manual_snapshot",
                    side_effect=failure,
                ) as write, self.assertLogs(WORKER_LOGGER, level="DEBUG") as logs:
                    execution = service.execute_job(manual_job())

                self.assertEqual(client.calls, [(WORKER_ID, JOB_ID, LEASE_TOKEN)])
                write.assert_called_once_with(EXPORT_MARKER.encode(), ENVIRONMENT, initialize_repository=False)
                self.assertEqual(execution.status, JobStatus.FAILED)
                self.assertEqual(execution.result_summary, {"state": "failed"})
                self.assertEqual(execution.log_lines, ["manual backup snapshot write failed"])
                joined = "\n".join(record.getMessage() for record in logs.records)
                for marker in (PASSWORD, CONF_CONTENT, REPOSITORY, EXPORT_MARKER, "restic: password does not match"):
                    self.assertNotIn(marker, joined)

    def test_worker_logs_and_results_never_expose_secrets_or_export_bytes(self):
        client = StubExportClient()
        service = make_service(client)
        with patch(
            "src.worker_agent.application.services.worker_agent_service.write_manual_snapshot",
            return_value=SNAPSHOT_ID,
        ), self.assertLogs(WORKER_LOGGER, level="DEBUG") as logs:
            execution = service.execute_job(manual_job())

        joined = "\n".join(record.getMessage() for record in logs.records)
        for marker in (PASSWORD, CONF_CONTENT, EXPORT_MARKER, "password", "RCLONE"):
            self.assertNotIn(marker, joined)
        blob = json.dumps(execution.result_summary, default=str) + "\n".join(execution.log_lines)
        for marker in (PASSWORD, CONF_CONTENT, EXPORT_MARKER):
            self.assertNotIn(marker, blob)
        # The durable manual job in this contract stays payload-free.
        self.assertEqual(manual_job()["payload"], {})


class ManualEnvironmentHeaderDecodingTests(unittest.TestCase):
    def _decode(self, raw):
        from src.worker_agent.infrastructure.api_client import control_plane_client

        return control_plane_client._decode_manual_environment_header(raw)

    def test_accepts_canonical_bounded_header_with_exactly_the_allowed_keys(self):
        decoded = self._decode(encode_environment_header())
        self.assertEqual(decoded, ENVIRONMENT)
        minimal = self._decode(
            encode_environment_header(
                {"RESTIC_REPOSITORY": REPOSITORY, "RESTIC_PASSWORD": PASSWORD}
            )
        )
        self.assertEqual(set(minimal), {"RESTIC_REPOSITORY", "RESTIC_PASSWORD"})

    def test_rejects_missing_oversized_noncanonical_or_malformed_headers(self):
        oversized = "x" * (MANUAL_BACKUP_ENVIRONMENT_HEADER_BOUND_BYTES + 1)
        non_canonical = base64.urlsafe_b64encode(b"not canonical json!").decode("ascii") + "=="
        for raw in (None, "", oversized, non_canonical, 12345, b"\xff"):
            with self.subTest(raw=type(raw).__name__ if not isinstance(raw, str) else raw[:16]):
                with self.assertRaises(RuntimeError):
                    self._decode(raw)

    def test_rejects_extra_unknown_or_invalid_keys_and_values(self):
        for environment in (
            {"RESTIC_REPOSITORY": REPOSITORY, "RESTIC_PASSWORD": PASSWORD, "PATH": "leak"},
            {"RESTIC_REPOSITORY": REPOSITORY},
            {"RESTIC_PASSWORD": PASSWORD},
            {"RESTIC_REPOSITORY": "/local/repo", "RESTIC_PASSWORD": PASSWORD},
            {"RESTIC_REPOSITORY": REPOSITORY, "RESTIC_PASSWORD": ""},
            {"RESTIC_REPOSITORY": REPOSITORY, "RESTIC_PASSWORD": 7},
        ):
            with self.subTest(environment=sorted(environment)):
                with self.assertRaises(RuntimeError) as failure:
                    self._decode(encode_environment_header(environment))
                self.assertIn("missing or invalid", str(failure.exception))

    def test_accepts_only_the_fixed_strict_init_marker_value(self):
        decoded = self._decode(
            encode_environment_header({**ENVIRONMENT, MANUAL_BACKUP_INIT_REPOSITORY_KEY: MANUAL_BACKUP_INIT_REPOSITORY_VALUE})
        )
        self.assertEqual(decoded[MANUAL_BACKUP_INIT_REPOSITORY_KEY], MANUAL_BACKUP_INIT_REPOSITORY_VALUE)

    def test_rejects_every_init_marker_value_other_than_the_fixed_one(self):
        for value in ("0", "true", " True", "1 ", " 1", "01", "", "yes"):
            with self.subTest(value=value):
                with self.assertRaises(RuntimeError):
                    self._decode(
                        encode_environment_header({**ENVIRONMENT, MANUAL_BACKUP_INIT_REPOSITORY_KEY: value})
                    )


class ControlPlaneClientManualExportTransportTests(unittest.TestCase):
    def _client(self):
        store = SimpleNamespace(load=lambda: SimpleNamespace(version="3", secret="worker-secret-32-characters!!"))
        return ControlPlaneClient("http://cp.example", credential_store=store, worker_id=WORKER_ID)

    def test_fetch_signs_exact_raw_body_and_returns_bytes_with_decoded_environment(self):
        captured = {}

        class FakeResponse:
            headers = {MANUAL_BACKUP_ENVIRONMENT_HEADER: encode_environment_header()}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b"binary-bytes-\x00\xff"

        def fake_urlopen(request, timeout=None, context=None):
            captured["path"] = urlsplit(request.full_url).path
            captured["body"] = request.data
            captured["headers"] = {
                key.lower(): value for key, value in request.header_items()
            }
            return FakeResponse()

        client = self._client()
        with patch(
            "src.worker_agent.infrastructure.api_client.control_plane_client.request.urlopen",
            fake_urlopen,
        ):
            contents, environment = client.fetch_manual_backup_export(WORKER_ID, JOB_ID, LEASE_TOKEN)

        self.assertEqual(contents, b"binary-bytes-\x00\xff")
        self.assertEqual(environment, ENVIRONMENT)
        self.assertEqual(
            captured["path"],
            f"/api/v1/workers/{WORKER_ID}/manual-backup-submissions/{JOB_ID}/export",
        )
        self.assertEqual(json.loads(captured["body"]), {"lease_token": LEASE_TOKEN})
        expected = hmac_protocol.sign_request(
            hmac_protocol.digest_secret("worker-secret-32-characters!!"),
            "POST",
            captured["path"],
            captured["body"],
            captured["headers"]["x-worker-timestamp"],
            captured["headers"]["x-worker-nonce"],
            WORKER_ID,
            "3",
        )
        self.assertEqual(captured["headers"]["x-worker-signature"], expected)

    def test_fetch_fails_closed_when_the_environment_header_is_missing(self):
        class FakeResponse:
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b"binary-bytes"

        def fake_urlopen(request, timeout=None, context=None):
            return FakeResponse()

        client = self._client()
        with patch(
            "src.worker_agent.infrastructure.api_client.control_plane_client.request.urlopen",
            fake_urlopen,
        ):
            with self.assertRaises(ManualExportEnvironmentError):
                client.fetch_manual_backup_export(WORKER_ID, JOB_ID, LEASE_TOKEN)

    def test_fetch_maps_rejections_to_the_bounded_transport_error(self):
        client = self._client()

        def fake_urlopen(request, timeout=None, context=None):
            raise HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b'{"error": "manual backup export not available"}'))

        with patch(
            "src.worker_agent.infrastructure.api_client.control_plane_client.request.urlopen",
            fake_urlopen,
        ):
            with self.assertRaises(ControlPlaneHTTPError) as failure:
                client.fetch_manual_backup_export(WORKER_ID, JOB_ID, LEASE_TOKEN)
        self.assertEqual(failure.exception.status, 404)


@unittest.skipUnless(shutil.which("restic") and shutil.which("rclone"), "Restic and rclone are required")
class ManualBackupWorkerResticTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="vaultline-worker-manual-")
        self.addCleanup(directory.cleanup)
        repository = (Path(directory.name) / "repo").resolve().as_posix()
        conf_path = Path(directory.name) / "rclone.conf"
        conf_content = "[local]\ntype = local\n"
        conf_path.write_text(conf_content, encoding="utf-8")
        self.environment = {key: value for key, value in os.environ.items() if not key.upper().startswith(("RESTIC_", "RCLONE_"))}
        self.environment.update(
            RESTIC_REPOSITORY=f"rclone:local:{repository}",
            RESTIC_PASSWORD=PASSWORD,
            RCLONE_CONFIG=str(conf_path),
            RCLONE_CONF_CONTENT=conf_content,
        )

    def restic(self, *arguments):
        result = subprocess.run(["restic", *arguments], env=self.environment, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def _job(self, environment):
        return manual_job(payload={})

    def _client(self, environment):
        return StubExportClient(environment=environment)

    def test_worker_writes_real_snapshot_and_returns_the_confirmed_id(self):
        self.restic("init")
        client = self._client(self.environment)
        service = make_service(client)
        with self.assertLogs(WORKER_LOGGER, level="DEBUG") as logs:
            execution = service.execute_job(self._job(self.environment))

        self.assertEqual(execution.status, JobStatus.SUCCEEDED)
        confirmed = json.loads(self.restic("snapshots", "--json"))
        self.assertEqual([snapshot["id"] for snapshot in confirmed], [execution.result_summary["snapshot_id"]])
        self.assertEqual(execution.result_summary.get("state"), "succeeded")
        self.assertEqual(execution.log_lines, ["manual backup snapshot written"])
        joined = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn(PASSWORD, joined)
        self.assertNotIn(EXPORT_MARKER, joined)
        self.assertEqual(
            self.restic("dump", execution.result_summary["snapshot_id"], "/manual-export"),
            EXPORT_MARKER.encode(),
        )

    def test_worker_reports_generic_failure_for_a_failing_repository(self):
        self.restic("init")
        broken = {**self.environment, "RESTIC_PASSWORD": "wrong-password"}
        client = self._client(broken)
        service = make_service(client)
        with self.assertLogs(WORKER_LOGGER, level="DEBUG") as logs:
            execution = service.execute_job(self._job(broken))

        self.assertEqual(execution.status, JobStatus.FAILED)
        self.assertEqual(execution.result_summary, {"state": "failed"})
        self.assertEqual(execution.log_lines, ["manual backup snapshot write failed"])
        self.assertEqual(json.loads(self.restic("snapshots", "--json")), [])
        joined = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn(PASSWORD, joined)
        self.assertNotIn(EXPORT_MARKER, joined)


@unittest.skipUnless(shutil.which("restic") and shutil.which("rclone"), "Restic and rclone are required")
class ManualBackupWorkerManagedInitTests(unittest.TestCase):
    """Real derived managed repository: the worker service auto-initializes it
    through the marker opt-in and confirms exactly one snapshot."""

    TARGET_ID = "c58f1e2a-9b3c-4d6e-8f70-a1b2c3d4e5f6"

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="vaultline-worker-managed-init-")
        self.addCleanup(directory.cleanup)
        self.base = (Path(directory.name) / "base").resolve().as_posix()
        conf_path = Path(directory.name) / "worker-rclone.conf"
        self.conf_content = "[local]\ntype = local\n"
        conf_path.write_text(self.conf_content, encoding="utf-8")
        self.environment = {
            key: value for key, value in os.environ.items() if not key.upper().startswith(("RESTIC_", "RCLONE_"))
        }
        self.environment.update(
            RESTIC_REPOSITORY=f"rclone:local:{self.base}/manual-targets/{self.TARGET_ID}",
            RESTIC_PASSWORD=PASSWORD,
            RCLONE_CONFIG=str(conf_path),
            RCLONE_CONF_CONTENT=self.conf_content,
        )
        self.environment[MANUAL_BACKUP_INIT_REPOSITORY_KEY] = MANUAL_BACKUP_INIT_REPOSITORY_VALUE

    def test_worker_auto_initializes_the_managed_repository_and_confirms_one_snapshot(self):
        client = StubExportClient(environment=self.environment)
        service = make_service(client)
        with self.assertLogs(WORKER_LOGGER, level="DEBUG") as logs:
            execution = service.execute_job(manual_job())

        self.assertEqual(execution.status, JobStatus.SUCCEEDED)
        snapshots = json.loads(subprocess.run(
            ["restic", "snapshots", "--json"], env=self.environment, capture_output=True, timeout=60,
        ).stdout)
        self.assertEqual([snapshot["id"] for snapshot in snapshots], [execution.result_summary["snapshot_id"]])
        self.assertEqual(
            subprocess.run(
                ["restic", "dump", execution.result_summary["snapshot_id"], "/manual-export"],
                env=self.environment, capture_output=True, timeout=60,
            ).stdout,
            EXPORT_MARKER.encode(),
        )
        # The write remains leak-free even though the environment carried the marker.
        joined = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn(PASSWORD, joined)
        self.assertNotIn(EXPORT_MARKER, joined)


class ManualInitMarkerContractTests(unittest.TestCase):
    """The strict marker is one shared contract across both boundaries."""

    def test_the_marker_matches_the_control_plane_write_responder(self):
        from src.control_plane.application.services import manual_backup_transfer_runtime as transfer_runtime

        self.assertEqual(
            transfer_runtime.MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY,
            MANUAL_BACKUP_INIT_REPOSITORY_KEY,
        )
        self.assertEqual(
            transfer_runtime.MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE,
            MANUAL_BACKUP_INIT_REPOSITORY_VALUE,
        )

    def test_the_worker_client_exports_the_same_marker_contract(self):
        from src.worker_agent.infrastructure.api_client import control_plane_client

        self.assertEqual(
            control_plane_client.MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_KEY,
            MANUAL_BACKUP_INIT_REPOSITORY_KEY,
        )
        self.assertEqual(
            control_plane_client.MANUAL_BACKUP_INIT_REPOSITORY_ENVIRONMENT_VALUE,
            MANUAL_BACKUP_INIT_REPOSITORY_VALUE,
        )


class ManualWriteOptInArgumentTests(unittest.TestCase):
    """The service opts in to managed init only through the strict marker."""

    DERIVED_ENVIRONMENT = {
        "RESTIC_REPOSITORY": MANAGED_REPOSITORY,
        "RESTIC_PASSWORD": PASSWORD,
        "RCLONE_CONF_CONTENT": CONF_CONTENT,
        MANUAL_BACKUP_INIT_REPOSITORY_KEY: MANUAL_BACKUP_INIT_REPOSITORY_VALUE,
    }

    def test_the_opt_in_argument_follows_the_exact_marker_value(self):
        client = StubExportClient(contents=b"derived-output", environment=self.DERIVED_ENVIRONMENT)
        service = make_service(client)
        with patch(
            "src.worker_agent.application.services.worker_agent_service.write_manual_snapshot",
            return_value=SNAPSHOT_ID,
        ) as write:
            execution = service.execute_job(manual_job())

        self.assertEqual(execution.status, JobStatus.SUCCEEDED)
        write.assert_called_once()
        passed_environment = write.call_args.args[1]
        self.assertTrue(write.call_args.kwargs["initialize_repository"])
        # The marker is consumed by the service: it never reaches the write
        # adapter's environment and therefore never a Restic child env.
        self.assertNotIn(MANUAL_BACKUP_INIT_REPOSITORY_KEY, passed_environment)
        self.assertEqual(len(passed_environment), 3)

    def test_unmarked_environments_never_opt_in(self):
        client = StubExportClient()
        service = make_service(client)
        with patch(
            "src.worker_agent.application.services.worker_agent_service.write_manual_snapshot",
            return_value=SNAPSHOT_ID,
        ) as write:
            service.execute_job(manual_job())

        write.assert_called_once_with(EXPORT_MARKER.encode(), ENVIRONMENT, initialize_repository=False)

    def test_a_wrong_marker_value_from_the_wire_never_opts_in(self):
        # The transport decoder rejects this value, but even a bypassed stub
        # must never translate a non-fixed marker into the opt-in argument.
        environment = {**ENVIRONMENT, MANUAL_BACKUP_INIT_REPOSITORY_KEY: "0"}
        client = StubExportClient(environment=environment)
        service = make_service(client)
        with patch(
            "src.worker_agent.application.services.worker_agent_service.write_manual_snapshot",
            return_value=SNAPSHOT_ID,
        ) as write:
            service.execute_job(manual_job())

        write.assert_called_once_with(EXPORT_MARKER.encode(), environment, initialize_repository=False)


if __name__ == "__main__":
    unittest.main()
