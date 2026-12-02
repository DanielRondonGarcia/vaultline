import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from src.worker_agent.infrastructure.adapters import manual_backup_runtime as runtime


class ManualBackupRuntimeTests(unittest.TestCase):
    environment = {"RESTIC_REPOSITORY": "rclone:remote:target", "RESTIC_PASSWORD": "test"}

    def test_sends_export_only_via_stdin_and_returns_confirmed_full_id(self):
        contents = b"config-secret\x00\xff\r\n"
        snapshot_id = "a" * 64
        summary = json.dumps({"message_type": "summary", "snapshot_id": snapshot_id}).encode()
        with patch.object(runtime.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, summary)) as run:
            result = runtime.write_manual_snapshot(contents, self.environment)

        self.assertEqual(result, snapshot_id)
        run.assert_called_once()
        args, options = run.call_args
        self.assertEqual(args[0][1:], ["backup", "--json", "--stdin", "--stdin-filename", "manual-export"])
        self.assertEqual(options["input"], contents)
        self.assertTrue(all("config-secret" not in arg for arg in args[0]))
        self.assertNotIn("config-secret", repr(options["env"]))
        self.assertEqual(options["stderr"], subprocess.DEVNULL)
        self.assertGreater(options["timeout"], 0)

    def test_rejects_unbounded_input_and_implicit_or_non_rclone_repositories(self):
        for contents, environment, error in (
            (b"x" * (runtime.MAX_MANUAL_BACKUP_BYTES + 1), self.environment, "Manual export exceeds the size limit."),
            (b"export", {}, "Manual backups require an explicit rclone repository."),
            (b"export", {"RESTIC_REPOSITORY": "C:/repo"}, "Manual backups require an explicit rclone repository."),
        ):
            with self.subTest(error=error, environment=environment), patch.object(runtime.subprocess, "run") as run:
                with self.assertRaises(runtime.ManualBackupError) as failure:
                    runtime.write_manual_snapshot(contents, environment)
                self.assertEqual(str(failure.exception), error)
                run.assert_not_called()

    def test_never_confirms_a_failed_or_unconfirmed_command_or_echoes_diagnostics(self):
        valid = b'{"message_type":"summary","snapshot_id":"' + b"a" * 64 + b'"}\n'
        invalid = b'{"message_type":"summary","snapshot_id":"aabbccdd"}\n'
        error = "Manual backup did not confirm a snapshot."
        for result in (
            subprocess.CompletedProcess([], 3, valid, b"private export data"),
            subprocess.CompletedProcess([], 0, b"private export data"),
            subprocess.CompletedProcess([], 0, invalid),
            subprocess.TimeoutExpired(["restic"], 1, output=b"private export data"),
            OSError("private repository information"),
        ):
            with self.subTest(result_type=type(result)), patch.object(runtime.subprocess, "run") as run:
                if isinstance(result, Exception):
                    run.side_effect = result
                else:
                    run.return_value = result
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    with self.assertRaises(runtime.ManualBackupError) as failure:
                        runtime.write_manual_snapshot(b"private export data", self.environment)
                self.assertEqual(str(failure.exception), error)
                self.assertIsNone(failure.exception.__context__)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), "")


@unittest.skipUnless(shutil.which("restic") and shutil.which("rclone"), "Restic and rclone are required")
class ManualBackupResticTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="vaultline-manual-backup-")
        self.addCleanup(directory.cleanup)
        repository = (Path(directory.name) / "repo").resolve().as_posix()
        self.environment = {k: v for k, v in os.environ.items() if not k.upper().startswith(("RESTIC_", "RCLONE_"))}
        self.environment.update(RESTIC_REPOSITORY=f"rclone::local:{repository}", RESTIC_PASSWORD="manual-test-password")
        self.restic("init")

    def restic(self, *arguments):
        result = subprocess.run(["restic", *arguments], env=self.environment, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_two_exports_make_distinct_snapshots_and_preserve_older_bytes(self):
        original = b"\x00\x80\xffrouter-config\r\n"
        revised = b"different router config\n"
        old_id = runtime.write_manual_snapshot(original, self.environment)
        new_id = runtime.write_manual_snapshot(revised, self.environment)
        self.assertNotEqual(old_id, new_id)
        snapshots = json.loads(self.restic("snapshots", "--json"))
        self.assertCountEqual([snapshot["id"] for snapshot in snapshots], [old_id, new_id])
        self.assertEqual(self.restic("dump", old_id, "/manual-export"), original)
        self.assertEqual(self.restic("dump", new_id, "/manual-export"), revised)

    def test_repository_failure_creates_no_available_version(self):
        with self.assertRaisesRegex(runtime.ManualBackupError, r"^Manual backup did not confirm a snapshot\.$"):
            runtime.write_manual_snapshot(b"unpublished configuration", {**self.environment, "RESTIC_PASSWORD": "wrong"})
        self.assertEqual(json.loads(self.restic("snapshots", "--json")), [])
