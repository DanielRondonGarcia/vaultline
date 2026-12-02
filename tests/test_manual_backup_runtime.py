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
from subprocess import TimeoutExpired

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
        # "aabbccdd0" is a genuinely malformed summary ID (neither full nor a
        # 8-hex short ID), so it fails closed without any resolution lookup.
        valid = b'{"message_type":"summary","snapshot_id":"' + b"a" * 64 + b'"}\n'
        invalid = b'{"message_type":"summary","snapshot_id":"aabbccdd0"}\n'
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


MANAGED_TARGET_ID = "c58f1e2a-9b3c-4d6e-8f70-a1b2c3d4e5f6"


def _summary(snapshot_id):
    return subprocess.CompletedProcess(
        [], 0, json.dumps({"message_type": "summary", "snapshot_id": snapshot_id}).encode()
    )


class SnapshotSummaryResolutionTests(unittest.TestCase):
    """Restic 0.14 backups exit 0 but summarize an 8-hex short ID: the worker
    resolves that exact prefix with one bounded snapshots lookup and only an
    exact single matching full 64-hex record confirms. Full IDs never do the
    extra lookup and every failure stays a generic silent close."""

    environment = {"RESTIC_REPOSITORY": "rclone:remote:target", "RESTIC_PASSWORD": "p"}

    def test_an_eight_hex_summary_resolves_the_exact_prefix_with_one_bounded_lookup(self):
        short = "e91fc66c"
        full = short + "aa22bb33cc44" * 4 + "a1b2c3d4"
        with patch.object(
            runtime.subprocess,
            "run",
            side_effect=[_summary(short), subprocess.CompletedProcess([], 0, json.dumps([{"id": full}]).encode())],
        ) as run:
            result = runtime.write_manual_snapshot(b"data", self.environment)

        self.assertEqual(result, full)
        calls = run.call_args_list
        self.assertEqual([args[0][1] for args, _ in calls], ["backup", "snapshots"])
        self.assertEqual(calls[1][0][0][-3:], ["snapshots", "--json", short])
        for args, options in calls:
            self.assertGreater(options["timeout"], 0)
            self.assertEqual(options["stderr"], subprocess.DEVNULL)
        # The write child and the resolver share one prepared environment.
        self.assertEqual(calls[1][1]["env"], calls[0][1]["env"])

    def test_a_full_hex_summary_confirms_directly_and_never_runs_an_extra_lookup(self):
        with patch.object(runtime.subprocess, "run", side_effect=[_summary("a" * 64)]) as run:
            result = runtime.write_manual_snapshot(b"data", self.environment)
        self.assertEqual(result, "a" * 64)
        self.assertEqual([args[0][1] for args, _ in run.call_args_list], ["backup"])

    def test_summary_ids_of_any_other_length_or_case_stay_rejected_without_lookup(self):
        for snapshot_id in ("a" * 4, "a" * 9, "a" * 10, "A1B2C3D4", "a" * 64 + "ff", "", "not-hex0"):
            with self.subTest(snapshot_id=snapshot_id[:12]), patch.object(runtime.subprocess, "run", side_effect=[_summary(snapshot_id)]) as run:
                with self.assertRaisesRegex(runtime.ManualBackupError, r"^Manual backup did not confirm a snapshot\.$"):
                    runtime.write_manual_snapshot(b"data", self.environment)
                self.assertEqual([args[0][1] for args, _ in run.call_args_list], ["backup"])

    def test_failed_or_unresolvable_lookups_fail_closed_generically_and_silently(self):
        short = "e91fc66c"
        wrong_match = "aa" + short[2:]
        for second in (
            subprocess.CompletedProcess([], 1, b"[]"),
            subprocess.CompletedProcess([], 0, b"[]"),
            subprocess.CompletedProcess([], 0, json.dumps([{"id": "a" * 64}, {"id": "b" * 64}]).encode()),
            subprocess.CompletedProcess([], 0, json.dumps([{"id": wrong_match + "0" * 24}]).encode()),
            subprocess.CompletedProcess([], 0, json.dumps([{"id": short}]).encode()),
            subprocess.CompletedProcess([], 0, b"not-json"),
            subprocess.CompletedProcess([], 0, b""),
            TimeoutExpired("restic", 1),
            OSError("private repository info"),
        ):
            with self.subTest(second=type(second).__name__), patch.object(runtime.subprocess, "run", side_effect=[_summary(short), second]) as run:
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    with self.assertRaisesRegex(runtime.ManualBackupError, r"^Manual backup did not confirm a snapshot\.$"):
                        runtime.write_manual_snapshot(b"data", self.environment)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), "")
                self.assertEqual([args[0][1] for args, _ in run.call_args_list], ["backup", "snapshots"])


MANAGED_REPOSITORY = f"rclone:TeamRemote:/srv/Backups/base/manual-targets/{MANAGED_TARGET_ID}"


class ManagedRepositoryScopeTests(unittest.TestCase):
    """T2: the managed-init opt-in is refused outside the exact Vaultline
    derived namespace ``manual-targets/<generated-UUID>`` and never runs any
    Restic process for it."""

    environment = {"RESTIC_REPOSITORY": "rclone:remote:target", "RESTIC_PASSWORD": "p"}

    def test_opt_in_refuses_every_repository_outside_the_derived_namespace(self):
        uuid = MANAGED_TARGET_ID
        for repository in (
            "rclone:remote:target",
            "rclone:remote:manual-targets/",
            "rclone:remote:manual-targets",
            f"rclone:remote:manual-targets/{uuid}/nested",
            f"rclone:remote:targets/{uuid}",
            f"rclone:remote:manual-targets/{uuid.upper()}",
            f"rclone:remote:manual-targets/{uuid[:-1]}",
            f"rclone:remote:base:manual-targets/{uuid}",
            "rclone:remote:base/manual-targets/not-a-real-uuid",
            "rclone:manual-targets/x",
        ):
            with self.subTest(repository=repository[:48]), patch.object(runtime.subprocess, "run") as run:
                with self.assertRaisesRegex(
                    runtime.ManualBackupError,
                    r"^Manual backups require a managed manual-targets/<UUID> repository\.$",
                ):
                    runtime.write_manual_snapshot(
                        b"data", {"RESTIC_REPOSITORY": repository, "RESTIC_PASSWORD": "p"},
                        initialize_repository=True,
                    )
                run.assert_not_called()
        # Non-rclone values keep the pre-existing explicit-repository refusal.
        for repository in ("local:/srv/repo", ""):
            with self.subTest(repository=repository), patch.object(runtime.subprocess, "run") as run:
                with self.assertRaisesRegex(
                    runtime.ManualBackupError,
                    r"^Manual backups require an explicit rclone repository\.$",
                ):
                    runtime.write_manual_snapshot(
                        b"data", {"RESTIC_REPOSITORY": repository, "RESTIC_PASSWORD": "p"},
                        initialize_repository=True,
                    )
                run.assert_not_called()

    def test_wrong_marker_value_never_opts_in_and_namespace_never_applies_without_opt_in(self):
        # No marker: the opt-in argument stays authoritative and an explicit
        # (non-derived) repository is left exactly as before.
        summary = subprocess.CompletedProcess([], 0, json.dumps({"message_type": "summary", "snapshot_id": "a" * 64}).encode())
        with patch.object(runtime.subprocess, "run", return_value=summary) as run:
            runtime.write_manual_snapshot(b"data", self.environment, initialize_repository=False)
        commands = [args[0][1] for args, _ in run.call_args_list]
        self.assertEqual(commands, ["backup"])
        self.assertNotIn("init", commands)


class ManagedInitBehaviorTests(unittest.TestCase):
    """Bounded managed init: init first, verify-existing on failure, static
    errors, private profile conf materialization with a final cleanup and no
    diagnostics of any kind."""

    environment = {
        "RESTIC_REPOSITORY": f"rclone:remote:base/manual-targets/{MANAGED_TARGET_ID}",
        "RESTIC_PASSWORD": "managed-test-password",
        "RCLONE_CONF_CONTENT": "[profile-remote]\ntype = local\n",
    }
    CONF_SECRET = "profile-conf-secret-bytes-\x00\xff"

    def managed_environment(self):
        return {
            **self.environment,
            "RCLONE_CONF_CONTENT": self.CONF_SECRET,
            "RESTIC_REPOSITORY": f"rclone:remote:base/manual-targets/{MANAGED_TARGET_ID}",
        }

    @staticmethod
    def summary(snapshot_id="a" * 64):
        return subprocess.CompletedProcess([], 0, json.dumps({"message_type": "summary", "snapshot_id": snapshot_id}).encode())

    def test_init_runs_bounded_before_backup_with_the_profile_conf_and_cleans_up(self):
        results = [subprocess.CompletedProcess([], 0, b""), self.summary()]
        captured_confs = []

        def fake_run(command, **options):
            conf = options.get("env", {}).get("RCLONE_CONFIG")
            if isinstance(conf, str):
                captured_confs.append((Path(conf).read_text(encoding="utf-8"), conf))
            return results.pop(0)

        with patch.object(runtime.subprocess, "run", side_effect=fake_run) as run:
            result = runtime.write_manual_snapshot(b"export", self.managed_environment(), initialize_repository=True)

        self.assertEqual(result, "a" * 64)
        calls = run.call_args_list
        self.assertEqual([args[0][1] for args, _ in calls], ["init", "backup"])
        for args, options in calls:
            self.assertGreater(options["timeout"], 0)
            self.assertEqual(options["stderr"], subprocess.DEVNULL)
            self.assertNotIn(self.CONF_SECRET, repr(options["env"]))
            self.assertNotIn(self.CONF_SECRET, " ".join(args[0]))
        # rclone sees the private materialized profile conf, never the
        # worker host's default configuration, for init and backup alike.
        self.assertEqual([content for content, _ in captured_confs], [self.CONF_SECRET, self.CONF_SECRET])
        # The write and init children share one private temp conf cleaned up
        # at the end of the call.
        last_env = calls[-1][1]["env"]["RCLONE_CONFIG"]
        self.assertFalse(Path(last_env).exists())
        self.assertTrue(last_env.endswith("rclone.conf"))

    def test_a_failed_init_verifies_existing_with_cat_config_before_backup(self):
        with patch.object(
            runtime.subprocess,
            "run",
            side_effect=[subprocess.CompletedProcess([], 1, b""), subprocess.CompletedProcess([], 0, b"{}"), self.summary("b" * 64)],
        ) as run:
            result = runtime.write_manual_snapshot(b"export", self.managed_environment(), initialize_repository=True)

        self.assertEqual(result, "b" * 64)
        self.assertEqual([args[0][1] for args, _ in run.call_args_list], ["init", "cat", "backup"])
        for args, options in run.call_args_list:
            self.assertNotIn("forget", args[0])
            self.assertNotIn("prune", args[0])
            self.assertEqual(options["stderr"], subprocess.DEVNULL)

    def test_the_child_environment_borrows_only_the_parent_system_temp(self):
        with patch.dict(os.environ, {"TMPDIR": "/tmp/parent-scratch-dir", "LOCALX": "host-only"}):
            prepared, temp_dir = runtime.manual_rclone_environment(
                {"RESTIC_REPOSITORY": f"rclone:remote:base/manual-targets/{MANAGED_TARGET_ID}", "RESTIC_PASSWORD": "p"}
            )
        self.assertIsNone(temp_dir)
        self.assertEqual(prepared["TMPDIR"], "/tmp/parent-scratch-dir")
        self.assertNotIn("LOCALX", prepared)

    def test_a_failing_verification_never_backs_up_and_stays_static(self):
        with patch.object(
            runtime.subprocess,
            "run",
            side_effect=[subprocess.CompletedProcess([], 1, b"restic: secret diagnostics"), subprocess.CompletedProcess([], 1, b"restic: password mismatch")],
        ) as run, contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(runtime.ManualBackupError) as failure:
                runtime.write_manual_snapshot(b"export", self.managed_environment(), initialize_repository=True)

        self.assertEqual(str(failure.exception), "Managed repository preparation failed.")
        self.assertNotIn("restic:", stdout.getvalue() + stderr.getvalue())
        self.assertEqual([args[0][1] for args, _ in run.call_args_list], ["init", "cat"])

    def test_an_uninitiable_repository_cleans_the_private_conf_and_fails_before_backup(self):
        with patch.object(
            runtime.subprocess,
            "run",
            side_effect=[TimeoutError("stalled init"), OSError("no verifier")],
        ) as run:
            with self.assertRaises(runtime.ManualBackupError):
                runtime.write_manual_snapshot(b"export", self.managed_environment(), initialize_repository=True)
        self.assertEqual([args[0][1] for args, _ in run.call_args_list], ["init", "cat"])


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


@unittest.skipUnless(shutil.which("restic") and shutil.which("rclone"), "Restic and rclone are required")
class ManagedInitResticTests(unittest.TestCase):
    """Real Restic: fresh managed init, wrong password never initializes, and
    explicit repositories are never auto-initialized."""

    PASSWORD = "managed-restic-test-password"
    TARGET_ID = MANAGED_TARGET_ID

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="vaultline-managed-init-", dir=tempfile.gettempdir())
        self.addCleanup(directory.cleanup)
        self.root_base = (Path(directory.name) / "base").resolve().as_posix()
        self.conf_path = Path(directory.name) / "worker-rclone.conf"
        self.conf_content = "[local]\ntype = local\n"
        self.conf_path.write_text(self.conf_content, encoding="utf-8")
        self.environment = {
            key: value for key, value in os.environ.items() if not key.upper().startswith(("RESTIC_", "RCLONE_"))
        }
        self.environment.update(
            RESTIC_REPOSITORY=f"rclone:local:{self.root_base}/manual-targets/{self.TARGET_ID}",
            RESTIC_PASSWORD=self.PASSWORD,
            RCLONE_CONFIG=str(self.conf_path),
            RCLONE_CONF_CONTENT=self.conf_content,
        )

    def restic(self, *arguments, environment=None):
        return subprocess.run(
            ["restic", *arguments], env=environment or self.environment, capture_output=True, timeout=60,
        )

    def test_opt_in_initializes_the_fresh_managed_repository_exactly_once(self):
        first = runtime.write_manual_snapshot(b"first-\x00manual\xff", self.environment, initialize_repository=True)
        second = runtime.write_manual_snapshot(b"second-manual", self.environment, initialize_repository=True)

        self.assertNotEqual(first, second)
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        snapshots = json.loads(self.restic("snapshots", "--json").stdout)
        self.assertCountEqual((snapshot["id"] for snapshot in snapshots), (first, second))
        self.assertEqual(self.restic("dump", first, "/manual-export").stdout, b"first-\x00manual\xff")
        self.assertEqual(self.restic("dump", second, "/manual-export").stdout, b"second-manual")
        # The namespace holds exactly the one initialized managed repository.
        namespace = Path(self.root_base) / "manual-targets"
        self.assertEqual([entry.name for entry in namespace.iterdir()], [self.TARGET_ID])

    def test_wrong_password_on_an_initialized_managed_repository_confirms_nothing(self):
        confirmed = runtime.write_manual_snapshot(b"published-manual", self.environment, initialize_repository=True)

        wrong = {**self.environment, "RESTIC_PASSWORD": "wrong-password"}
        with self.assertRaisesRegex(runtime.ManualBackupError, r"^Managed repository preparation failed\.$"):
            runtime.write_manual_snapshot(b"never-confirmed", wrong, initialize_repository=True)

        snapshots = json.loads(self.restic("snapshots", "--json").stdout)
        self.assertEqual([snapshot["id"] for snapshot in snapshots], [confirmed])
        # The repository identity is untouched: the correct password still unlocks it.
        self.assertEqual(self.restic("cat", "config").returncode, 0)

    def test_explicit_repository_is_never_auto_initialized(self):
        explicit = Path(self.environment["RESTIC_REPOSITORY"]).parent / "explicit-repo"
        environment = {**self.environment, "RESTIC_REPOSITORY": f"rclone:local:{explicit.resolve().as_posix()}"}
        with self.assertRaisesRegex(runtime.ManualBackupError, r"^Manual backup did not confirm a snapshot\.$"):
            runtime.write_manual_snapshot(b"uninitialized", environment, initialize_repository=False)

        self.assertFalse((explicit / "config").exists())
