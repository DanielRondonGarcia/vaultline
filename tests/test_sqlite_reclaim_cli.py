"""T1 S2 offline conversion CLI tests.

Standard-library unittest only (CI runs unittest discovery with no pytest
installed). Toy Control Plane databases live in isolated temporary
directories, the original source bytes are compared before and after every
prepare run, and promotion is never automatic: failures must never leave a
promoted-looking file and must never remove sidecar or source data.
"""

import hashlib
import io
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from src.control_plane import sqlite_reclaim

CP_SCHEMA = """
CREATE TABLE dvb_auth_schema (major INTEGER PRIMARY KEY);
CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE worker_credentials (worker_id TEXT, version TEXT, secret_digest TEXT,
    status TEXT, created_at TEXT, revoked_at TEXT, PRIMARY KEY(worker_id, version));
CREATE TABLE worker_nonces (worker_id TEXT, version TEXT, nonce TEXT, seen_at TEXT,
    PRIMARY KEY(worker_id, version, nonce));
CREATE TABLE auth_enrollments (secret_digest TEXT PRIMARY KEY, worker_id TEXT,
    name TEXT, host_name TEXT, labels_json TEXT, expires_at TEXT, used INTEGER);
CREATE TABLE auth_enrollment_attempts (secret_digest TEXT PRIMARY KEY, attempt_id TEXT,
    credential_digest TEXT, worker_id TEXT, credential_version TEXT, labels_json TEXT,
    created_at TEXT);
CREATE TABLE worker_nonce_state (id INTEGER PRIMARY KEY CHECK (id = 1),
    floor_ts INTEGER, updated_at TEXT);
CREATE TABLE jobs (id TEXT PRIMARY KEY, log_text TEXT);
"""

BIG_PAYLOAD = "payload-" + "p" * (2 * 1024 * 1024)
FLOOR_TS = 1999999999
FLOOR_UPDATED_AT = "2024-01-01T00:00:00"


def make_control_plane_db(path, *, legacy=False):
    """Build a toy Control Plane SQLite file with real identity markers.

    One archived-sized job stays in place, one large row is inserted and
    deleted so the file carries genuine free pages to reclaim. Legacy mode
    reproduces the supported pre-nonce-state layout without
    worker_nonce_state.
    """
    connection = sqlite3.connect(path)
    try:
        connection.executescript(CP_SCHEMA)
        connection.execute("INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1')")
        connection.execute("INSERT INTO dvb_auth_schema (major) VALUES (2)")
        connection.execute(
            "INSERT INTO worker_credentials VALUES ('worker-1', '1', ?, 'active', ?, NULL)",
            ("f" * 32, FLOOR_UPDATED_AT),
        )
        connection.execute(
            "INSERT INTO worker_nonces VALUES ('worker-1', '1', 'nonce-0', ?)",
            (FLOOR_UPDATED_AT,),
        )
        if legacy:
            connection.execute("DROP TABLE worker_nonce_state")
        else:
            connection.execute(
                "INSERT INTO worker_nonce_state (id, floor_ts, updated_at) VALUES (1, ?, ?)",
                (FLOOR_TS, FLOOR_UPDATED_AT),
            )
        connection.execute("INSERT INTO jobs VALUES ('kept', ?)", (BIG_PAYLOAD,))
        connection.execute("INSERT INTO jobs VALUES ('dropped', ?)", ("d" * (1024 * 1024),))
        connection.execute("DELETE FROM jobs WHERE id = 'dropped'")
        connection.commit()
    finally:
        connection.close()


def open_readonly(path):
    return sqlite3.connect(Path(path).absolute().as_uri() + "?mode=ro", uri=True)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class SqliteReclaimCliTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.directory = self._temporary.name

    def path(self, name):
        return os.path.join(self.directory, name)

    def make_db(self, name, **kwargs):
        database = self.path(name)
        make_control_plane_db(database, **kwargs)
        return database

    def run_cli(self, argv):
        """Run sqlite_reclaim.main in-process; returns (code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = sqlite_reclaim.main(list(argv))
            except SystemExit as exit_error:
                code = exit_error.code if isinstance(exit_error.code, int) else 1
        return code, out.getvalue(), err.getvalue()

    def assert_no_staging(self):
        leftovers = [
            name
            for name in os.listdir(self.directory)
            if name.startswith(sqlite_reclaim.STAGING_PREFIX)
        ]
        self.assertEqual(leftovers, [], self.directory)

    def test_help_is_predictable_and_lists_offline_guard(self):
        cases = (
            (["--help"], ["preflight", "prepare", "doc/sqlite-space-reclaim.md"]),
            (["prepare", "--help"], ["--offline-confirmed"]),
        )
        for argv, expected_fragments in cases:
            process = subprocess.run(
                [sys.executable, "-m", "src.control_plane.sqlite_reclaim"] + argv,
                capture_output=True,
                cwd=os.getcwd(),
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            text = process.stdout.decode("utf-8", "replace")
            self.assertIn("python -m src.control_plane.sqlite_reclaim", text)
            for fragment in expected_fragments:
                self.assertIn(fragment, text)
            self.assertNotIn(BIG_PAYLOAD, text)

    def test_preflight_accepts_existing_control_plane_database(self):
        source = self.make_db("source.db")
        code, out, err = self.run_cli(["preflight", "--source", source])
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        for expected in (
            "journal_mode: delete",
            "auto_vacuum: 0",
            "schema_version: 1",
            "freelist_count: ",
            "preflight: ready",
        ):
            self.assertIn(expected, out)
        self.assertIn("metadata only", out)

    def test_staging_reservation_is_exclusive_and_private(self):
        """The staging file is reserved atomically, empty and private from birth."""
        first = sqlite_reclaim._reserve_staging_path(self.path("candidate.db"))
        self.addCleanup(self.discard_if_exists, first)
        self.assertTrue(os.path.exists(first), "staging file must be reserved, not just named")
        self.assertEqual(os.path.getsize(first), 0)
        if os.name != "nt":
            self.assertEqual(os.stat(first).st_mode & 0o777, 0o600)
        second = sqlite_reclaim._reserve_staging_path(self.path("candidate.db"))
        self.addCleanup(self.discard_if_exists, second)
        self.assertNotEqual(os.path.abspath(first), os.path.abspath(second))

    @staticmethod
    def discard_if_exists(path):
        if os.path.exists(path):
            os.unlink(path)

    def test_staging_exists_empty_and_private_when_conversion_starts(self):
        """Spy proof: at VACUUM start the staging file already exists, empty, and
        private on POSIX, so private SQLite contents are never default-umask."""
        source = self.make_db("source.db")
        destination = self.path("candidate.db")
        observed = []
        real_open = sqlite_reclaim._open_readonly

        def spy(path):
            connection = real_open(path)
            reserved = [
                name for name in os.listdir(self.directory)
                if name.startswith(sqlite_reclaim.STAGING_PREFIX)
            ]
            if reserved and os.path.abspath(str(path)) == os.path.abspath(source):
                self.assertEqual(len(reserved), 1)
                probe = os.path.join(self.directory, reserved[0])
                mode = None if os.name == "nt" else os.stat(probe).st_mode & 0o777
                observed.append((probe, os.path.getsize(probe), mode))
            return connection

        with mock.patch.object(sqlite_reclaim, "_open_readonly", side_effect=spy):
            code, out, err = self.run_cli(
                ["prepare", "--source", source, "--destination", destination, "--offline-confirmed"]
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(len(observed), 1, observed)
        self.assertEqual(observed[0][1], 0, "staging must still be empty when VACUUM INTO starts")
        if os.name != "nt":
            self.assertEqual(observed[0][2], 0o600)

    def test_preflight_and_low_space_refusal_avoid_heavy_scans(self):
        """Preflight and the low-space refusal never run integrity_check, full
        metadata reads or the worker_nonces COUNT scan."""
        heavy_calls = []
        real_integrity = sqlite_reclaim._integrity_problems
        real_meta_rows = sqlite_reclaim._meta_rows
        real_deep = sqlite_reclaim._source_deep_problems

        def spy_integrity(connection, label):
            heavy_calls.append("integrity_check")
            return real_integrity(connection, label)

        def spy_meta_rows(connection, identity):
            heavy_calls.append("meta_rows")
            return real_meta_rows(connection, identity)

        def spy_deep(source, facts):
            heavy_calls.append("deep_validation")
            return real_deep(source, facts)

        source = self.make_db("source.db")
        with mock.patch.object(sqlite_reclaim, "_integrity_problems", side_effect=spy_integrity), \
                mock.patch.object(sqlite_reclaim, "_meta_rows", side_effect=spy_meta_rows), \
                mock.patch.object(sqlite_reclaim, "_source_deep_problems", side_effect=spy_deep):
            code, out, err = self.run_cli(["preflight", "--source", source])
            self.assertEqual(code, 0, err)
            self.assertEqual(heavy_calls, [], "preflight must stay metadata-only")
            heavy_calls.clear()
            with mock.patch.object(sqlite_reclaim, "_disk_free_bytes", return_value=0):
                code, out, err = self.run_cli(
                    ["prepare", "--source", source, "--destination", self.path("candidate.db"),
                     "--offline-confirmed"]
                )
        self.assertEqual(code, 1)
        self.assertIn("free bytes", err)
        self.assertFalse(os.path.lexists(self.path("candidate.db")))
        self.assertEqual(heavy_calls, [], "low-space refusal must stay metadata-only")
        self.assert_no_staging()

    def test_preflight_fails_user_readable_on_missing_source(self):
        code, out, err = self.run_cli(["preflight", "--source", self.path("missing.db")])
        self.assertEqual(code, 1)
        self.assertIn("problem: source is not usable", err)
        self.assertNotIn("Traceback", err)

    def test_prepare_without_offline_confirmation_is_rejected(self):
        source = self.make_db("source.db")
        destination = self.path("candidate.db")
        source_digest = sha256(source)
        code, out, err = self.run_cli(["prepare", "--source", source, "--destination", destination])
        self.assertEqual(code, 2)
        self.assertIn("--offline-confirmed", err)
        self.assertFalse(os.path.lexists(destination))
        self.assertEqual(sha256(source), source_digest)
        self.assert_no_staging()

    def test_prepare_rejects_files_that_are_not_control_plane_databases(self):
        nonsense = self.path("nonsense.db")
        with open(nonsense, "wb") as handle:
            handle.write(b"garbage-bytes-that-are-not-sqlite\x11\x22")
        plain_sqlite = self.path("plain.db")
        connection = sqlite3.connect(plain_sqlite)
        try:
            connection.executescript("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT);")
            connection.execute("INSERT INTO schema_meta VALUES ('schema_version', '1')")
            connection.commit()
        finally:
            connection.close()
        destination = self.path("candidate.db")
        for invalid, expected_fragment in (
            (nonsense, "not a valid SQLite database"),
            (plain_sqlite, "not a Control Plane SQLite database"),
        ):
            code, out, err = self.run_cli(
                ["prepare", "--source", invalid, "--destination", destination, "--offline-confirmed"]
            )
            self.assertEqual(code, 1, err)
            self.assertIn(expected_fragment, err)
            self.assertIn("error:", err)
            self.assertNotIn("Traceback", err)
        self.assertFalse(os.path.lexists(destination))
        self.assert_no_staging()

    def test_prepare_rejects_nonregular_and_symlink_sources_without_touching_them(self):
        real_source = self.make_db("real.db")
        directory_source = self.path("directory.db") + os.sep
        os.makedirs(directory_source, exist_ok=True)
        code, out, err = self.run_cli(["preflight", "--source", directory_source])
        self.assertEqual(code, 1)
        self.assertIn("not a regular file", err)
        try:
            os.symlink(real_source, self.path("alias.db"))
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links unavailable on this account")
        alias = self.path("alias.db")
        code, out, err = self.run_cli(["preflight", "--source", alias])
        self.assertEqual(code, 1)
        self.assertIn("symbolic link", err)
        self.assertTrue(os.path.islink(alias))

    def test_prepare_refuses_ambiguous_sidecars_and_never_removes_them(self):
        source = self.make_db("source.db")
        wal = source + "-wal"
        journal = source + "-journal"
        with open(wal, "wb") as handle:
            handle.write(b"ambiguous-wal-frames")
        with open(journal, "wb") as handle:
            handle.write(b"possibly-hot-rollback-journal")
        destination = self.path("candidate.db")
        source_digest = sha256(source)
        code, out, err = self.run_cli(
            ["prepare", "--source", source, "--destination", destination, "--offline-confirmed"]
        )
        self.assertEqual(code, 1)
        self.assertIn("sidecar", err)
        self.assertIn("stop every Control Plane process", err)
        self.assertIn("never removed", err)
        self.assertFalse(os.path.lexists(destination))
        self.assertEqual(sha256(source), source_digest)
        with open(wal, "rb") as handle:
            self.assertEqual(handle.read(), b"ambiguous-wal-frames")
        with open(journal, "rb") as handle:
            self.assertEqual(handle.read(), b"possibly-hot-rollback-journal")
        self.assert_no_staging()

    def test_prepare_refuses_wal_journal_mode_source(self):
        source = self.make_db("source.db")
        connection = sqlite3.connect(source)
        try:
            self.assertEqual(connection.execute("PRAGMA journal_mode=wal").fetchone()[0], "wal")
            connection.commit()
        finally:
            connection.close()
        destination = self.path("candidate.db")
        source_digest = sha256(source)
        code, out, err = self.run_cli(
            ["prepare", "--source", source, "--destination", destination, "--offline-confirmed"]
        )
        self.assertEqual(code, 1)
        self.assertIn("journal_mode is WAL", err)
        self.assertIn("wal_checkpoint", err)
        self.assertFalse(os.path.lexists(destination))
        self.assertEqual(sha256(source), source_digest)
        self.assert_no_staging()

    def test_prepare_refuses_destination_collision_after_preflight(self):
        source = self.make_db("source.db")
        destination = self.path("candidate.db")
        with open(destination, "wb") as handle:
            handle.write(b"sentinel-existing-candidate")
        code, out, err = self.run_cli(
            ["prepare", "--source", source, "--destination", destination, "--offline-confirmed"]
        )
        self.assertEqual(code, 1)
        self.assertIn("destination already exists", err)
        with open(destination, "rb") as handle:
            self.assertEqual(handle.read(), b"sentinel-existing-candidate")
        self.assert_no_staging()

    def test_prepare_rejects_destination_equal_to_source(self):
        source = self.make_db("source.db")
        source_digest = sha256(source)
        code, out, err = self.run_cli(
            ["prepare", "--source", source, "--destination", source, "--offline-confirmed"]
        )
        self.assertEqual(code, 1)
        self.assertIn("never replaced", err)
        self.assertEqual(sha256(source), source_digest)
        self.assert_no_staging()

    def test_low_free_space_refuses_before_any_write(self):
        source = self.make_db("source.db")
        destination = self.path("candidate.db")
        source_digest = sha256(source)
        with mock.patch.object(sqlite_reclaim, "_disk_free_bytes", return_value=0):
            code, out, err = self.run_cli(
                ["prepare", "--source", source, "--destination", destination, "--offline-confirmed"]
            )
        self.assertEqual(code, 1)
        self.assertIn("headroom", err)
        self.assertIn("free bytes", err)
        self.assertFalse(os.path.lexists(destination))
        self.assertEqual(sha256(source), source_digest)
        self.assert_no_staging()

    def test_prepare_builds_valid_incremental_candidate_and_preserves_source(self):
        source = self.make_db("source.db")
        destination = self.path("candidate.db")
        source_digest = sha256(source)
        probe = open_readonly(source)
        try:
            source_page_count = int(probe.execute("PRAGMA page_count").fetchone()[0])
        finally:
            probe.close()
        code, out, err = self.run_cli(
            ["prepare", "--source", source, "--destination", destination, "--offline-confirmed"]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.exists(destination))
        self.assertLessEqual(os.path.getsize(destination), os.path.getsize(source))
        self.assertEqual(sha256(source), source_digest)
        candidate_connection = open_readonly(destination)
        original_connection = open_readonly(source)
        try:
            candidate = candidate_connection.cursor().connection
            original = original_connection.cursor().connection
            self.assertEqual(candidate.execute("PRAGMA auto_vacuum").fetchone()[0], 2)
            self.assertEqual(candidate.execute("PRAGMA freelist_count").fetchone()[0], 0)
            self.assertLess(candidate.execute("PRAGMA page_count").fetchone()[0], source_page_count)
            self.assertEqual(
                [row[0] for row in candidate.execute("PRAGMA integrity_check")], ["ok"]
            )
            self.assertEqual(original.execute("PRAGMA auto_vacuum").fetchone()[0], 0)
            self.assertGreater(original.execute("PRAGMA freelist_count").fetchone()[0], 0)
            self.assertEqual(
                candidate.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0],
                "1",
            )
            self.assertEqual(
                [row[0] for row in candidate.execute("SELECT major FROM dvb_auth_schema")], [2]
            )
            self.assertEqual(
                candidate.execute("SELECT * FROM worker_nonce_state").fetchall(),
                [(1, FLOOR_TS, FLOOR_UPDATED_AT)],
            )
            self.assertEqual(candidate.execute("SELECT COUNT(*) FROM worker_nonces").fetchone()[0], 1)
            self.assertEqual(
                candidate.execute("SELECT log_text FROM jobs WHERE id='kept'").fetchone()[0],
                BIG_PAYLOAD,
            )
        finally:
            candidate_connection.close()
            original_connection.close()
        self.assertIn("2 (INCREMENTAL)", out)
        self.assertIn("manual promotion", out)
        self.assertIn("doc/sqlite-space-reclaim.md", out)
        self.assertNotIn("nonce-0", out)
        self.assertNotIn("payload-", out)
        self.assert_no_staging()
        if os.name != "nt":
            self.assertEqual(os.stat(destination).st_mode & 0o777, 0o600)

    def test_prepare_accepts_legacy_database_without_nonce_state_table(self):
        source = self.make_db("source.db", legacy=True)
        destination = self.path("candidate.db")
        source_digest = sha256(source)
        code, out, err = self.run_cli(
            ["prepare", "--source", source, "--destination", destination, "--offline-confirmed"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(sha256(source), source_digest)
        candidate_connection = open_readonly(destination)
        try:
            candidate = candidate_connection
            tables = {
                row[0]
                for row in candidate.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            self.assertNotIn("worker_nonce_state", tables)
            self.assertEqual([row[0] for row in candidate.execute("PRAGMA integrity_check")], ["ok"])
        finally:
            candidate_connection.close()
        self.assert_no_staging()

    def test_failed_validation_never_publishes_and_cleans_staging(self):
        source = self.make_db("source.db")
        destination = self.path("candidate.db")
        source_digest = sha256(source)
        with mock.patch.object(
            sqlite_reclaim,
            "_validate_candidate",
            side_effect=lambda *args, **kwargs: (["simulated validation failure"], {}),
        ):
            code, out, err = self.run_cli(
                ["prepare", "--source", source, "--destination", destination, "--offline-confirmed"]
            )
        self.assertEqual(code, 1)
        self.assertIn("simulated validation failure", err)
        self.assertFalse(os.path.lexists(destination))
        self.assertEqual(sha256(source), source_digest)
        self.assert_no_staging()


if __name__ == "__main__":
    unittest.main()
