"""T1 S1-S2 bounded automatic SQLite page reclaim (runtime half).

Covers the runtime contract of the shared `SQLite auto_vacuum=INCREMENTAL`
feature: only a truly schema-empty/new configured Control Plane database is
prepared before the existing repo/auth schema init, existing populated
databases are never rewritten at boot, the in-memory backend is untouched,
and a stoppable bounded maintenance lane (started only after binding and
delayed past startup) returns free pages to disk with
`PRAGMA incremental_vacuum(N)` when - and only when - the database is already
in mode 2.

The offline converter CLI for preexisting databases is a separate writer; its
shared contract with this half is exactly `PRAGMA auto_vacuum = 2`.

Standard-library unittest + mock only (GitHub CI runs `python -m unittest
discover tests` with Python 3.11, no pytest is installed). Every test runs
against real isolated temporary rollback-journal database files and measures
real page counts / file byte deltas; no invented free space.
"""

import base64
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from src.control_plane.application.services import sqlite_space_reclaim as reclaim_module
from src.control_plane.application.services.sqlite_space_reclaim import (
    AUTO_VACUUM_INCREMENTAL,
    MAINTENANCE_BUSY_TIMEOUT_MILLISECONDS,
    DEFAULT_MAINTENANCE_INTERVAL_SECONDS,
    DEFAULT_MAX_BYTES_PER_PASS,
    DEFAULT_MAX_PAGES_PER_PASS,
    DEFAULT_MIN_FREE_PAGES,
    MAX_MAINTENANCE_INTERVAL_SECONDS,
    MAX_MIN_FREE_PAGES,
    MAX_BYTES_PER_PASS_HARD_CAP,
    MAX_PAGES_PER_PASS_HARD_CAP,
    MIN_MAINTENANCE_INTERVAL_SECONDS,
    SUB_BATCH_MAX_PAGES,
    SqliteSpaceReclaimService,
    prepare_new_database_auto_vacuum,
)
from src.control_plane.domain.models import JobRecord, utcnow
from src.control_plane.infrastructure.repositories.sqlite import SQLiteJobRepository
from src.control_plane.infrastructure.security import worker_auth as worker_auth_module
from src.control_plane.infrastructure.security.worker_auth import WorkerAuthState
from src.control_plane.infrastructure.sqlite_runtime import (
    SQLITE_BUSY_TIMEOUT_MILLISECONDS,
    SQLiteConnection,
)
import src.control_plane.main as main_module

SECRET = "s" * 32
# A valid fernet-shaped 44-character master key so `_build_service` never
# touches the filesystem outside the temporary directory.
MASTER_KEY = base64.urlsafe_b64encode(b"0" * 32).decode()


def _fresh_path(directory):
    """A not-yet-created database path (SQLite creates the file on connect)."""
    return str(Path(directory) / "control_plane.db")


def _mode(path):
    with SQLiteConnection(path) as connection:
        return int(connection.execute("PRAGMA auto_vacuum").fetchone()[0])


def _table_names(path):
    db = sqlite3.connect(path)
    try:
        return {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
    finally:
        db.close()


def _page(path, pragma):
    with SQLiteConnection(path) as connection:
        return int(connection.execute(f"PRAGMA {pragma}").fetchone()[0])


class _IsolatedDatabaseCase(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="sqlite-space-reclaim-")
        self.addCleanup(self._tmpdir.cleanup)

    @property
    def tmp_path(self):
        return Path(self._tmpdir.name)

    def db_path(self):
        return _fresh_path(self.tmp_path)


class NewDatabasePreparationTests(_IsolatedDatabaseCase):
    """prepare_new_database_auto_vacuum: only schema-empty databases."""

    def test_new_schema_empty_database_is_prepared_before_schema_init(self):
        path = self.db_path()
        self.assertFalse(os.path.exists(path))

        result = prepare_new_database_auto_vacuum(path)

        self.assertIs(result["prepared"], True)
        self.assertEqual(result["mode"], AUTO_VACUUM_INCREMENTAL)
        # The header persists on the still-empty file across connections.
        self.assertEqual(_mode(path), AUTO_VACUUM_INCREMENTAL)

        # The existing repo/auth schema init then runs unchanged on top of it.
        auth = WorkerAuthState(path)
        repository = SQLiteJobRepository(path)
        self.assertEqual(_mode(path), AUTO_VACUUM_INCREMENTAL)
        self.assertIn("worker_nonces", _table_names(path))
        self.assertIn("jobs", _table_names(path))

        # Ordinary lifecycle on the prepared database.
        auth.create_enrollment("worker", "host", {}, SECRET, "worker-1")
        auth.complete(SECRET)
        job = JobRecord(worker_id="worker-a", command="worker.self_check")
        job.log_lines = ["line-1"]
        repository.save(job)
        self.assertEqual(repository.list()[0].log_lines, ["line-1"])

    def test_preparation_is_idempotent_for_already_incremental_database(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        WorkerAuthState(path)

        second = prepare_new_database_auto_vacuum(path)

        self.assertEqual(second["mode"], AUTO_VACUUM_INCREMENTAL)
        self.assertNotEqual(second.get("prepared"), True)
        self.assertEqual(_mode(path), AUTO_VACUUM_INCREMENTAL)

    def test_populated_database_is_never_touched(self):
        path = self.db_path()
        WorkerAuthState(path)
        repository = SQLiteJobRepository(path)
        job = JobRecord(worker_id="worker-a", command="worker.self_check")
        repository.save(job)
        self.assertEqual(_mode(path), 0)

        result = prepare_new_database_auto_vacuum(path)

        self.assertNotEqual(result.get("prepared"), True)
        self.assertEqual(result["mode"], 0)
        self.assertEqual(_mode(path), 0, "an existing populated DB must keep its mode")
        self.assertEqual(result.get("existing_schema"), True)
        self.assertIn("jobs", _table_names(path))

    def test_partially_schematized_database_is_never_touched(self):
        path = self.db_path()
        with SQLiteConnection(path) as connection:
            connection.execute("CREATE TABLE some_unrelated_app_table (x TEXT)")
            connection.commit()
        before = _table_names(path)

        result = prepare_new_database_auto_vacuum(path)

        self.assertNotEqual(result.get("prepared"), True)
        self.assertEqual(_table_names(path), before)
        self.assertEqual(_mode(path), 0)

    def test_in_memory_target_is_never_touched(self):
        with mock.patch.object(
            reclaim_module, "SQLiteConnection", side_effect=AssertionError("memory must not be opened")
        ):
            result = prepare_new_database_auto_vacuum(":memory:")

        self.assertIs(result["prepared"], False)

    def test_empty_path_is_not_applicable(self):
        result = prepare_new_database_auto_vacuum("")
        self.assertIs(result["prepared"], False)
        self.assertIsNone(result.get("mode"))


class CompositionHookTests(_IsolatedDatabaseCase):
    """The explicit narrow hook in _build_service / composition."""

    def env(self, extra=None):
        values = {
            "CONTROL_PLANE_REPOSITORY": "sqlite",
            "CONTROL_PLANE_DB_PATH": self.db_path(),
            "CONTROL_PLANE_MASTER_KEY": MASTER_KEY,
        }
        values.update(extra or {})
        return values

    def test_build_service_prepares_new_sqlite_database_before_schema_init(self):
        with mock.patch.dict(os.environ, self.env()), mock.patch.object(
            main_module, "prepare_new_database_auto_vacuum", side_effect=_RecordingPreparation()
        ) as hook:
            service = main_module._build_service()
            path = main_module._sqlite_database_path()

        self.assertIsNotNone(service)
        recording = hook.side_effect
        self.assertEqual(recording.table_counts, [0], "the hook runs before any schema init")
        self.assertEqual(_mode(path), AUTO_VACUUM_INCREMENTAL)
        self.assertIn("worker_nonces", _table_names(path))
        self.assertIn("jobs", _table_names(path))

    def test_build_service_memory_mode_never_prepares_or_creates_files(self):
        path = str(self.tmp_path / "must-not-exist.db")
        with mock.patch.dict(
            os.environ,
            {
                "CONTROL_PLANE_REPOSITORY": "memory",
                "CONTROL_PLANE_DB_PATH": path,
                "CONTROL_PLANE_MASTER_KEY": MASTER_KEY,
            },
        ), mock.patch.object(
            main_module, "prepare_new_database_auto_vacuum", side_effect=AssertionError("memory branch must not prepare")
        ) as hook:
            service = main_module._build_service()

        self.assertIsNotNone(service)
        self.assertEqual(hook.call_count, 0)
        self.assertFalse(os.path.exists(path))

    def test_build_service_leaves_existing_populated_database_in_none_mode(self):
        path = self.db_path()
        WorkerAuthState(path)
        SQLiteJobRepository(path)
        with mock.patch.dict(os.environ, self.env({"CONTROL_PLANE_DB_PATH": path})):
            service = main_module._build_service()

        self.assertEqual(_mode(path), 0)
        self.assertNotEqual(_mode(path), AUTO_VACUUM_INCREMENTAL)

    def test_build_application_wires_the_lane_only_for_sqlite_mode(self):
        with mock.patch.dict(os.environ, self.env()):
            app = main_module.build_application()
            wired_path = main_module._sqlite_database_path()
        self.assertIsInstance(app.sqlite_space_reclaim, SqliteSpaceReclaimService)
        self.assertEqual(app.sqlite_space_reclaim.database_path, wired_path)

        with mock.patch.dict(
            os.environ,
            self.env(
                {
                    "CONTROL_PLANE_REPOSITORY": "memory",
                    "CONTROL_PLANE_DB_PATH": str(self.tmp_path / "memory-target.db"),
                }
            ),
        ):
            app = main_module.build_application()
        self.assertIsNone(app.sqlite_space_reclaim)


class _RecordingPreparation:
    """Side effect that records the pre-hook table count, then delegates."""

    def __init__(self):
        self.table_counts = []

    def __call__(self, path):
        if os.path.exists(path):
            self.table_counts.append(len(_table_names(path)))
        else:
            self.table_counts.append(0)
        return prepare_new_database_auto_vacuum(path)


class _SeededDatabaseCase(_IsolatedDatabaseCase):
    """Prepares a real mode-2 database and seeds heavy job logs to delete."""

    def seed_free_pages(self, path, blobs, blob_size):
        """Seed a large real freelist with oversized overflow-page rows."""
        with SQLiteConnection(path) as connection:
            connection.execute("CREATE TABLE reclaim_filler (id INTEGER PRIMARY KEY, blob TEXT)")
            for _ in range(blobs):
                connection.execute("INSERT INTO reclaim_filler (blob) VALUES (?)", ("z" * blob_size,))
            connection.commit()
            connection.execute("DELETE FROM reclaim_filler WHERE id < ?", (blobs,))
            connection.commit()

    def seed_incremental_database(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        self.auth = WorkerAuthState(path)
        self.repository = SQLiteJobRepository(path)
        self.auth.create_enrollment("worker", "host", {}, SECRET, "worker-1")
        self.auth.complete(SECRET)
        jobs = []
        for index in range(30):
            job = JobRecord(worker_id="worker-a", command="worker.self_check")
            job.log_lines = [f"payload-{index}-" + "x" * 30000]
            self.repository.save(job)
            jobs.append(job)
        self.kept_job = jobs[0]
        with self.repository._connect() as connection:
            for job in jobs[1:]:
                connection.execute("DELETE FROM jobs WHERE id = ?", (job.id,))
            connection.commit()
        self.free_before = _page(path, "freelist_count")
        self.size_before = os.path.getsize(path)
        self.assertGreater(self.free_before, 64, "seeded deletions must leave real free pages")
        return path

    def seed_replay_floor(self, path):
        """Stamp the persisted replay floor so its integrity is verifiable."""
        db = sqlite3.connect(path)
        try:
            db.execute(
                "INSERT INTO worker_nonces VALUES ('w0','1','expired-legacy',?)",
                ((utcnow() - timedelta(hours=2)).isoformat(),),
            )
            db.commit()
        finally:
            db.close()
        self.auth.run_nonce_retention_batch(cursor=0, now_sample=time.time(), batch_size=10)
        with SQLiteConnection(path) as connection:
            row = connection.execute("SELECT floor_ts FROM worker_nonce_state WHERE id=1").fetchone()
        self.floor_before = row[0]
        self.assertIsNotNone(self.floor_before)


class SpaceReclaimLaneTests(_SeededDatabaseCase):
    """run_once: bounded incremental_vacuum only in mode 2."""

    def test_pass_frees_bounded_pages_and_shrinks_the_real_file(self):
        path = self.seed_incremental_database()
        self.seed_replay_floor(path)
        service = SqliteSpaceReclaimService(
            path,
            interval_seconds=600,
            min_free_pages=32,
            max_pages_per_pass=5,
        )

        first = service.run_once()

        self.assertIs(first["ran"], True)
        self.assertEqual(first["mode"], AUTO_VACUUM_INCREMENTAL)
        self.assertEqual(first["pages_returned"], 5, "the numeric cap bounds every pass")
        self.assertGreaterEqual(first["vacuum_attempts"], 1)
        self.assertLessEqual(first["vacuum_attempts"], 5, "one attempt per budgeted page at most")
        self.assertEqual(first["sub_batches"], 1)
        self.assertEqual(first["bytes_returned_estimate"], 5 * first["page_size"])
        self.assertIsNotNone(first["physical_bytes_shrunk"])
        self.assertGreater(first["physical_bytes_shrunk"], 0)
        self.assertEqual(first["freelist_before"], self.free_before)
        self.assertEqual(first["freelist_after"], self.free_before - 5)
        self.assertEqual(first["bytes_returned_estimate"], 5 * first["page_size"])
        self.assertLess(os.path.getsize(path), self.size_before, "the real rollback-journal file must shrink")

        # A later pass stays bounded the same way (no unbounded loop per pass).
        second = service.run_once()
        self.assertEqual(second["pages_returned"], 5)
        self.assertGreaterEqual(second["vacuum_attempts"], 1)
        self.assertLessEqual(second["vacuum_attempts"], 5)
        self.assertLess(os.path.getsize(path), self.size_before)

        # Records survive the physical reclaim byte-for-byte.
        reloaded = self.repository.get(self.kept_job.id)
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded.log_lines, self.kept_job.log_lines)
        # The replay floor never moves and credentials still authenticate.
        with SQLiteConnection(path) as connection:
            row = connection.execute("SELECT floor_ts FROM worker_nonce_state WHERE id=1").fetchone()
        self.assertEqual(row[0], self.floor_before)
        self.assertIs(self.auth._consume_nonce("worker-1", "1", "after-vacuum"), True)
        self.assertIs(self.auth._consume_nonce("worker-1", "1", "after-vacuum"), False)
        # Ordinary read/write lifecycle still works after the vacuum.
        follow_up = JobRecord(worker_id="worker-a", command="worker.self_check")
        self.repository.save(follow_up)
        self.assertIsNotNone(self.repository.get(follow_up.id))

    def test_pass_below_threshold_is_skipped(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        WorkerAuthState(path)
        service = SqliteSpaceReclaimService(path, min_free_pages=10_000)

        result = service.run_once()

        self.assertIs(result["ran"], False)
        self.assertEqual(result["mode"], AUTO_VACUUM_INCREMENTAL)
        self.assertEqual(result["free_pages"], _page(path, "freelist_count"))
        self.assertIn("threshold", result["reason"])

    def test_default_pass_cap_frees_1024_pages_and_measures_physical_shrink(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        WorkerAuthState(path)
        # Seed enough real bytes that the freelist exceeds the default pass cap
        # on any plausible default page size (4 KiB or 8 KiB engines).
        self.seed_free_pages(path, blobs=40, blob_size=250_000)
        free_before = _page(path, "freelist_count")
        self.assertGreater(free_before, 1024, "seed must exceed the default pass cap")
        size_before = os.path.getsize(path)
        # Default knobs: interval defaults to 60s and the pass cap to 1024 pages.
        service = SqliteSpaceReclaimService(path, interval_seconds=60)

        result = service.run_once()

        self.assertIs(result["ran"], True)
        # The observable default pass cap, reached through <=256-page sub-batches.
        self.assertEqual(result["pages_returned"], 1024)
        self.assertEqual(result["pages_returned"], DEFAULT_MAX_PAGES_PER_PASS)
        self.assertGreaterEqual(result["vacuum_attempts"], 4)
        self.assertLessEqual(result["vacuum_attempts"], DEFAULT_MAX_PAGES_PER_PASS)
        self.assertEqual(result["sub_batches"], 4)
        # Logical-pages metric is explicitly distinct from the measured physical delta.
        self.assertEqual(result["bytes_returned_estimate"], 1024 * result["page_size"])
        self.assertIsNotNone(result["physical_bytes_shrunk"])
        self.assertEqual(result["physical_bytes_shrunk"], size_before - os.path.getsize(path))
        self.assertGreater(result["physical_bytes_shrunk"], 0, "the file physically shrinks")

    def test_pass_stops_rapidly_when_stop_is_requested(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        WorkerAuthState(path)
        # Enough real bytes so the freelist exceeds two sub-batch caps on any
        # plausible default page size (4 KiB or 8 KiB engines).
        self.seed_free_pages(path, blobs=40, blob_size=125_000)
        free_before = _page(path, "freelist_count")
        self.assertGreater(free_before, 2 * SUB_BATCH_MAX_PAGES)
        service = SqliteSpaceReclaimService(path, min_free_pages=32)
        service._stop_event.set()  # stop arrives before the pass starts

        result = service.run_once()

        self.assertIs(result["ran"], True)
        # Rapid stop: no sub-batch runs at all once a stop is requested.
        self.assertEqual(result["pages_returned"], 0)
        self.assertEqual(result["sub_batches"], 0)

    def test_pass_stops_between_sub_batches_when_stop_arrives_mid_pass(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        WorkerAuthState(path)
        self.seed_free_pages(path, blobs=40, blob_size=250_000)
        free_before = _page(path, "freelist_count")
        self.assertGreater(free_before, 4 * SUB_BATCH_MAX_PAGES)
        service = SqliteSpaceReclaimService(path, min_free_pages=32)

        def stop_during_yield(timeout, *args, **kwargs):
            service._stop_event.set()
            return True

        with mock.patch.object(
            reclaim_module, "SUB_BATCH_YIELD_SECONDS", 0.25
        ), mock.patch.object(
            service._stop_event, "wait", side_effect=stop_during_yield
        ):
            result = service.run_once()

        self.assertIs(result["ran"], True)
        # The in-flight sub-batch finishes, then the pass stops before another
        # one starts: pages stay far below the default pass cap.
        self.assertEqual(result["sub_batches"], 1)
        self.assertLessEqual(result["pages_returned"], SUB_BATCH_MAX_PAGES)

    def test_coordinator_connection_is_released_between_sub_batches(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        WorkerAuthState(path)
        # Enough real bytes so the freelist exceeds the pass cap on any plausible
        # default page size (4 KiB or 8 KiB engines).
        self.seed_free_pages(path, blobs=40, blob_size=250_000)
        service = SqliteSpaceReclaimService(path, max_pages_per_pass=1000)
        opens = []
        real_connect = SqliteSpaceReclaimService._connect

        def counting_connect(self):
            opens.append(1)
            return real_connect(self)

        with mock.patch.object(SqliteSpaceReclaimService, "_connect", counting_connect):
            result = service.run_once()

        # One initial check connection plus one per sub-batch: the coordinator
        # is re-acquired and released for every <=256-page sub-batch.
        self.assertEqual(result["sub_batches"], 4)
        self.assertEqual(len(opens), result["sub_batches"] + 1)
    def test_none_mode_reports_offline_preparation_exactly_once(self):
        path = self.db_path()
        WorkerAuthState(path)  # schema init leaves mode NONE (existing DB path)
        service = SqliteSpaceReclaimService(path)

        with mock.patch.object(reclaim_module.logger, "warning") as warning:
            first = service.run_once()
            second = service.run_once()

        self.assertIs(first["ran"], False)
        self.assertEqual(first["mode"], 0)
        self.assertIn("offline", first["message"])
        self.assertIn("doc/sqlite-space-reclaim.md", first["message"])
        self.assertIs(second["ran"], False)
        self.assertEqual(warning.call_count, 1, "the NONE report is logged once, not per pass")
        self.assertTrue(all("control_plane.db" not in str(call) for call in warning.call_args_list))
        # The legacy database stays byte-identical in size.
        self.assertEqual(_mode(path), 0)

    def test_large_pages_are_guarded_by_the_byte_estimate(self):
        path = self.db_path()
        with SQLiteConnection(path) as connection:
            connection.execute("PRAGMA page_size = 65536")
            connection.execute(f"PRAGMA auto_vacuum = {AUTO_VACUUM_INCREMENTAL}")
            connection.execute("CREATE TABLE filler (id INTEGER PRIMARY KEY, blob TEXT)")
            for _ in range(8):
                connection.execute("INSERT INTO filler (blob) VALUES (?)", ("y" * 500_000,))
            connection.commit()
        with SQLiteConnection(path) as connection:
            connection.execute("DELETE FROM filler WHERE id < 8")
            connection.commit()
        free_before = _page(path, "freelist_count")
        self.assertGreater(free_before, 8)
        service = SqliteSpaceReclaimService(
            path,
            min_free_pages=8,
            max_pages_per_pass=1000,
            max_bytes_per_pass=2 * 65536,
        )

        result = service.run_once()

        self.assertIs(result["ran"], True)
        self.assertLessEqual(result["pages_returned"], 2, "page_size*pages must respect the byte cap")
        self.assertEqual(result["freelist_after"], free_before - result["pages_returned"])

    def test_unsupported_targets_report_without_side_effects(self):
        for target in (None, "", ":memory:"):
            with self.subTest(target=target):
                service = SqliteSpaceReclaimService(target)
                result = service.run_once()
                self.assertIs(result["supported"], False)
                self.assertEqual(result["mode"], None)

    def test_pass_uses_a_short_bounded_busy_setting(self):
        path = self.seed_incremental_database()
        observed = []
        real_connect = SqliteSpaceReclaimService._connect

        def recording_connect(self):
            connection = real_connect(self)
            real_close = connection.close

            def closing():
                # The raw connection is still open here: the short busy setting
                # applied inside the pass must be the effective one.
                observed.append(connection._connection.execute("PRAGMA busy_timeout").fetchone()[0])
                real_close()

            connection.close = closing
            return connection

        service = SqliteSpaceReclaimService(path, min_free_pages=1)
        with mock.patch.object(SqliteSpaceReclaimService, "_connect", recording_connect):
            service.run_once()

        self.assertEqual(observed, [MAINTENANCE_BUSY_TIMEOUT_MILLISECONDS] * len(observed))
        self.assertTrue(observed, "the pass opened at least one connection")
        self.assertLess(MAINTENANCE_BUSY_TIMEOUT_MILLISECONDS, SQLITE_BUSY_TIMEOUT_MILLISECONDS)

    def test_env_knobs_are_validated_and_clamped(self):
        knob_expectations = (
            (
                "CONTROL_PLANE_SQLITE_SPACE_RECLAIM_INTERVAL_SECONDS",
                lambda service: service.interval_seconds,
                (DEFAULT_MAINTENANCE_INTERVAL_SECONDS, MIN_MAINTENANCE_INTERVAL_SECONDS, 3600,
                 MAX_MAINTENANCE_INTERVAL_SECONDS + 1, MAX_MAINTENANCE_INTERVAL_SECONDS),
            ),
            (
                "CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MIN_FREE_PAGES",
                lambda service: service.min_free_pages,
                (DEFAULT_MIN_FREE_PAGES, 1, 10000, MAX_MIN_FREE_PAGES + 1, MAX_MIN_FREE_PAGES),
            ),
            (
                "CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MAX_PAGES_PER_PASS",
                lambda service: service.max_pages_per_pass,
                (DEFAULT_MAX_PAGES_PER_PASS, 1, 5, MAX_PAGES_PER_PASS_HARD_CAP + 1, MAX_PAGES_PER_PASS_HARD_CAP),
            ),
            (
                "CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MAX_BYTES_PER_PASS",
                lambda service: service.max_bytes_per_pass,
                (DEFAULT_MAX_BYTES_PER_PASS, 1, 4 * 1024 * 1024, MAX_BYTES_PER_PASS_HARD_CAP + 1, MAX_BYTES_PER_PASS_HARD_CAP),
            ),
        )
        for env, getter, (default, minimum, verbatim, overflowing, maximum) in knob_expectations:
            with self.subTest(env=env):
                with mock.patch.dict(os.environ, {env: "bogus"}):
                    self.assertEqual(getter(SqliteSpaceReclaimService("x.db")), default)
                with mock.patch.dict(os.environ, {env: "-5"}):
                    self.assertEqual(getter(SqliteSpaceReclaimService("x.db")), minimum)
                with mock.patch.dict(os.environ, {env: str(verbatim)}):
                    self.assertEqual(getter(SqliteSpaceReclaimService("x.db")), verbatim)
                with mock.patch.dict(os.environ, {env: str(overflowing)}):
                    self.assertEqual(getter(SqliteSpaceReclaimService("x.db")), maximum)

    def test_conservative_defaults_with_useful_throughput(self):
        service = SqliteSpaceReclaimService(self.db_path())
        self.assertEqual(service.interval_seconds, 60)
        self.assertEqual(service.max_pages_per_pass, 1024)
        self.assertGreaterEqual(service.min_free_pages, 1)
        self.assertGreaterEqual(service.max_pages_per_pass, 1)
        self.assertLessEqual(service.max_pages_per_pass, 2000, "hard cap unchanged")
        # The byte guard bounds the EFFECTIVE cap on real page sizes (runtime
        # guard, not a static multiplication of the raw defaults).
        for page_size in (512, 1024, 4096, 8192, 16384, 32768, 65536):
            effective = service._effective_page_cap(page_size, service.max_pages_per_pass)
            self.assertLessEqual(effective * page_size, service.max_bytes_per_pass)
            self.assertLessEqual(effective, 2000)


class LaneLifecycleTests(_IsolatedDatabaseCase):
    def test_lane_starts_delays_first_pass_and_stops(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        WorkerAuthState(path)
        service = SqliteSpaceReclaimService(path, interval_seconds=3600)
        service.start()
        self.addCleanup(service.stop)
        time.sleep(0.3)
        self.assertIsNone(service.last_result, "the first pass waits one full interval")
        service.stop()
        self.assertFalse(service._thread.is_alive())

    def test_lane_runs_passes_periodically_until_stopped(self):
        path = self.db_path()
        prepare_new_database_auto_vacuum(path)
        WorkerAuthState(path)
        service = SqliteSpaceReclaimService(
            path,
            interval_seconds=0.05,
            min_free_pages=1,
            max_pages_per_pass=1,
        )
        service.start()
        deadline = time.monotonic() + 10
        while service.last_result is None and time.monotonic() < deadline:
            time.sleep(0.02)
        service.stop()
        self.assertIsNotNone(service.last_result)
        self.assertFalse(service._thread.is_alive())

    def test_lane_reports_in_memory_state_unsupported(self):
        service = SqliteSpaceReclaimService(":memory:", interval_seconds=30)
        result = service.run_once()
        self.assertIs(result["supported"], False)
        self.assertIn("in-memory", result["message"])


class _SpySpaceReclaimLane(SqliteSpaceReclaimService):
    """Records that the lane started only after the server socket was bound."""

    def __init__(self, path):
        super().__init__(path, interval_seconds=3600)
        self.started = self.stopped = self.started_after_binding = False
        self._app_ref = []

    def start(self):
        self.started = True
        self.started_after_binding = getattr(self._app_ref[0], "server", None) is not None
        super().start()

    def stop(self):
        self.stopped = True
        super().stop()


class ControlPlaneStartupLaneTests(_IsolatedDatabaseCase):
    def test_space_reclaim_lane_starts_after_binding_and_stops(self):
        app = main_module.ControlPlaneApplication(auth_service=None, control_plane_service=None)
        spy = _SpySpaceReclaimLane(self.db_path())
        spy._app_ref.append(app)
        app.sqlite_space_reclaim = spy
        thread_crash = []

        def runner():
            try:
                main_module.run_control_plane(app, "127.0.0.1", 0)
            except BaseException as exc:  # surface startup crash as a test failure
                thread_crash.append(exc)

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while (getattr(app, "server", None) is None or not spy.started) and time.monotonic() < deadline:
                time.sleep(0.02)
            app.server.shutdown()
            thread.join(timeout=10)
        finally:
            self.assertEqual(thread_crash, [])
            self.assertTrue(spy.started and spy.started_after_binding)
            self.assertTrue(spy.stopped and not thread.is_alive())

    def test_run_control_plane_tolerates_no_space_reclaim_lane(self):
        app = main_module.ControlPlaneApplication(auth_service=None, control_plane_service=None)
        thread_crash = []

        def runner():
            try:
                main_module.run_control_plane(app, "127.0.0.1", 0)
            except BaseException as exc:
                thread_crash.append(exc)

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while getattr(app, "server", None) is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertIsNone(app.sqlite_space_reclaim)
            app.server.shutdown()
            thread.join(timeout=10)
        finally:
            self.assertEqual(thread_crash, [])


class _FakeCursor:
    """Cursor-shaped object for the injectable partial-progress engine."""

    def __init__(self, rows):
        self._rows = rows

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return self._rows


class _DrainRequiredCursor:
    """Cursor shape of a successful rowless vacuum pragma (CI CPython 3.11.17).

    The engine only applies the page removal when the cursor is actually
    drained, and `fetchall()` exposes no rows on success.
    """

    def __init__(self, state, requested):
        self._state = state
        self._requested = requested

    def fetchall(self):
        state = self._state
        state["fetchall_calls"] += 1
        if self._requested > 0 and state["freelist"] > 0:
            progress = state.get("progress_per_call", 1)
            state["freelist"] -= progress if progress is not None else self._requested
        return []


class _PartialProgressConnection:
    """Deterministic engine stub: each vacuum pragma frees at most one page.

    Emulates the CI-observed SQLite behavior where a single
    `PRAGMA incremental_vacuum(N)` returns partial progress, so a bounded
    sub-batch must refill its remaining cap by repeating the pragma while
    progress is made -- otherwise the lane opens one new coordinator
    acquisition (and one new transaction) per freed page.
    """

    def __init__(self, state):
        self._state = state

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self._state["closed_count"] = self._state.get("closed_count", 0) + 1

    def commit(self):
        self._state["commit_count"] += 1

    def rollback(self):
        self._state["rollback_count"] += 1

    def execute(self, sql, *args):
        state = self._state
        if sql.startswith("PRAGMA busy_timeout"):
            return _FakeCursor([])
        if sql == "PRAGMA auto_vacuum":
            return _FakeCursor([(AUTO_VACUUM_INCREMENTAL,)])
        if sql == "PRAGMA page_size":
            return _FakeCursor([(4096,)])
        if sql == "PRAGMA freelist_count":
            return _FakeCursor([(state["freelist"],)])
        if sql.startswith("PRAGMA incremental_vacuum"):
            requested = int(sql.rsplit("(", 1)[1].rstrip(")"))
            state["vacuum_calls"] += 1
            if state.get("fail_at_call") == state["vacuum_calls"]:
                raise state["fail_with"]
            return _DrainRequiredCursor(state, requested)
        if sql == "BEGIN IMMEDIATE":
            state["begin_count"] += 1
            return _FakeCursor([])
        raise AssertionError(f"unexpected statement: {sql}")


class PartialEngineBoundsTests(unittest.TestCase):
    """Engine-independent bounds: partial per-call progress must refill inside
    one bounded coordinator sub-batch (one explicit short write transaction)
    instead of one tiny acquisition/transaction per freed page."""

    maxDiff = None

    def setUp(self):
        self.state = {
            "freelist": 5000,
            "vacuum_calls": 0,
            "begin_count": 0,
            "commit_count": 0,
            "rollback_count": 0,
            "closed_count": 0,
            "opens_count": 0,
            "fetchall_calls": 0,
        }

    def run_partial_pass(self):
        service = SqliteSpaceReclaimService("stub.db", interval_seconds=60)
        real_connect = SqliteSpaceReclaimService._connect

        def stub_connect(self_):
            self.state["opens_count"] += 1
            return _PartialProgressConnection(self.state)

        with mock.patch.object(SqliteSpaceReclaimService, "_connect", stub_connect):
            return service.run_once()

    def test_partial_progress_refills_within_bounded_sub_batches(self):
        result = self.run_partial_pass()

        self.assertIs(result["ran"], True)
        # Default pass cap, filled despite one-page-per-call partial progress:
        # each sub-batch refills its remaining <=256-page cap inside the same
        # coordinator acquisition instead of returning for a fresh one.
        self.assertEqual(result["pages_returned"], 1024)
        self.assertEqual(result["sub_batches"], 4)
        # Total coordinator acquisitions stay bounded: the initial check plus
        # one per <=256-page sub-batch.
        self.assertEqual(self.state["opens_count"], 5)
        self.assertEqual(self.state["closed_count"], 5)
        # Bounded attempts: at most one vacuum call per requested page, and
        # every sub-batch refills inside one explicit short write transaction.
        self.assertEqual(self.state["vacuum_calls"], 1024)
        self.assertEqual(result["vacuum_attempts"], 1024)
        self.assertEqual(self.state["begin_count"], 4)
        self.assertEqual(self.state["commit_count"], 4)
        self.assertEqual(self.state["rollback_count"], 0)

    def test_zero_progress_attempt_does_not_spin(self):
        self.state["freelist"] = 800
        self.state["progress_per_call"] = 0
        result = self.run_partial_pass()

        self.assertIs(result["ran"], True)
        self.assertEqual(result["pages_returned"], 0)
        self.assertEqual(result["sub_batches"], 0)
        self.assertEqual(self.state["vacuum_calls"], 1, "exactly one bounded attempt, no spin")
        self.assertEqual(result["vacuum_attempts"], 1)
        self.assertEqual(self.state["commit_count"], 1)

    def test_zero_column_success_is_drained_for_progress_and_reported_by_attempts(self):
        # CI CPython 3.11.17 shape: a successful pragma returns a rowless
        # cursor (drain required for progress, no rows exposed). The pass
        # must be measured by attempts and real changes, not cursor-row shapes.
        self.state["progress_per_call"] = None  # full progress per drained call
        result = self.run_partial_pass()

        self.assertIs(result["ran"], True)
        # Every cursor was drained and real changes are observable from the
        # freelist and the page metric, independent of the result row shape.
        self.assertEqual(self.state["fetchall_calls"], self.state["vacuum_calls"])
        self.assertEqual(self.state["vacuum_calls"], 4)
        self.assertEqual(self.state["freelist"], 5000 - 1024)
        self.assertEqual(result["pages_returned"], 1024)
        self.assertEqual(result["vacuum_attempts"], 4)
        self.assertEqual(result["sub_batches"], 4)
        # The obsolete cursor-row-count gauge is gone: it read 0 on this
        # successful shape even though 1024 pages were freed.
        self.assertNotIn("drain_steps", result)

    def test_failed_attempt_rolls_back_the_explicit_transaction(self):
        self.state["fail_at_call"] = 2
        self.state["fail_with"] = RuntimeError("forced vacuum failure")

        with self.assertRaisesRegex(RuntimeError, "forced vacuum failure"):
            self.run_partial_pass()

        # The explicit transaction was rolled back, and the sub-batch loop did
        # not spin: the stub freed one page before the failure (bounded).
        self.assertEqual(self.state["rollback_count"], 1)
        self.assertEqual(self.state["vacuum_calls"], 2)


if __name__ == "__main__":
    unittest.main()
