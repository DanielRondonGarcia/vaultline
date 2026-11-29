"""T1 S1-S2 bounded automatic SQLite page reclaim for the Control Plane.

The runtime half of the shared SQLite feature (the offline converter CLI for
preexisting databases is a separate writer; the shared contract between both
halves is `PRAGMA auto_vacuum = 2`, i.e. SQLite's INCREMENTAL mode):

- startup, before the existing repo/auth schema init, enables
  `PRAGMA auto_vacuum = INCREMENTAL` on a *truly schema-empty* configured
  Control Plane database only; an existing populated database is never
  rewritten, its mode is never silently changed, and the in-memory backend is
  never touched. Existing files with mode NONE get exactly one startup notice
  pointing at the offline preparation;
- a stoppable maintenance lane (started only after server binding, with the
  first pass delayed by one full interval so startup performs no reclaim work)
  frees real pages back to the operating system with a numeric, bounded
  `PRAGMA incremental_vacuum(N)` — never VACUUM, never a journal_mode
  mutation, never a forced full WAL checkpoint, never an unbounded loop;
- every pass is conservative: it opens its own short-lived connection under
  the shared serialized realpath coordinator, sets a *short* per-maintenance
  busy timeout, runs only when the database is already in mode 2 AND the real
  freelist exceeds the configured page threshold, and caps the pass by both a
  numeric page limit and a page_size*pages byte estimate (so fractional large
  page sizes can never push one pass past the byte budget). One pass works in
  short sub-batches of at most 256 pages with interruptible yields and the
  coordinator connection released and re-acquired between them; the pass
  stops as soon as the total page/byte budget is reached, no more pages come
  free, or a stop is requested. All cursor rows of `incremental_vacuum` are
  consumed; the reported page count is the real freelist (logical) delta and
  the pass additionally measures the real physical file byte delta, so the
  two are explicitly distinguishable - no invented free space.

Nothing here changes authentication, nonce retention floors, or any
repository semantics: the lane only touches pages that SQLite already marked
free, so records, credentials and the replay floor stay intact.
"""

import logging
import os
import threading
from typing import Any, Dict, Optional

from src.control_plane.infrastructure.sqlite_runtime import SQLiteConnection

logger = logging.getLogger(__name__)

# Shared feature contract: auto_vacuum mode 2 is INCREMENTAL; mode 0 (NONE)
# needs the one-time offline preparation performed by the converter CLI.
AUTO_VACUUM_NONE = 0
AUTO_VACUUM_INCREMENTAL = 2

# Useful-but-bounded cadence: the lane reacts to deletions with a one-minute
# tick so a converted legacy-scale backlog drains in days, not months (at the
# 4 KiB Control Plane default page size, 1024 pages per 60s pass is an upper
# bound of ~5.6 GiB/day theoretical; real wall clock is longer under IO and
# lock contention, and sub-batch yields add overhead). Hard caps are unchanged:
# page cap 2000 and byte cap 256 MiB per pass.
DEFAULT_MAINTENANCE_INTERVAL_SECONDS = 60
MIN_MAINTENANCE_INTERVAL_SECONDS = 60
MAX_MAINTENANCE_INTERVAL_SECONDS = 86400
# Only runs once the real freelist exceeds the threshold (64 pages default:
# 256 KiB at the 4 KiB Control Plane default page size), so idle/young
# databases never pay a reclaim transaction.
DEFAULT_MIN_FREE_PAGES = 64
MIN_FREE_PAGES = 1
MAX_MIN_FREE_PAGES = 65536
# Hard bounded batch: at most this many pages per PASS, then the next tick
# (after a full interval) continues if work remains. No unbounded loop.
DEFAULT_MAX_PAGES_PER_PASS = 1024
MAX_PAGES_PER_PASS_HARD_CAP = 2000
# Byte estimate guard: fractional large page sizes (e.g. 64 KiB) are capped
# by pages * page_size per pass, so one pass can never exceed the budget even
# when the numeric page cap would allow more.
DEFAULT_MAX_BYTES_PER_PASS = 16 * 1024 * 1024
MAX_BYTES_PER_PASS_HARD_CAP = 256 * 1024 * 1024
# Short per-maintenance busy setting: reclaim work always yields promptly to
# the repository writer lane under contention (the shared connection policy
# default for ordinary traffic stays longer).
MAINTENANCE_BUSY_TIMEOUT_MILLISECONDS = 1000
# Short sub-batches: one pass splits its bounded budget into at most 256-page
# increments, releasing the coordinator connection (and its transaction
# context) between them, with a short interruptible yield so a stop is
# observed promptly and the writer lane is never pinned back-to-back.
SUB_BATCH_MAX_PAGES = 256
SUB_BATCH_YIELD_SECONDS = 0.05

OFFLINE_PREPARATION_HINT = (
    "existing Control Plane SQLite database is not in incremental auto-vacuum "
    "mode; page reclaim requires the one-time offline preparation, see "
    "doc/sqlite-space-reclaim.md"
)

INTERVAL_ENV = "CONTROL_PLANE_SQLITE_SPACE_RECLAIM_INTERVAL_SECONDS"
MIN_FREE_PAGES_ENV = "CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MIN_FREE_PAGES"
MAX_PAGES_PER_PASS_ENV = "CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MAX_PAGES_PER_PASS"
MAX_BYTES_PER_PASS_ENV = "CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MAX_BYTES_PER_PASS"


def _int_from_env(name: str, default: int, minimum: int, maximum: int) -> int:
    """Integer knob with default-on-invalid and explicit clamp warnings."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        logger.warning("Ignoring invalid %s=%r; using the default %d", name, raw, default)
        return default
    if value < minimum:
        logger.warning("Clamping %s=%d to the minimum %d", name, value, minimum)
        return minimum
    if value > maximum:
        logger.warning("Clamping %s=%d to the maximum %d", name, value, maximum)
        return maximum
    return value


def is_memory_database(database_path) -> bool:
    """True for in-memory targets: those are never touched by this feature."""
    if not database_path:
        return True
    return os.fspath(database_path) == ":memory:"


def prepare_new_database_auto_vacuum(database_path) -> Dict[str, Any]:
    """Enable INCREMENTAL auto-vacuum on a truly schema-empty/new DB only.

    Explicit narrow startup hook, called before the existing repo/auth schema
    init: only a database without any user table (a brand-new configured
    Control Plane file) gets its mode set to INCREMENTAL. Every preexisting
    or partially-schematized database keeps its mode exactly as stored, so no
    existing populated DB or external SQLite file is ever rewritten here, and
    in-memory state is never touched.
    """
    if is_memory_database(database_path):
        return {
            "applicable": False,
            "mode": None,
            "prepared": False,
            "message": "in-memory Control Plane state is nonpersistent; no disk reclaim applies",
        }
    with SQLiteConnection(database_path) as connection:
        mode = int(connection.execute("PRAGMA auto_vacuum").fetchone()[0])
        if mode == AUTO_VACUUM_INCREMENTAL:
            return {
                "applicable": True,
                "mode": mode,
                "prepared": False,
                "already_incremental": True,
            }
        existing_tables = connection.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'"
        ).fetchone()[0]
        if existing_tables:
            logger.warning(OFFLINE_PREPARATION_HINT)
            return {
                "applicable": True,
                "mode": mode,
                "prepared": False,
                "existing_schema": True,
                "message": OFFLINE_PREPARATION_HINT,
            }
        connection.execute(f"PRAGMA auto_vacuum = {AUTO_VACUUM_INCREMENTAL}")
        confirmed = int(connection.execute("PRAGMA auto_vacuum").fetchone()[0])
    logger.info("New Control Plane SQLite database prepared for incremental auto-vacuum")
    return {"applicable": True, "mode": confirmed, "prepared": confirmed == AUTO_VACUUM_INCREMENTAL}


class SqliteSpaceReclaimService:
    """Stoppable bounded incremental_vacuum maintenance lane (mode 2 only)."""

    def __init__(
        self,
        database_path,
        interval_seconds: Optional[int] = None,
        min_free_pages: Optional[int] = None,
        max_pages_per_pass: Optional[int] = None,
        max_bytes_per_pass: Optional[int] = None,
    ):
        self.database_path = database_path
        self._interval = (
            _int_from_env(
                INTERVAL_ENV,
                DEFAULT_MAINTENANCE_INTERVAL_SECONDS,
                MIN_MAINTENANCE_INTERVAL_SECONDS,
                MAX_MAINTENANCE_INTERVAL_SECONDS,
            )
            if interval_seconds is None
            else int(interval_seconds)
        )
        self._min_free_pages = (
            _int_from_env(MIN_FREE_PAGES_ENV, DEFAULT_MIN_FREE_PAGES, MIN_FREE_PAGES, MAX_MIN_FREE_PAGES)
            if min_free_pages is None
            else int(min_free_pages)
        )
        self._max_pages_per_pass = (
            _int_from_env(
                MAX_PAGES_PER_PASS_ENV,
                DEFAULT_MAX_PAGES_PER_PASS,
                MIN_FREE_PAGES,
                MAX_PAGES_PER_PASS_HARD_CAP,
            )
            if max_pages_per_pass is None
            else min(max(int(max_pages_per_pass), 1), MAX_PAGES_PER_PASS_HARD_CAP)
        )
        self._max_bytes_per_pass = (
            _int_from_env(
                MAX_BYTES_PER_PASS_ENV,
                DEFAULT_MAX_BYTES_PER_PASS,
                1,
                MAX_BYTES_PER_PASS_HARD_CAP,
            )
            if max_bytes_per_pass is None
            else min(max(int(max_bytes_per_pass), 1), MAX_BYTES_PER_PASS_HARD_CAP)
        )
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        # One pass at a time: the periodic thread and an explicit run_once
        # never overlap on the same serialized SQLite writer lane.
        self._tick_lock = threading.Lock()
        self._unprepared_reported = False
        self._last_result: Optional[Dict[str, Any]] = None

    # -- lifecycle ---------------------------------------------------------

    @property
    def interval_seconds(self) -> int:
        return self._interval

    @property
    def min_free_pages(self) -> int:
        return self._min_free_pages

    @property
    def max_pages_per_pass(self) -> int:
        return self._max_pages_per_pass

    @property
    def max_bytes_per_pass(self) -> int:
        return self._max_bytes_per_pass

    @property
    def last_result(self) -> Optional[Dict[str, Any]]:
        return self._last_result

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="cp-sqlite-space-reclaim")
        self._thread.start()
        logger.info(
            "SQLite space reclaim lane started (interval=%ss, min free pages=%d, "
            "max pages/pass=%d, byte guard=%d bytes)",
            self._interval,
            self._min_free_pages,
            self._max_pages_per_pass,
            self._max_bytes_per_pass,
        )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        logger.info("SQLite space reclaim lane stopped")

    def _run_loop(self) -> None:
        # The first pass only runs after one full interval wait: never inline
        # at startup and never a blocking reclaim during boot.
        if self._stop_event.wait(self._interval):
            return
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception:
                logger.exception("SQLite space reclaim tick failed")
            self._stop_event.wait(self._interval)

    # -- backend detection -------------------------------------------------

    def _supported(self) -> bool:
        return not is_memory_database(self.database_path)

    def _connect(self):
        return SQLiteConnection(self.database_path)

    # -- periodic pass -----------------------------------------------------

    def run_once(self) -> Dict[str, Any]:
        if not self._tick_lock.acquire(timeout=5):
            # Another pass is already running inside this process; report and
            # skip to avoid two concurrent bounded writers on one database.
            return {"supported": self._supported(), "skipped": True}
        try:
            if not self._supported():
                return {
                    "supported": False,
                    "mode": None,
                    "ran": False,
                    "message": (
                        "SQLite page reclaim is not applicable to the in-memory "
                        "Control Plane state: it is nonpersistent, so there is "
                        "no database file to reclaim. Behaviour is unchanged."
                    ),
                }
            result = self._run_pass()
            self._last_result = result
            return result
        finally:
            self._tick_lock.release()

    def _run_pass(self) -> Dict[str, Any]:
        with self._connect() as connection:
            # Short busy window under contention: reclaim yields to the
            # repository writer lane promptly and releases the connection at
            # the end of this block.
            connection.execute(f"PRAGMA busy_timeout = {MAINTENANCE_BUSY_TIMEOUT_MILLISECONDS}")
            mode = int(connection.execute("PRAGMA auto_vacuum").fetchone()[0])
            base = {"supported": True, "mode": mode, "ran": False}
            if mode != AUTO_VACUUM_INCREMENTAL:
                reported = self._report_unprepared_once(mode)
                base["message"] = OFFLINE_PREPARATION_HINT if reported else None
                return base
            page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
            freelist_before = int(connection.execute("PRAGMA freelist_count").fetchone()[0])
            if freelist_before < self._min_free_pages:
                base["free_pages"] = freelist_before
                base["reason"] = "below_threshold"
                return base
        total_pass_cap = self._effective_page_cap(page_size, freelist_before)
        # Sub-batch split: every database touch is its own short-lived
        # connection under the serialized coordinator, released between
        # sub-batches; the total stays bounded by page and byte budgets.
        sub_cap = min(total_pass_cap, SUB_BATCH_MAX_PAGES)
        page_budget = total_pass_cap
        byte_budget = min(self._max_bytes_per_pass, total_pass_cap * page_size)
        pages_returned, sub_batches, attempts = 0, 0, 0
        freelist_now = freelist_before
        try:
            physical_before = os.path.getsize(self.database_path)
        except OSError:
            physical_before = None
        while page_budget >= 1 and byte_budget >= page_size:
            if self._stop_event.is_set():
                break
            with self._connect() as connection:
                connection.execute(f"PRAGMA busy_timeout = {MAINTENANCE_BUSY_TIMEOUT_MILLISECONDS}")
                freelist_now = int(connection.execute("PRAGMA freelist_count").fetchone()[0])
                if freelist_now < self._min_free_pages:
                    break
                cap = min(sub_cap, page_budget, freelist_now, byte_budget // page_size)
                if cap < 1:
                    break
                # One bounded coordinator acquisition: the whole sub-batch
                # refills its remaining cap inside one explicit short write
                # transaction (partial progress per pragma call is repeated
                # into the same acquisition, never a fresh one per page).
                # fetchall() only completes execution of the pragma; the
                # result shape is engine-defined (rowless on some engines)
                # and is never read.
                acquired, attempts_used = self._run_vacuum_sub_batch(
                    connection, cap
                )
                if acquired <= 0:
                    attempts += attempts_used
                    break
                freelist_now -= acquired
            sub_batches += 1
            attempts += attempts_used
            pages_returned += acquired
            page_budget -= acquired
            byte_budget -= acquired * page_size
            # Interruptible, short yield between sub-batches: a stop is
            # observed promptly and the connection/coordinator stays released
            # during the wait (it is closed by the `with` block above).
            if self._stop_event.wait(SUB_BATCH_YIELD_SECONDS):
                break
        try:
            physical_after = os.path.getsize(self.database_path)
            # Positive when the real file shrank (bytes returned to the OS),
            # negative if it grew during the pass: reported raw.
            physical_delta = None if physical_before is None else physical_before - physical_after
        except OSError:
            physical_delta = None
        result = {
            "supported": True,
            "mode": mode,
            "ran": True,
            "page_size": page_size,
            "pages_returned": pages_returned,
            "bytes_returned_estimate": pages_returned * page_size,
            "physical_bytes_shrunk": physical_delta,
            "sub_batches": sub_batches,
            "vacuum_attempts": attempts,
            "sub_batch_max_pages": sub_cap,
            "freelist_before": freelist_before,
            "freelist_after": freelist_now,
            "message": None,
        }
        if pages_returned:
            logger.info(
                "SQLite space reclaim returned %d logical page(s) in %d sub-batch(es) "
                "(%d explicit-transaction vacuum attempt(s); freelist %d -> %d, "
                "~%d bytes page-equivalent, physical file delta %s bytes)",
                pages_returned,
                sub_batches,
                attempts,
                freelist_before,
                freelist_now,
                result["bytes_returned_estimate"],
                result["physical_bytes_shrunk"],
            )
        else:
            logger.debug(
                "SQLite space reclaim pass freed no pages (freelist %d -> %d)",
                freelist_before,
                freelist_now,
            )
        return result

    def _effective_page_cap(self, page_size: int, freelist_before: int) -> int:
        """Numeric page cap tightened by the page_size*pages byte estimate."""
        cap = min(self._max_pages_per_pass, max(freelist_before, 1))
        if page_size * cap > self._max_bytes_per_pass:
            cap = max(self._max_bytes_per_pass // page_size, 1)
        return cap

    def _run_vacuum_sub_batch(self, connection, cap: int):
        """Free up to `cap` pages inside one explicit short write transaction.

        SQLite may return partial progress per `PRAGMA incremental_vacuum`
        call (layout- and version-dependent), so the remaining cap is refilled
        by repeating the pragma while progress is made, measured by the real
        freelist delta inside the transaction (other writers are serialized
        out by BEGIN IMMEDIATE, so the deltas cannot be ascribed to them).
        Bounds: at most one attempt per requested page, zero progress ends the
        sub-batch, a stop also ends it (the transaction commits whatever
        bounded progress was already made), and every error rolls the
        transaction back and propagates. Never a spin: attempts <= cap.
        """
        freelist_prev = int(connection.execute("PRAGMA freelist_count").fetchone()[0])
        remaining = cap
        attempts_allowed = max(cap, 1)
        attempts = freed_total = 0
        connection.execute("BEGIN IMMEDIATE")
        try:
            while attempts < attempts_allowed and remaining >= 1:
                if self._stop_event.is_set():
                    break
                # Execution requires draining the cursor; the result shape is
                # engine-defined (rowless on several engines), so it is only
                # fetched and ignored.
                connection.execute(f"PRAGMA incremental_vacuum({remaining})").fetchall()
                attempts += 1
                freelist_now = int(connection.execute("PRAGMA freelist_count").fetchone()[0])
                freed = freelist_prev - freelist_now
                if freed <= 0:
                    break
                freelist_prev = freelist_now
                freed_total += freed
                remaining -= freed
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        return freed_total, attempts

    def _report_unprepared_once(self, mode: int) -> bool:
        if self._unprepared_reported:
            return False
        self._unprepared_reported = True
        logger.warning("%s (observed mode %d)", OFFLINE_PREPARATION_HINT, mode)
        return True
