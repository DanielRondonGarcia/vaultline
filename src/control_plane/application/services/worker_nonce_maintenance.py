"""T1 S1 bounded worker nonce retention: stoppable periodic maintenance lane.

Runs only against the persistent (SQLite) worker auth state; the in-memory
mode is nonpersistent and reports itself unsupported, with no behaviour
change. It is deliberately separate from the scheduler, the request lanes and
the job-log lane:

- every pass is at most a fixed number of bounded keyset batches, each a short
  write transaction ordered by the existing rowid over `worker_nonces`
  (`WHERE rowid > ? ORDER BY rowid LIMIT ?`) with a hard batch cap enforced at
  the storage entry point: no full scan, no COUNT/SUM, no time index, no
  index build, no startup backfill and no candidate work in authenticated
  worker requests; with the default cadence (4 batches of up to 2,000 rows
  every 30s) the retirement rate is bounded near 267 rows/s, roughly 6-7
  ideal days for a ~141M-row legacy backlog (real wall clock is longer under
  IO and lock contention), and operators can tune the environment variables;
- each batch deletes only records whose parsed `seen_at` is older than the
  one-hour retention window (strictly longer than twice the ±300s freshness
  window) and stamps the persisted monotonic claim floor atomically, so any
  clock rollback keeps retired requests rejected (fail closed);
- malformed `seen_at` values are never deleted, and a wrapped rowid cursor
  revisits them instead of starving;
- nothing here rewrites base auth storage, changes connection settings or
  returns disk space automatically: freed pages are reused by SQLite only.
"""

import logging
import os
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

from src.control_plane.infrastructure.security.worker_auth import (
    WORKER_NONCE_RETENTION_SECONDS,
    WORKER_TIMESTAMP_FRESHNESS_SECONDS,
)

logger = logging.getLogger(__name__)

DEFAULT_MAINTENANCE_INTERVAL_SECONDS = 30
MIN_MAINTENANCE_INTERVAL_SECONDS = 30
MAX_MAINTENANCE_INTERVAL_SECONDS = 86400
# Nonce rows are tiny, so the batch cap is generous while every batch stays a
# short bounded transaction under the shared SQLite busy timeout. Defaults
# bound the lane at <= 4 x 2000 rows every 30s (an upper bound of ~267
# retired rows/s), enough to keep up with the observed ~15.7 nonce/s growth
# and to drain a ~141M-row legacy backlog in roughly 6-7 ideal days (the real
# wall clock is longer under IO and lock contention); operators can slow or
# speed it with the environment variables below.
DEFAULT_BATCH_SIZE = 2000
MAX_BATCH_ROWS = 5000
# Bounded batches per pass; the next tick keeps draining if work remains.
MAX_BATCHES_PER_PASS = 4
# Short interruptible yield between the batches of one pass: keeps the lane
# from holding the writer back-to-back while pass work stays bounded.
BATCH_YIELD_SECONDS = 0.05
INTERVAL_ENV = "CONTROL_PLANE_WORKER_NONCE_MAINTENANCE_INTERVAL_SECONDS"
BATCH_SIZE_ENV = "CONTROL_PLANE_WORKER_NONCE_MAINTENANCE_BATCH_SIZE"


def maintenance_interval_seconds_from_env() -> int:
    raw = os.environ.get(INTERVAL_ENV, "").strip()
    if not raw:
        return DEFAULT_MAINTENANCE_INTERVAL_SECONDS
    try:
        value = int(raw)
    except ValueError:
        logger.warning(
            "Ignoring invalid %s=%r; using the %ss default",
            INTERVAL_ENV,
            raw,
            DEFAULT_MAINTENANCE_INTERVAL_SECONDS,
        )
        return DEFAULT_MAINTENANCE_INTERVAL_SECONDS
    if value < MIN_MAINTENANCE_INTERVAL_SECONDS:
        logger.warning(
            "Clamping %s=%d to the %ss minimum",
            INTERVAL_ENV,
            value,
            MIN_MAINTENANCE_INTERVAL_SECONDS,
        )
        return MIN_MAINTENANCE_INTERVAL_SECONDS
    if value > MAX_MAINTENANCE_INTERVAL_SECONDS:
        return MAX_MAINTENANCE_INTERVAL_SECONDS
    return value


def _bound_batch_size(value: Optional[int]) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return DEFAULT_BATCH_SIZE
    return min(value, MAX_BATCH_ROWS)


class WorkerNonceMaintenanceService:
    """Stoppable lightweight periodic expiry thread for replay records."""

    def __init__(self, worker_auth, interval_seconds=None, batch_size: Optional[int] = None, now_fn=None):
        self._worker_auth = worker_auth
        self._interval = maintenance_interval_seconds_from_env() if interval_seconds is None else float(interval_seconds)
        self._batch_size = _bound_batch_size(batch_size)
        self._now_fn = now_fn or time.time
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        # One pass at a time: the periodic thread and an explicit run_once
        # never overlap on the same SQLite writer lane.
        self._tick_lock = threading.Lock()
        self._cursor = 0
        self._last_run_at: Optional[datetime] = None
        self._last_result: Optional[Dict[str, Any]] = None

    # -- lifecycle ---------------------------------------------------------

    @property
    def interval_seconds(self) -> float:
        return self._interval

    @property
    def batch_size(self) -> int:
        return self._batch_size

    @property
    def last_result(self) -> Optional[Dict[str, Any]]:
        return self._last_result

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="cp-worker-nonce-maintenance")
        self._thread.start()
        logger.info(
            "Worker nonce retention lane started (interval=%ss, batch cap=%d; retention window %ss, freshness window %ss)",
            self._interval,
            self._batch_size,
            WORKER_NONCE_RETENTION_SECONDS,
            WORKER_TIMESTAMP_FRESHNESS_SECONDS,
        )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        logger.info("Worker nonce retention lane stopped")

    def _run_loop(self) -> None:
        # The first pass only runs after one full interval wait: never inline
        # at startup and never as a blocking scan.
        if self._stop_event.wait(self._interval):
            return
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception:
                logger.exception("Worker nonce retention tick failed")
            self._stop_event.wait(self._interval)

    # -- backend detection -------------------------------------------------

    def _supported(self) -> bool:
        return bool(getattr(self._worker_auth, "path", None))

    # -- periodic pass -----------------------------------------------------

    def run_once(self, now_sample=None) -> Dict[str, Any]:
        if not self._tick_lock.acquire(timeout=5):
            # Another pass is already running inside this process; report and
            # skip to avoid two concurrent bounded writers on one database.
            return {"supported": self._supported(), "skipped": True}
        try:
            if not self._supported():
                return {
                    "supported": False,
                    "message": (
                        "Worker nonce retention is not applicable to the "
                        "in-memory auth state: it is nonpersistent, so there "
                        "are no replay records to bound. Authentication "
                        "behaviour is unchanged."
                    ),
                }
            result = self._run_pass(self._now_fn() if now_sample is None else now_sample)
            self._last_run_at = datetime.fromtimestamp(self._now_fn()).isoformat()
            self._last_result = result
            return result
        finally:
            self._tick_lock.release()

    def _run_pass(self, now_sample: float) -> Dict[str, Any]:
        """At most MAX_BATCHES_PER_PASS bounded keyset batches, then yield."""
        deleted, batches, skipped, wrapped = 0, 0, 0, False
        cursor = self._cursor
        for _ in range(MAX_BATCHES_PER_PASS):
            if self._stop_event.is_set():
                break
            batch = self._worker_auth.run_nonce_retention_batch(
                cursor=cursor, now_sample=now_sample, batch_size=self._batch_size
            )
            batches += 1
            deleted += batch["deleted"]
            skipped += batch["skipped_malformed"]
            cursor = batch["next_cursor"]
            wrapped = batch["wrapped"]
            if wrapped:
                break
            # Interruptible short yield between batches of the same pass.
            if self._stop_event.wait(BATCH_YIELD_SECONDS):
                break
        self._cursor = cursor
        result: Dict[str, Any] = {
            "supported": True,
            "batches": batches,
            "deleted": deleted,
            "skipped_malformed": skipped,
            "wrapped": wrapped,
            "cursor": cursor,
            "message": None,
        }
        if deleted:
            # Operational phase text, throttled to passes that retired records.
            logger.info(
                "Worker nonce retention deleted %d expired replay record(s) in %d bounded batch(es); "
                "%d malformed record(s) left intact",
                deleted,
                batches,
                skipped,
            )
        else:
            # Caught up: nothing to retire, so the lane keeps backing off at
            # its interval and stays out of the SQLite writer's way.
            logger.debug(
                "Worker nonce retention pass found nothing to retire (%d batch(es), %d malformed record(s) seen)",
                batches,
                skipped,
            )
        return result
