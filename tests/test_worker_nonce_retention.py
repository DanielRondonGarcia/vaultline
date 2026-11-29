"""T1 S1 bounded worker nonce retention.

Covers the replay-window guarantee: expired signed-request nonce records are
retired in bounded keyset batches, a persisted monotonic floor fails closed
for retired evidence under clock rollback, and the existing signed
authentication surface behaves exactly as before.
"""

import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from src.control_plane.application.services import worker_nonce_maintenance as nonce_lane
from src.control_plane.application.services.worker_nonce_maintenance import WorkerNonceMaintenanceService
from src.control_plane.domain.models import utcnow
from src.control_plane.infrastructure.security import worker_auth as worker_auth_module
from src.control_plane.infrastructure.security.worker_auth import WorkerAuthState
from src.control_plane.main import ControlPlaneApplication, run_control_plane
from src.security.hmac_protocol import digest_secret, sign_request

FRESH = worker_auth_module.WORKER_TIMESTAMP_FRESHNESS_SECONDS
RETENTION = worker_auth_module.WORKER_NONCE_RETENTION_SECONDS
WORKER_PATH = "/api/v1/workers/worker-1/jobs"
SECRET = "s" * 32
T0 = 2_000_000_000

# The exact 4.3.0 auth storage layout, used to build genuine legacy databases.
LEGACY_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS dvb_auth_schema (major INTEGER PRIMARY KEY); "
    "CREATE TABLE IF NOT EXISTS worker_credentials (worker_id TEXT, version TEXT, secret_digest TEXT, "
    "status TEXT, created_at TEXT, revoked_at TEXT, PRIMARY KEY(worker_id,version)); "
    "CREATE TABLE IF NOT EXISTS worker_nonces (worker_id TEXT, version TEXT, nonce TEXT, seen_at TEXT, "
    "PRIMARY KEY(worker_id,version,nonce)); "
    "CREATE TABLE IF NOT EXISTS auth_enrollments (secret_digest TEXT PRIMARY KEY, worker_id TEXT, name TEXT, "
    "host_name TEXT, labels_json TEXT, expires_at TEXT, used INTEGER); "
    "CREATE TABLE IF NOT EXISTS auth_enrollment_attempts (secret_digest TEXT PRIMARY KEY, attempt_id TEXT, "
    "credential_digest TEXT, worker_id TEXT, credential_version TEXT, labels_json TEXT, created_at TEXT);"
)


class _Clock:
    """Deterministic replacement for time.time(): yields scripted samples."""

    def __init__(self, *samples):
        self.samples = list(samples)
        self.index = 0

    def __call__(self):
        sample = self.samples[min(self.index, len(self.samples) - 1)]
        self.index += 1
        return sample


def _naive_utc(seconds):
    return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(tzinfo=None)


def _iso(dt):
    return dt.replace(tzinfo=None).isoformat()


def _legacy_db(path, nonce_rows=(), credential=True):
    """Build a genuine 4.3.0 auth database (before this change existed)."""
    db = sqlite3.connect(path)
    try:
        db.executescript(LEGACY_SCHEMA)
        db.execute("INSERT INTO dvb_auth_schema VALUES (2)")
        if credential:
            db.execute(
                "INSERT INTO worker_credentials VALUES ('worker-1','1',?,'active',?,NULL)",
                (digest_secret(SECRET), utcnow().isoformat()),
            )
        for row in nonce_rows:
            db.execute("INSERT INTO worker_nonces VALUES (?,?,?,?)", tuple(row))
        db.commit()
    finally:
        db.close()


def _nonce_rows(path):
    db = sqlite3.connect(path)
    try:
        return db.execute("SELECT rowid, worker_id, nonce, seen_at FROM worker_nonces ORDER BY rowid").fetchall()
    finally:
        db.close()


def _floor(path):
    db = sqlite3.connect(path)
    try:
        row = db.execute("SELECT floor_ts FROM worker_nonce_state WHERE id=1").fetchone()
    finally:
        db.close()
    return None if row is None else row[0]


def _enrolled_sqlite(path):
    state = WorkerAuthState(path)
    state.create_enrollment("worker", "host", {}, SECRET, "worker-1")
    state.complete(SECRET)
    return state


def _authenticate(state, ts, nonce, secret=SECRET, version="1"):
    timestamp = str(ts)
    signature = sign_request(digest_secret(secret), "POST", WORKER_PATH, b"", timestamp, nonce, "worker-1", version)
    state.authenticate("worker-1", "POST", WORKER_PATH, b"", timestamp, nonce, "worker-1", version, signature)


# -- retention rule (S1) ------------------------------------------------------


def test_retention_batch_deletes_only_expired_and_stamps_floor(tmp_path):
    path = str(tmp_path / "control-plane.db")
    _legacy_db(path, nonce_rows=[
        ("w0", "1", "gone-1", _iso(_naive_utc(T0) - timedelta(hours=2))),
        ("w0", "1", "kept-recent", _iso(_naive_utc(T0) - timedelta(minutes=5))),
        ("w0", "1", "bad", "not-a-timestamp"),
    ])
    state = WorkerAuthState(path)

    batch = state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=100)

    assert batch["deleted"] == 1
    assert batch["scanned"] == 3
    assert batch["skipped_malformed"] == 1
    assert {row[2] for row in _nonce_rows(path)} == {"kept-recent", "bad"}
    # Retention is strictly longer than twice the ±300s freshness window.
    assert batch["floor_ts"] == int(T0) - RETENTION + FRESH
    assert _floor(path) == int(T0) - RETENTION + FRESH


def test_keyset_batches_advance_and_wrap_within_the_batch_cap(tmp_path):
    path = str(tmp_path / "control-plane.db")
    _legacy_db(path, nonce_rows=[
        ("w0", "1", f"n{index}", _iso(_naive_utc(T0) - timedelta(hours=2))) for index in range(10)
    ])
    state = WorkerAuthState(path)

    total, cursor, wrapped = 0, 0, False
    for _ in range(5):
        batch = state.run_nonce_retention_batch(cursor=cursor, now_sample=T0, batch_size=4)
        total += batch["deleted"]
        cursor = batch["next_cursor"]
        wrapped = batch["wrapped"]
        if wrapped:
            break

    # Each batch is bounded (`WHERE rowid > ? ORDER BY rowid LIMIT ?`), the
    # cursor advances over committed batches and wraps back to the oldest row.
    assert total == 10
    assert wrapped and cursor == 0
    assert _nonce_rows(path) == []


def test_floor_stamp_is_monotonic_under_clock_rollback(tmp_path):
    path = str(tmp_path / "control-plane.db")
    _legacy_db(path, nonce_rows=[("w0", "1", "early", _iso(_naive_utc(T0) - timedelta(hours=2)))])
    state = WorkerAuthState(path)
    first = state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=10)
    assert first["floor_ts"] == int(T0) - RETENTION + FRESH

    # The clock rolled back two hours; a newer retirement must not lower the
    # persisted floor.
    db = sqlite3.connect(path)
    try:
        db.execute(
            "INSERT INTO worker_nonces VALUES ('w1','1','older',?)",
            (_iso(_naive_utc(T0 - 7200) - timedelta(hours=2)),),
        )
        db.commit()
    finally:
        db.close()
    second = state.run_nonce_retention_batch(cursor=0, now_sample=T0 - 7200, batch_size=10)

    assert second["deleted"] == 1
    assert second["floor_ts"] == first["floor_ts"]
    assert _floor(path) == first["floor_ts"]


def test_reused_rowid_records_are_retired_after_wrap(tmp_path):
    path = str(tmp_path / "control-plane.db")
    _legacy_db(path)
    state = WorkerAuthState(path)
    expired = _iso(_naive_utc(T0) - timedelta(hours=2))
    db = sqlite3.connect(path)
    try:
        db.execute("INSERT INTO worker_nonces (rowid, worker_id, version, nonce, seen_at) VALUES (1,'w0','1','a',?)", (expired,))
        db.commit()
    finally:
        db.close()
    assert state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=1)["deleted"] == 1

    # Simulate rowid reuse: a new record lands on the just-freed rowid, i.e.
    # behind the cursor, and must still be retired after the next wrap.
    try:
        db = sqlite3.connect(path)
        db.execute("INSERT INTO worker_nonces (rowid, worker_id, version, nonce, seen_at) VALUES (1,'w0','1','b',?)", (expired,))
        db.commit()
        batch = state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=1)
        assert batch["deleted"] == 1
    finally:
        db.close()


def test_malformed_seen_at_survives_every_batch(tmp_path):
    path = str(tmp_path / "control-plane.db")
    bad_values = ("garbage", None, "0")
    _legacy_db(path, nonce_rows=[
        ("w0", "1", "gone-1", _iso(_naive_utc(T0) - timedelta(hours=2))),
        ("w0", "1", "bad-1", bad_values[0]),
        ("w0", "1", "bad-2", bad_values[1]),
        ("w0", "1", "bad-3", bad_values[2]),  # lexically sorts far in the past
        ("w0", "1", "gone-2", _iso(_naive_utc(T0) - timedelta(hours=3))),
    ])
    state = WorkerAuthState(path)

    batch = state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=10)

    # Malformed timestamps are never deleted and never block the cursor.
    assert batch["deleted"] == 2
    assert batch["skipped_malformed"] == 3
    survivors = {row[2]: row[3] for row in _nonce_rows(path)}
    assert set(survivors) == {"bad-1", "bad-2", "bad-3"}
    assert all(survivors[f"bad-{index}"] == value for index, value in zip((1, 2, 3), bad_values))
    follow_up = state.run_nonce_retention_batch(cursor=batch["next_cursor"], now_sample=T0, batch_size=10)
    assert follow_up["wrapped"], "the wrapped cursor revisits malformed records instead of starving"
    assert follow_up["deleted"] == 0


# -- replay-safety under clock rollback ---------------------------------------


def test_retired_nonce_replay_is_rejected_after_clock_rollback(tmp_path, monkeypatch):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)
    clock = _Clock(T0)
    monkeypatch.setattr(worker_auth_module.time, "time", clock)
    _authenticate(state, T0, "replay-later")
    assert len(_nonce_rows(path)) == 1

    # Two hours later (virtual clock) the record ages out; retirement stamps
    # the floor atomically: cutoff = T0 + 7200 - 3600, floor = cutoff + 300.
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(T0 + 7200))
    batch = state.run_nonce_retention_batch(cursor=0, now_sample=T0 + 7200, batch_size=10)
    assert batch["deleted"] == 1
    assert batch["floor_ts"] == int(T0) + 7200 - RETENTION + FRESH
    assert _nonce_rows(path) == []
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(T0))

    # Replay of the retired request with the clock rolled back to T0 fails
    # closed with the existing stale error, and is rejected again by a fresh
    # instance reading the same database (restart / other instances).
    for worker_auth_state in (state, WorkerAuthState(path)):
        with pytest.raises(ValueError) as excinfo:
            _authenticate(worker_auth_state, T0, "replay-later")
        assert str(excinfo.value) == "stale worker request"
    assert _nonce_rows(path) == []

    # Fresh traffic that outruns the floor and the freshness window is served.
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(T0 + 7200))
    _authenticate(state, T0 + 7200, "fresh-after")
    assert len(_nonce_rows(path)) == 1


def test_duplicate_nonce_is_replayed_at_any_point(tmp_path):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)
    db = sqlite3.connect(path)
    try:
        # An unrelated old record retires at T0, so a floor exists.
        db.execute(
            "INSERT INTO worker_nonces VALUES ('w0','1','old',?)",
            (_iso(_naive_utc(T0) - timedelta(hours=2)),),
        )
        db.commit()
    finally:
        db.close()
    clock = _Clock(T0)
    original_time = time.time
    worker_auth_module.time.time = clock
    try:
        _authenticate(state, T0, "dup")
        with pytest.raises(ValueError) as excinfo:
            _authenticate(state, T0, "dup")
        assert str(excinfo.value) == "replayed worker request"

        batch = state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=10)
        assert batch["deleted"] == 1  # only the unrelated old record
        assert batch["floor_ts"] == int(T0) - RETENTION + FRESH

        # A present record beats the floor at any point: replay, not stale.
        with pytest.raises(ValueError) as excinfo:
            _authenticate(state, T0, "dup")
        assert str(excinfo.value) == "replayed worker request"
        assert [row[2] for row in _nonce_rows(path)] == ["dup"]
    finally:
        worker_auth_module.time.time = original_time


def test_freshness_window_boundary_is_inclusive(tmp_path):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)
    clock = _Clock(T0)
    original_time = time.time
    worker_auth_module.time.time = clock
    try:
        _authenticate(state, T0 + FRESH, "future-edge")
        with pytest.raises(ValueError) as excinfo:
            _authenticate(state, T0 + FRESH + 1, "future-over")
        assert str(excinfo.value) == "stale worker request"
        _authenticate(state, T0 - FRESH, "past-edge")
        with pytest.raises(ValueError):
            _authenticate(state, T0 - FRESH - 1, "past-over")
    finally:
        worker_auth_module.time.time = original_time
    assert {row[2] for row in _nonce_rows(path)} == {"future-edge", "past-edge"}


def test_delayed_freshness_is_rechecked_after_the_transaction_is_acquired(tmp_path, monkeypatch):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)

    # First sample passes, the in-transaction recheck sees a delayed clock.
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(T0, T0 + 1000))
    with pytest.raises(ValueError) as excinfo:
        _authenticate(state, T0, "crossing-txn")
    assert str(excinfo.value) == "stale worker request"
    assert _nonce_rows(path) == [], "a rejected claim leaves no stored nonce"

    # The same nonce then claims exactly once under a consistent clock, and
    # the stored seen_at comes from the one in-transaction validation sample.
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(T0 + 1000, T0 + 1000))
    _authenticate(state, T0 + 1000, "crossing-txn")
    assert [row[3] for row in _nonce_rows(path)] == [_iso(_naive_utc(T0 + 1000))]
    with pytest.raises(ValueError) as excinfo:
        _authenticate(state, T0 + 1000, "crossing-txn")
    assert str(excinfo.value) == "replayed worker request"


# -- preserved authentication surface -----------------------------------------


def test_signed_auth_error_surface_is_unchanged(tmp_path, monkeypatch):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(T0))

    _authenticate(state, T0, "ok")
    with pytest.raises(ValueError) as excinfo:
        state.authenticate("worker-1", "POST", WORKER_PATH, b"", str(T0), "n", "other", "1", "x")
    assert str(excinfo.value) == "worker identity mismatch"
    with pytest.raises(ValueError) as excinfo:
        _authenticate(state, "not-a-number", "non-int")
    assert str(excinfo.value) == "stale worker request"
    with pytest.raises(ValueError) as excinfo:
        _authenticate(state, T0, "unknown-cred", version="9")
    assert str(excinfo.value) == "worker credential is invalid or revoked"
    timestamp = str(T0)
    signature = sign_request(digest_secret(SECRET), "POST", WORKER_PATH, b"", timestamp, "bad-sig", "worker-1", "1")
    with pytest.raises(ValueError) as excinfo:
        state.authenticate("worker-1", "POST", WORKER_PATH, b"", timestamp, "bad-sig", "worker-1", "1", signature[:-1])
    assert str(excinfo.value) == "invalid worker signature"
    empty_signature = sign_request(digest_secret(SECRET), "POST", WORKER_PATH, b"", timestamp, "", "worker-1", "1")
    with pytest.raises(ValueError) as excinfo:
        state.authenticate("worker-1", "POST", WORKER_PATH, b"", timestamp, "", "worker-1", "1", empty_signature)
    assert str(excinfo.value) == "replayed worker request"


def test_consume_nonce_direct_api_is_preserved(tmp_path):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)
    assert state._consume_nonce("worker-1", "1", "n") is True
    assert state._consume_nonce("worker-1", "1", "n") is False
    # A stamped floor must not affect claims that carry no signed timestamp.
    db = sqlite3.connect(path)
    try:
        db.execute("INSERT INTO worker_nonces VALUES ('w0','1','old',?)", (_iso(_naive_utc(T0) - timedelta(hours=2)),))
        db.commit()
    finally:
        db.close()
    state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=10)
    assert state._consume_nonce("worker-1", "1", "n2") is True


def test_worker_deletion_still_removes_nonce_records(tmp_path):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)
    _authenticate(state, int(time.time()), "doomed")
    assert len(_nonce_rows(path)) == 1
    state.delete_worker("worker-1")
    assert _nonce_rows(path) == []

    memory_state = WorkerAuthState()
    memory_state.create_enrollment("worker", "host", {}, SECRET, "worker-1")
    memory_state.complete(SECRET)
    original_time = time.time
    try:
        worker_auth_module.time.time = _Clock(T0, T0, T0, T0)
        _authenticate(memory_state, T0, "memory-doomed")
        with pytest.raises(ValueError):
            _authenticate(memory_state, T0, "memory-doomed")
        memory_state.delete_worker("worker-1")
        assert not memory_state._nonces
    finally:
        worker_auth_module.time.time = original_time


# -- genuine legacy upgrade: no startup scan, index or rewrite -----------------


def test_upgrade_from_genuine_legacy_table_is_passive(tmp_path):
    path = str(tmp_path / "control-plane.db")
    _legacy_db(path, nonce_rows=[
        ("w0", "1", f"expired-{index}", _iso(_naive_utc(T0) - timedelta(hours=2))) for index in range(4)
    ] + [
        ("w0", "1", f"recent-{index}", _iso(_naive_utc(T0) - timedelta(minutes=5))) for index in range(2)
    ])
    state = WorkerAuthState(path)

    # No startup backfill: every seeded record survives initialization.
    assert len(_nonce_rows(path)) == 6
    # No new index and no rewrite of worker_nonces (rowids keep their order).
    db = sqlite3.connect(path)
    try:
        assert db.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='worker_nonces'"
        ).fetchall() == [("sqlite_autoindex_worker_nonces_1",)], "no index beyond the legacy primary key"
        assert [row[0] for row in _nonce_rows(path)] == [1, 2, 3, 4, 5, 6]
        assert db.execute("SELECT floor_ts FROM worker_nonce_state WHERE id=1").fetchone() == (None,)
    finally:
        db.close()
    # Signed authentication still works against the legacy database.
    _authenticate(state, int(time.time()), "legacy-fresh")
    assert len(_nonce_rows(path)) == 7


# -- maintenance lane lifecycle ------------------------------------------------


def test_maintenance_lane_starts_waits_and_stops(tmp_path):
    path = str(tmp_path / "control-plane.db")
    state = WorkerAuthState(path)
    real_expired = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=2)
    db = sqlite3.connect(path)
    try:
        for index in range(9):
            db.execute("INSERT INTO worker_nonces VALUES ('w0','1',?,?)", (f"n{index}", _iso(real_expired)))
        db.commit()
    finally:
        db.close()
    service = WorkerNonceMaintenanceService(state, interval_seconds=0.05, batch_size=4)
    service.start()
    deadline = time.monotonic() + 10
    while service.last_result is None and time.monotonic() < deadline:
        time.sleep(0.02)
    service.stop()

    result = service.last_result
    assert result["supported"] is True
    # One pass is at most MAX_BATCHES_PER_PASS bounded batches (4+4+1 for nine
    # expired records at batch size 4) and deletes all of them.
    assert result["deleted"] == 9
    assert result["batches"] == 3
    assert result["wrapped"] is True


def test_maintenance_lane_is_not_applicable_in_memory_mode():
    service = WorkerNonceMaintenanceService(WorkerAuthState(), interval_seconds=30)
    result = service.run_once()
    assert result["supported"] is False
    assert "message" in result


def test_lane_defaults_and_interval_env_are_validated(monkeypatch):
    monkeypatch.setenv("CONTROL_PLANE_WORKER_NONCE_MAINTENANCE_INTERVAL_SECONDS", "-3")
    assert nonce_lane.maintenance_interval_seconds_from_env() == 30
    monkeypatch.setenv("CONTROL_PLANE_WORKER_NONCE_MAINTENANCE_INTERVAL_SECONDS", "bogus")
    assert nonce_lane.maintenance_interval_seconds_from_env() == 30
    # Conservative bounded defaults keep up with the observed write rate
    # (<= 4 x 2000 rows every 30s, an upper bound of ~267 retired rows/s).
    service = WorkerNonceMaintenanceService(WorkerAuthState())
    assert service.interval_seconds == 30
    assert service.batch_size == 2000


# -- memory mode keeps its base (nonpersistent) behaviour ---------------------


def test_memory_mode_keeps_base_claim_behavior():
    state = WorkerAuthState()
    assert state._consume_nonce("worker-1", "1", "n") is True
    assert state._consume_nonce("worker-1", "1", "n") is False
    # Timestamps are owned by the authenticate freshness check only: the
    # nonpersistent claim neither validates a floor nor prunes per request.
    assert state._consume_nonce("worker-1", "1", "n2", 0) is True
    assert state._consume_nonce("worker-1", "1", "n3", 10 ** 12) is True


# -- fractional cutoffs and fail-closed floor ----------------------------------


def test_fractional_cutoff_is_aligned_and_boundary_replay_fails_closed(tmp_path, monkeypatch):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)
    second = 2_000_000_000
    db = sqlite3.connect(path)
    try:
        db.execute("INSERT INTO worker_nonces VALUES ('w0','1','old',?)", (_iso(_naive_utc(second - 100)),))
        db.commit()
    finally:
        db.close()

    # Toy signed request at the future edge: ts = second + 300 is still
    # accepted by a clock sample in the subsecond window second + 0.2.
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(second + 0.2, second + 0.2))
    _authenticate(state, second + 300, "edge")
    edge_seen = _iso(_naive_utc(second + 0.2))

    # A fractional sample must align the cutoff to whole seconds BEFORE the
    # strict comparison: the boundary row in that same second is kept and the
    # stamped floor is exactly the aligned cutoff + skew.
    batch1 = state.run_nonce_retention_batch(cursor=0, now_sample=second + RETENTION + 0.25, batch_size=10)
    assert batch1["deleted"] == 1
    assert batch1["floor_ts"] == second + FRESH
    assert [row[3] for row in _nonce_rows(path)] == [edge_seen]

    # Evidence still present: a replay of the captured request stays a replay.
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(second + 0.2, second + 0.2))
    with pytest.raises(ValueError) as excinfo:
        _authenticate(state, second + 300, "edge")
    assert str(excinfo.value) == "replayed worker request"

    batch2 = state.run_nonce_retention_batch(
        cursor=batch1["next_cursor"], now_sample=second + RETENTION + 1.25, batch_size=10
    )
    assert batch2["deleted"] == 1
    assert batch2["floor_ts"] == second + FRESH + 1
    assert _nonce_rows(path) == []

    # System time rolled back: the retired boundary request fails closed on
    # this instance and on a fresh one reading the same database.
    for claim_state in (state, WorkerAuthState(path)):
        monkeypatch.setattr(worker_auth_module.time, "time", _Clock(second + 0.2, second + 0.2))
        with pytest.raises(ValueError) as excinfo:
            _authenticate(claim_state, second + 300, "edge")
        assert str(excinfo.value) == "stale worker request"
    assert _nonce_rows(path) == []

    # One below a floor and the floor equality itself are only reachable while
    # the evidence is still present; once a batch retires that evidence, the
    # advanced floor rejects the equality too.
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(second + 1.2, second + 1.2))
    _authenticate(state, second + 301, "edge-next")  # ts == floor: not retired yet
    batch3 = state.run_nonce_retention_batch(cursor=0, now_sample=second + RETENTION + 2.25, batch_size=10)
    assert batch3["deleted"] == 1 and batch3["floor_ts"] == second + FRESH + 2
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(second + 1.2, second + 1.2))
    with pytest.raises(ValueError) as excinfo:
        _authenticate(state, second + 301, "edge-next")
    assert str(excinfo.value) == "stale worker request"

    # Fresh traffic at the advanced clock keeps working (no over-rejection).
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(second + 3601.25, second + 3601.25))
    _authenticate(state, int(second + 3601.25), "fresh-now")


def test_batch_cap_is_enforced_at_repository_entry(tmp_path):
    path = str(tmp_path / "control-plane.db")
    _legacy_db(path)
    expired = _iso(_naive_utc(T0) - timedelta(hours=2))
    db = sqlite3.connect(path)
    try:
        db.executemany(
            "INSERT INTO worker_nonces VALUES ('w0','1',?,?)",
            [(f"n{index}", expired) for index in range(5005)],
        )
        db.commit()
    finally:
        db.close()
    state = WorkerAuthState(path)

    # The repository clamps any requested batch to the hard cap itself, so no
    # scheduler (or caller) can push one unbounded transaction through.
    batch = state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=10 ** 9)
    assert batch["scanned"] == worker_auth_module.RETENTION_BATCH_HARD_CAP
    assert batch["deleted"] == batch["scanned"]
    assert batch["next_cursor"] == worker_auth_module.RETENTION_BATCH_HARD_CAP
    assert batch["wrapped"] is False
    follow_up = state.run_nonce_retention_batch(cursor=batch["next_cursor"], now_sample=T0, batch_size=10 ** 9)
    assert follow_up["deleted"] == 5 and follow_up["wrapped"] is True
    assert _nonce_rows(path) == []


def test_malformed_persisted_floor_fails_closed(tmp_path, monkeypatch):
    path = str(tmp_path / "control-plane.db")
    state = _enrolled_sqlite(path)
    db = sqlite3.connect(path)
    try:
        db.execute("UPDATE worker_nonce_state SET floor_ts='not-an-integer' WHERE id=1")
        db.execute("INSERT INTO worker_nonces VALUES ('w0','1','old',?)", (_iso(_naive_utc(T0) - timedelta(hours=2)),))
        db.commit()
    finally:
        db.close()

    # Claims fail closed instead of quietly ignoring the unreadable floor.
    monkeypatch.setattr(worker_auth_module.time, "time", _Clock(T0, T0))
    with pytest.raises(RuntimeError):
        _authenticate(state, T0, "blocked")
    assert [row[2] for row in _nonce_rows(path)] == ["old"]
    # The timestamp-less direct API never touches the floor and still works.
    assert state._consume_nonce("worker-1", "1", "direct") is True

    # The stamp side fails closed too and leaves every row intact.
    with pytest.raises(RuntimeError):
        state.run_nonce_retention_batch(cursor=0, now_sample=T0, batch_size=100)
    assert {row[2] for row in _nonce_rows(path)} == {"old", "direct"}


class _SpyNonceLane(WorkerNonceMaintenanceService):
    """Records that the lane started only after the server socket was bound."""

    def __init__(self):
        super().__init__(WorkerAuthState(), interval_seconds=3600)
        self._app_ref = []
        self.started, self.stopped, self.started_after_binding = False, False, False

    def start(self):
        self.started = True
        self.started_after_binding = getattr(self._app_ref[0], "server", None) is not None
        super().start()

    def stop(self):
        self.stopped = True
        super().stop()


def test_nonce_lane_starts_after_binding_and_stops():
    app = ControlPlaneApplication(auth_service=None, control_plane_service=None)
    spy = _SpyNonceLane()
    spy._app_ref.append(app)
    app.worker_nonce_maintenance = spy
    thread = threading.Thread(target=run_control_plane, args=(app, "127.0.0.1", 0), daemon=True)
    thread_crash = []

    def _runner():
        try:
            run_control_plane(app, "127.0.0.1", 0)
        except BaseException as exc:  # surface startup crash as a test failure
            thread_crash.append(exc)

    thread = threading.Thread(target=_runner, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while (getattr(app, "server", None) is None or not spy.started) and time.monotonic() < deadline:
            time.sleep(0.02)
        app.server.shutdown()
        thread.join(timeout=10)
    finally:
        assert thread_crash == []
        assert spy.started and spy.started_after_binding
        assert spy.stopped and not thread.is_alive()
