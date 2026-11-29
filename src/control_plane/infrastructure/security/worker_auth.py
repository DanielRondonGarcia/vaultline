import json
import math
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import Lock
from uuid import uuid4

from src.control_plane.domain.models import utcnow
from src.control_plane.infrastructure.sqlite_runtime import SQLiteConnection
from src.security.hmac_protocol import digest_secret, verify_request


@dataclass
class Credential:
    worker_id: str
    version: str
    secret_digest: str
    status: str = "active"
    revoked_at: datetime | None = None


@dataclass
class Enrollment:
    worker_id: str
    secret_digest: str
    name: str
    host_name: str
    labels: dict
    expires_at: datetime
    used: bool = False


@dataclass
class EnrollmentAttempt:
    secret_digest: str
    attempt_id: str
    credential_digest: str
    worker_id: str
    credential_version: str
    labels: dict


_ATTEMPT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{12,128}$")

# Signed-request freshness window, inclusive: |now - timestamp| <= 300s.
WORKER_TIMESTAMP_FRESHNESS_SECONDS = 300
# Replay-record retention, strictly longer than twice the freshness window:
# a timestamp may be a full window ahead at intake and still be accepted
# later, so retired evidence must only ever cover requests whose timestamp
# could not pass a fresh validity check.
WORKER_NONCE_RETENTION_SECONDS = 3600
# Fixed batch cap for one bounded keyset retention transaction.
DEFAULT_RETENTION_BATCH = 500
# Hard cap enforced at the repository entry point itself: no caller or
# scheduler can push one unbounded maintenance transaction through.
RETENTION_BATCH_HARD_CAP = 5000
# Chunked DELETE statements stay far below the legacy 999-variable SQLite
# limit for compatibility with older deployed SQLite builds.
_RETENTION_DELETE_CHUNK = 500


def _canonical_utc_iso(sample):
    """Canonical naive UTC ISO timestamp for one wall-clock sample."""
    return datetime.fromtimestamp(sample, tz=timezone.utc).replace(tzinfo=None).isoformat()


def _parse_naive_utc(value):
    """Parse a stored timestamp as naive UTC; None when malformed."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


class EnrollmentRejectedError(ValueError):
    """A bootstrap token rejection carrying a stable machine-readable code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _reject_enrollment(enrollment):
    """Raise the typed rejection for a missing, used, or expired enrollment."""
    if not enrollment:
        raise EnrollmentRejectedError("enrollment_unknown", "unknown worker enrollment token")
    if enrollment.used:
        raise EnrollmentRejectedError("enrollment_used", "worker enrollment token already used")
    if enrollment.expires_at < utcnow():
        raise EnrollmentRejectedError("enrollment_expired", "worker enrollment token expired")


class WorkerAuthState:
    def __init__(self, database_path=None):
        self._lock, self.path = Lock(), database_path if database_path and database_path != ":memory:" else None
        self._credentials, self._nonces, self._enrollments, self._enrollment_attempts = {}, set(), {}, {}
        if self.path:
            self._initialize()

    @contextmanager
    def _db(self):
        db = SQLiteConnection(self.path)
        try:
            yield db
        finally:
            try:
                db.commit()
            finally:
                db.close()

    def _initialize(self):
        with self._db() as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if tables and "dvb_auth_schema" not in tables:
                raise RuntimeError("unsupported persisted state; reset the Control Plane for the new major release")
            db.executescript(
                "CREATE TABLE IF NOT EXISTS dvb_auth_schema (major INTEGER PRIMARY KEY); "
                "CREATE TABLE IF NOT EXISTS worker_credentials (worker_id TEXT, version TEXT, secret_digest TEXT, status TEXT, created_at TEXT, revoked_at TEXT, PRIMARY KEY(worker_id,version)); "
                "CREATE TABLE IF NOT EXISTS worker_nonces (worker_id TEXT, version TEXT, nonce TEXT, seen_at TEXT, PRIMARY KEY(worker_id,version,nonce)); "
                "CREATE TABLE IF NOT EXISTS auth_enrollments (secret_digest TEXT PRIMARY KEY, worker_id TEXT, name TEXT, host_name TEXT, labels_json TEXT, expires_at TEXT, used INTEGER); "
                "CREATE TABLE IF NOT EXISTS auth_enrollment_attempts (secret_digest TEXT PRIMARY KEY, attempt_id TEXT, credential_digest TEXT, worker_id TEXT, credential_version TEXT, labels_json TEXT, created_at TEXT); "
                "CREATE TABLE IF NOT EXISTS worker_nonce_state (id INTEGER PRIMARY KEY CHECK(id=1), floor_ts INTEGER, updated_at TEXT); "
                "INSERT OR IGNORE INTO worker_nonce_state (id, floor_ts, updated_at) VALUES (1, NULL, NULL);"
            )
            attempt_columns = {r[1] for r in db.execute("PRAGMA table_info(auth_enrollment_attempts)")}
            if "labels_json" not in attempt_columns:
                db.execute("ALTER TABLE auth_enrollment_attempts ADD COLUMN labels_json TEXT")
            row = db.execute("SELECT major FROM dvb_auth_schema LIMIT 1").fetchone()
            if row and row[0] != 2:
                raise RuntimeError("unsupported Control Plane schema version")
            db.execute("INSERT OR IGNORE INTO dvb_auth_schema VALUES (2)")

    def _get(self, worker_id, version):
        if self.path:
            with self._db() as db:
                row = db.execute("SELECT * FROM worker_credentials WHERE worker_id=? AND version=?", (worker_id, str(version))).fetchone()
            return Credential(row[0], row[1], row[2], row[3], datetime.fromisoformat(row[5]) if row[5] else None) if row else None
        return self._credentials.get((worker_id, str(version)))

    def _current(self, worker_id):
        if self.path:
            with self._db() as db:
                row = db.execute("SELECT * FROM worker_credentials WHERE worker_id=? AND status='active' ORDER BY CAST(version AS INTEGER) DESC LIMIT 1", (worker_id,)).fetchone()
            return Credential(row[0], row[1], row[2], row[3], datetime.fromisoformat(row[5]) if row and row[5] else None) if row else None
        active = [c for (wid, _), c in self._credentials.items() if wid == worker_id and c.status == "active"]
        return max(active, key=lambda c: int(c.version)) if active else None

    def _save(self, c):
        if self.path:
            with self._db() as db:
                db.execute("INSERT OR REPLACE INTO worker_credentials VALUES (?,?,?,?,?,?)", (c.worker_id, c.version, c.secret_digest, c.status, utcnow().isoformat(), c.revoked_at.isoformat() if c.revoked_at else None))
        else:
            self._credentials[(c.worker_id, c.version)] = c

    def _consume_nonce(self, worker_id, version, nonce, request_ts=None):
        """Atomically claim (worker, version, nonce); False when already seen.

        With a signed ``request_ts`` the claim checks presence, wall-clock
        freshness and the persisted retired-evidence floor inside one SQLite
        write transaction and raises the existing stale error before the
        single insert, so clock rollbacks can never resurrect retired requests
        and rejected claims leave nothing stored.
        """
        if self.path:
            return self._claim_nonce_sqlite(worker_id, str(version), nonce, request_ts)
        return self._claim_nonce_memory(worker_id, str(version), nonce)

    def _claim_nonce_sqlite(self, worker_id, version, nonce, request_ts):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if db.execute(
                    "SELECT 1 FROM worker_nonces WHERE worker_id=? AND version=? AND nonce=?",
                    (worker_id, version, nonce),
                ).fetchone() is not None:
                    # A present record beats the floor at any point: replay.
                    return False
                sample = time.time()
                if request_ts is not None:
                    self._validate_nonce_claim(self._nonce_floor(db), request_ts, sample)
                # Single insert with the validated sample as the canonical
                # seen_at: no provisional write and no per-request update.
                db.execute(
                    "INSERT INTO worker_nonces VALUES (?,?,?,?)",
                    (worker_id, version, nonce, _canonical_utc_iso(sample)),
                )
            except BaseException:
                db.rollback()
                raise
            db.commit()
            return True

    def _claim_nonce_memory(self, worker_id, version, nonce):
        """Base memory-mode behaviour: nonpersistent check+add, timestamps owned
        by the authenticate freshness check. The lock keeps check/add atomic
        without changing observable semantics."""
        with self._lock:
            key = (worker_id, version, nonce)
            if key in self._nonces:
                return False
            self._nonces.add(key)
            return True

    @staticmethod
    def _validate_nonce_claim(floor, request_ts, sample):
        """Fail closed for retired evidence and delayed signed timestamps."""
        if floor is not None and request_ts < floor:
            raise ValueError("stale worker request")
        if abs(sample - request_ts) > WORKER_TIMESTAMP_FRESHNESS_SECONDS:
            raise ValueError("stale worker request")

    @staticmethod
    def _nonce_floor(db):
        """Validated persisted claim floor. None means unstamped; an unreadable
        value fails closed so a corrupted floor can never allow replay."""
        row = db.execute("SELECT floor_ts FROM worker_nonce_state WHERE id=1").fetchone()
        if row is None or row[0] is None:
            return None
        try:
            return int(row[0])
        except (TypeError, ValueError):
            raise RuntimeError("worker nonce floor is unreadable; failing closed")

    def run_nonce_retention_batch(self, cursor=0, now_sample=None, batch_size=DEFAULT_RETENTION_BATCH):
        """Run one bounded keyset batch of nonce-retention maintenance.

        All storage changes (the bounded deletions plus the monotonic floor
        stamp) happen inside a single short write transaction, ordered by the
        existing rowid, with no full scan, no COUNT/SUM and no index build.
        The cutoff is floored to whole seconds BEFORE the strict seen_at
        comparison, so every retired request's timestamp is strictly below the
        stamped floor and floor equality is always safe. Malformed seen_at
        values are never deleted; the returned cursor only advances past
        committed batches and wraps back to the oldest row when the end of the
        table is reached, so no record can starve.
        """
        batch_size = min(max(1, int(batch_size)), RETENTION_BATCH_HARD_CAP)
        now_sample = time.time() if now_sample is None else float(now_sample)
        # Whole-second cutoff alignment is what makes floor equality safe.
        cutoff_seconds = math.floor(now_sample - WORKER_NONCE_RETENTION_SECONDS)
        cutoff_dt = datetime.fromtimestamp(cutoff_seconds, tz=timezone.utc).replace(tzinfo=None)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                rows = db.execute(
                    "SELECT rowid, seen_at FROM worker_nonces WHERE rowid > ? ORDER BY rowid LIMIT ?",
                    (int(cursor), batch_size),
                ).fetchall()
                delete_ids, skipped = [], 0
                for rowid, seen_at in rows:
                    seen = _parse_naive_utc(seen_at)
                    if seen is None:
                        skipped += 1
                        continue
                    if seen < cutoff_dt:
                        delete_ids.append(rowid)
                floor_stamp = None
                if delete_ids:
                    # Chunked DELETEs stay under the legacy SQLite variable
                    # limit; every chunk is inside the same transaction.
                    for start in range(0, len(delete_ids), _RETENTION_DELETE_CHUNK):
                        chunk = delete_ids[start:start + _RETENTION_DELETE_CHUNK]
                        placeholders = ",".join("?" * len(chunk))
                        db.execute(f"DELETE FROM worker_nonces WHERE rowid IN ({placeholders})", chunk)
                    floor_stamp = self._stamp_nonce_floor(
                        db,
                        cutoff_seconds + WORKER_TIMESTAMP_FRESHNESS_SECONDS,
                        _canonical_utc_iso(now_sample),
                    )
                db.commit()
            except BaseException:
                db.rollback()
                raise
        wrapped = len(rows) < batch_size
        return {
            "scanned": len(rows),
            "deleted": len(delete_ids),
            "skipped_malformed": skipped,
            "next_cursor": 0 if wrapped else rows[-1][0],
            "wrapped": wrapped,
            "floor_ts": floor_stamp,
        }

    @staticmethod
    def _stamp_nonce_floor(db, candidate, updated_at):
        """Advance the persisted floor monotonically under the held transaction.
        An unreadable existing floor fails closed instead of being lowered."""
        row = db.execute("SELECT floor_ts FROM worker_nonce_state WHERE id=1").fetchone()
        if row is None:
            raise RuntimeError("worker nonce state row is missing; failing closed")
        current = None
        if row[0] is not None:
            try:
                current = int(row[0])
            except (TypeError, ValueError):
                raise RuntimeError("worker nonce floor is unreadable; failing closed")
        stamp = candidate if current is None else max(current, candidate)
        db.execute("UPDATE worker_nonce_state SET floor_ts=?, updated_at=? WHERE id=1", (stamp, updated_at))
        return stamp

    def create_enrollment(self, name, host_name, labels, secret, worker_id=None, ttl_minutes=30, replace_pending=False):
        if ttl_minutes <= 0 or len((secret or "").encode()) < 32:
            raise ValueError("worker secret and positive TTL are required")
        with self._lock:
            e = Enrollment(worker_id or str(uuid4()), digest_secret(secret), name, host_name, labels or {}, utcnow() + timedelta(minutes=ttl_minutes))
            if replace_pending:
                self._remove_pending_enrollments(e.worker_id)
            if self.path:
                with self._db() as db:
                    db.execute("INSERT OR REPLACE INTO auth_enrollments VALUES (?,?,?,?,?,?,0)", (e.secret_digest, e.worker_id, e.name, e.host_name, json.dumps(e.labels), e.expires_at.isoformat()))
            else:
                self._enrollments[e.secret_digest] = e
        return {"enrollment_id": e.worker_id, "worker_id": e.worker_id, "expires_at": e.expires_at}

    def _remove_pending_enrollments(self, worker_id):
        if self.path:
            with self._db() as db:
                db.execute("DELETE FROM auth_enrollments WHERE worker_id=? AND used=0", (worker_id,))
        else:
            for digest, enrollment in list(self._enrollments.items()):
                if enrollment.worker_id == worker_id and not enrollment.used:
                    self._enrollments.pop(digest, None)

    def complete(self, secret, version="1", labels=None):
        with self._lock:
            e = self._enrollment(digest_secret(secret or ""))
            _reject_enrollment(e)
            current = self._current(e.worker_id)
            if current:
                current.status, current.revoked_at, version = "revoked", utcnow(), str(int(current.version) + 1)
                self._save(current)
            self._mark_used(e.secret_digest)
            self._save(Credential(e.worker_id, str(version), e.secret_digest))
            return {"worker_id": e.worker_id, "credential_version": str(version), "name": e.name, "host_name": e.host_name, "labels": labels or e.labels}

    def complete_v2(self, secret, attempt_id, credential_secret, labels=None):
        credential_digest = self._validate_v2_completion(secret, attempt_id, credential_secret)
        enrollment_digest = digest_secret(secret or "")
        with self._lock:
            if self.path:
                return self._complete_v2_sqlite(enrollment_digest, attempt_id, credential_digest, labels)
            return self._complete_v2_memory(enrollment_digest, attempt_id, credential_digest, labels)

    def _validate_v2_completion(self, secret, attempt_id, credential_secret):
        if len((secret or "").encode()) < 32:
            raise ValueError("invalid worker enrollment request")
        if not isinstance(attempt_id, str) or not _ATTEMPT_ID_RE.fullmatch(attempt_id):
            raise ValueError("invalid worker enrollment request")
        if len((credential_secret or "").encode()) < 32:
            raise ValueError("invalid worker enrollment request")
        return digest_secret(credential_secret)

    def _complete_v2_memory(self, enrollment_digest, attempt_id, credential_digest, labels):
        existing = self._enrollment_attempts.get(enrollment_digest)
        if existing:
            return self._replay_v2_attempt(existing, attempt_id, credential_digest, enrollment_digest, labels)
        e = self._enrollments.get(enrollment_digest)
        _reject_enrollment(e)
        current = self._current(e.worker_id)
        version = str(int(current.version) + 1) if current else "1"
        if current:
            current.status, current.revoked_at = "revoked", utcnow()
            self._save(current)
        e.used = True
        result_labels = labels or e.labels
        self._save(Credential(e.worker_id, version, credential_digest))
        self._enrollment_attempts[enrollment_digest] = EnrollmentAttempt(enrollment_digest, attempt_id, credential_digest, e.worker_id, version, result_labels)
        return {"worker_id": e.worker_id, "credential_version": version, "name": e.name, "host_name": e.host_name, "labels": result_labels}

    def _complete_v2_sqlite(self, enrollment_digest, attempt_id, credential_digest, labels):
        with self._db() as db:
            existing = db.execute("SELECT secret_digest, attempt_id, credential_digest, worker_id, credential_version, labels_json FROM auth_enrollment_attempts WHERE secret_digest=?", (enrollment_digest,)).fetchone()
            if existing:
                return self._replay_v2_attempt(
                    EnrollmentAttempt(existing[0], existing[1], existing[2], existing[3], existing[4], json.loads(existing[5]) if existing[5] else {}),
                    attempt_id,
                    credential_digest,
                    enrollment_digest,
                    labels,
                    db,
                )
            row = db.execute("SELECT * FROM auth_enrollments WHERE secret_digest=?", (enrollment_digest,)).fetchone()
            e = Enrollment(row[1], row[0], row[2], row[3], json.loads(row[4]), datetime.fromisoformat(row[5]), bool(row[6])) if row else None
            _reject_enrollment(e)
            current_row = db.execute("SELECT * FROM worker_credentials WHERE worker_id=? AND status='active' ORDER BY CAST(version AS INTEGER) DESC LIMIT 1", (e.worker_id,)).fetchone()
            version = str(int(current_row[1]) + 1) if current_row else "1"
            if current_row:
                db.execute("UPDATE worker_credentials SET status='revoked', revoked_at=? WHERE worker_id=? AND version=?", (utcnow().isoformat(), e.worker_id, current_row[1]))
            result_labels = labels or e.labels
            db.execute("UPDATE auth_enrollments SET used=1 WHERE secret_digest=? AND used=0", (enrollment_digest,))
            db.execute("INSERT INTO worker_credentials VALUES (?,?,?,?,?,?)", (e.worker_id, version, credential_digest, "active", utcnow().isoformat(), None))
            db.execute(
                "INSERT INTO auth_enrollment_attempts (secret_digest, attempt_id, credential_digest, worker_id, credential_version, labels_json, created_at) VALUES (?,?,?,?,?,?,?)",
                (enrollment_digest, attempt_id, credential_digest, e.worker_id, version, json.dumps(result_labels), utcnow().isoformat()),
            )
            return {"worker_id": e.worker_id, "credential_version": version, "name": e.name, "host_name": e.host_name, "labels": result_labels}

    def _replay_v2_attempt(self, existing, attempt_id, credential_digest, enrollment_digest, labels, db=None):
        if existing.attempt_id != attempt_id or existing.credential_digest != credential_digest:
            raise ValueError("invalid worker enrollment request")
        if db:
            row = db.execute("SELECT * FROM auth_enrollments WHERE secret_digest=?", (enrollment_digest,)).fetchone()
            if not row:
                raise ValueError("invalid worker enrollment request")
            e = Enrollment(row[1], row[0], row[2], row[3], json.loads(row[4]), datetime.fromisoformat(row[5]), bool(row[6]))
        else:
            e = self._enrollments.get(enrollment_digest)
            if not e:
                raise ValueError("invalid worker enrollment request")
        return {"worker_id": existing.worker_id, "credential_version": existing.credential_version, "name": e.name, "host_name": e.host_name, "labels": existing.labels}

    def _enrollment(self, digest):
        if not self.path:
            return self._enrollments.get(digest)
        with self._db() as db:
            row = db.execute("SELECT * FROM auth_enrollments WHERE secret_digest=?", (digest,)).fetchone()
        return Enrollment(row[1], row[0], row[2], row[3], json.loads(row[4]), datetime.fromisoformat(row[5]), bool(row[6])) if row else None

    def _mark_used(self, digest):
        if self.path:
            with self._db() as db:
                (db.execute("UPDATE auth_enrollments SET used=1 WHERE secret_digest=? AND used=0", (digest,)).rowcount == 1) or (_ for _ in ()).throw(ValueError("worker enrollment already used"))
        else:
            self._enrollments[digest].used = True

    def authenticate(self, worker_id, method, path, body, timestamp, nonce, signed_worker_id, version, signature):
        if not worker_id or signed_worker_id != worker_id:
            raise ValueError("worker identity mismatch")
        request_ts = None
        try:
            request_ts = int(timestamp)
        except (TypeError, ValueError):
            request_ts = None
        sample = time.time()
        if request_ts is None or abs(sample - request_ts) > WORKER_TIMESTAMP_FRESHNESS_SECONDS:
            raise ValueError("stale worker request")
        c = self._get(worker_id, version)
        if not c or c.status != "active":
            raise ValueError("worker credential is invalid or revoked")
        if not verify_request(c.secret_digest, signature, method, path, body, timestamp, nonce, worker_id, version):
            raise ValueError("invalid worker signature")
        if not nonce or not self._consume_nonce(worker_id, str(version), nonce, request_ts):
            raise ValueError("replayed worker request")

    def rotate(self, worker_id, secret):
        if len((secret or "").encode()) < 32:
            raise ValueError("worker secret must contain at least 32 bytes")
        c = self._current(worker_id)
        version = str(int(c.version) + 1) if c else "1"
        if c:
            c.status, c.revoked_at = "revoked", utcnow()
            self._save(c)
        self._save(Credential(worker_id, version, digest_secret(secret)))
        return {"worker_id": worker_id, "credential_version": version}

    def revoke(self, worker_id, version=None):
        c = self._get(worker_id, version) if version else self._current(worker_id)
        if not c:
            raise ValueError("worker credential not found")
        c.status, c.revoked_at = "revoked", utcnow()
        self._save(c)
        return {"worker_id": worker_id, "credential_version": c.version, "status": "revoked"}

    def revoke_all(self, worker_id):
        with self._lock:
            now = utcnow()
            if self.path:
                with self._db() as db:
                    updated = db.execute("UPDATE worker_credentials SET status='revoked', revoked_at=? WHERE worker_id=? AND status!='revoked'", (now.isoformat(), worker_id))
                    count = updated.rowcount
            else:
                credentials = [c for (wid, _), c in self._credentials.items() if wid == worker_id and c.status != "revoked"]
                for credential in credentials:
                    credential.status, credential.revoked_at = "revoked", now
                count = len(credentials)
            return {"worker_id": worker_id, "status": "revoked", "credentials_revoked": count}

    def delete_worker(self, worker_id):
        with self._lock:
            if self.path:
                with self._db() as db:
                    revoked = db.execute("SELECT COUNT(*) FROM worker_credentials WHERE worker_id=?", (worker_id,)).fetchone()[0]
                    db.execute("DELETE FROM worker_credentials WHERE worker_id=?", (worker_id,))
                    db.execute("DELETE FROM worker_nonces WHERE worker_id=?", (worker_id,))
                    db.execute("DELETE FROM auth_enrollments WHERE worker_id=?", (worker_id,))
                    db.execute("DELETE FROM auth_enrollment_attempts WHERE worker_id=?", (worker_id,))
                return {"worker_id": worker_id, "credentials_revoked": revoked}
            credential_keys = [key for key in self._credentials if key[0] == worker_id]
            for key in credential_keys:
                self._credentials.pop(key, None)
            self._nonces = {key for key in self._nonces if key[0] != worker_id}
            enrollment_keys = [digest for digest, enrollment in self._enrollments.items() if enrollment.worker_id == worker_id]
            for digest in enrollment_keys:
                self._enrollments.pop(digest, None)
                self._enrollment_attempts.pop(digest, None)
            return {"worker_id": worker_id, "credentials_revoked": len(credential_keys)}
