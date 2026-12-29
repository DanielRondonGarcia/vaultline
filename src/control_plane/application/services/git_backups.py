"""Single-process, bounded Git backup lane for operator-defined repositories."""
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Lock

from src.control_plane.infrastructure.git_mirror import BackupError, Budget, GitSource
from src.control_plane.infrastructure.git_snapshot import snapshot
from .scheduler_service import cron_matches, _parse_cron_expression


def absolute(value):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError("Expected absolute Git backup path")
    return Path(value).resolve()


def positive(value):
    if type(value) is not int or not 0 < value <= 2**53:
        raise ValueError("Expected positive integer Git backup limit")
    return value


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class GitBackups:
    @classmethod
    def load(cls, path):
        if not path:
            return None
        return cls(json.loads(absolute(path).read_text(encoding="utf-8-sig")))

    def __init__(self, config):
        self.cache = absolute(config["cache"])
        dest = absolute(config["repository"])
        password = absolute(config["password_file"])
        if self.cache.is_relative_to(dest) or dest.is_relative_to(self.cache) or password.is_relative_to(self.cache):
            raise ValueError("Git cache must be separate from credentials and destination")
        self.destination = {"RESTIC_REPOSITORY": str(dest), "RESTIC_PASSWORD_FILE": str(password)}
        self.seconds = positive(config.get("timeout_seconds", 1800))
        self.limit = positive(config.get("max_cache_bytes", 10 * 1024**3))
        self.sources = {}
        self.status = {}
        self.last = {}
        if not 1 <= len(config["sources"]) <= 100:
            raise ValueError("Configure between 1 and 100 Git sources")
        for item in config["sources"]:
            name = item["id"]
            if not re.fullmatch("[A-Za-z0-9_-]{1,64}", name) or name in self.sources:
                raise ValueError("Invalid or duplicate Git source id")
            source = GitSource(item["provider"], item["repository"])
            cron = item.get("cron")
            if cron is not None:
                _parse_cron_expression(cron)
            token = absolute(item["token_file"]) if "token_file" in item else None
            if token and token.is_relative_to(self.cache):
                raise ValueError("Keep credentials outside the Git cache")
            if item["provider"] == "azure" and not token:
                raise ValueError("Azure Repos requires a read-only token file")
            self.sources[name] = source, token, cron
            self.status[name] = {"id": name, "provider": item["provider"], "cron": cron, "state": "idle"}
        self.lock = Lock()
        self.closing = False
        self.cancel = Event()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cp-git")

    def listing(self):
        with self.lock:
            return [dict(row) for row in self.status.values()]

    def submit(self, name, scheduled_at=None):
        with self.lock:
            row = self.status[name]
            if self.closing or row["state"] in ("queued", "running"):
                return None
            if scheduled_at is not None:
                if self.last.get(name) == scheduled_at:
                    return None
                self.last[name] = scheduled_at
            row.update(state="queued", snapshot_id=None, error=None, updated_at=utc_now())
            self.executor.submit(self._execute, name)
            return dict(row)

    def tick(self, now):
        for name, (_, _, cron) in self.sources.items():
            if cron and cron_matches(cron, now):
                self.submit(name, now)

    def _execute(self, name):
        source, token_file, _ = self.sources[name]
        with self.lock:
            self.status[name].update(state="running", updated_at=utc_now())
        try:
            token = token_file.read_text(encoding="utf-8").strip() if token_file else ""
            if token_file and not token:
                raise BackupError("empty credential")
            self.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
            budget = Budget(self.cache, self.seconds, self.limit, self.cancel)
            result = snapshot(source, token, budget, self.destination)
        except BackupError as exc:
            outcome = {"state": "failed", "error": str(exc)}
        except Exception:
            outcome = {"state": "failed", "error": "Git backup execution failed"}
        else:
            outcome = {"state": "success", "snapshot_id": result}
        with self.lock:
            self.status[name].update(outcome, updated_at=utc_now())

    def stop(self, *, cancel=False):
        with self.lock:
            self.closing = True
        if cancel:
            self.cancel.set()
        self.executor.shutdown(wait=True, cancel_futures=cancel)
