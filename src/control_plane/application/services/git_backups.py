"""Single-process, bounded Git backup lane for operator-defined repositories."""
import json
import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Lock, RLock

from src.control_plane.infrastructure.git_access import access, bound_fields
from src.control_plane.infrastructure.git_mirror import BackupError, Budget, GitSource
from src.control_plane.infrastructure.git_snapshot import snapshot
from src.control_plane.infrastructure.git_recovery import GitRecovery
from .scheduler_service import cron_matches, _parse_cron_expression
from .git_storage import GitStorage
from .git_cross_restore import GitCrossRestore, READ_SCOPES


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
    def load(cls, path, service=None):
        if not path:
            return None
        return cls(json.loads(absolute(path).read_text(encoding="utf-8-sig")), service)

    def __init__(self, config, service=None):
        self.cache = absolute(config["cache"])
        dest = password = self.destination = None
        if "repository" in config or "password_file" in config:
            dest = absolute(config.get("repository"))
            password = absolute(config.get("password_file"))
            if self.cache.is_relative_to(dest) or dest.is_relative_to(self.cache) or password.is_relative_to(self.cache):
                raise ValueError("Git cache must be separate from credentials and destination")
            self.destination = {"RESTIC_REPOSITORY": str(dest), "RESTIC_PASSWORD_FILE": str(password)}
        self.service = service
        self.storage = GitStorage(service, self.cache, self.destination)
        self.cross = GitCrossRestore(self, service)
        self.bindings = {}
        self.seconds = positive(config.get("timeout_seconds", 1800))
        self.limit = positive(config.get("max_cache_bytes", 10 * 1024**3))
        self.sources = {}
        self.status = {}
        self.last = {}
        self.catalog_path = None
        self.credentials = {}
        self.managed = {}
        if "catalog_dir" in config:
            directory = absolute(config["catalog_dir"])
            if directory.is_relative_to(self.cache) or (dest and directory.is_relative_to(dest)):
                raise ValueError("Catalog must be outside cache and backup storage")
            self.catalog_path = directory / "git-sources.json"
            for alias, entry in config.get("credentials", {}).items():
                if not re.fullmatch("[A-Za-z0-9_-]{1,64}", alias) or entry["provider"] not in ("github", "azure"):
                    raise ValueError("Invalid Git credential alias")
                token = absolute(entry["token_file"])
                if token.is_relative_to(self.cache) or token == self.catalog_path:
                    raise ValueError("Invalid Git credential path")
                self.credentials[alias] = (entry["provider"], token)
            if self.catalog_path == password or self.catalog_path.is_symlink():
                raise ValueError("Invalid Git catalog path")
        if len(config["sources"]) > 100 or (not self.catalog_path and not config["sources"]):
            raise ValueError("Invalid Git source count")
        for item in config["sources"]:
            name = item["id"]
            if not re.fullmatch("[A-Za-z0-9_-]{1,64}", name) or name in self.sources:
                raise ValueError("Invalid or duplicate Git source id")
            source = GitSource(item["provider"], item["repository"])
            source.snapshot_scope = source.key + ":" + name
            cron = item.get("cron")
            if cron is not None:
                _parse_cron_expression(cron)
            token = absolute(item["token_file"]) if "token_file" in item else None
            if token and (token.is_relative_to(self.cache) or token == self.catalog_path):
                raise ValueError("Keep credentials outside the Git cache")
            if item["provider"] == "azure" and not token:
                raise ValueError("Azure Repos requires a read-only token file")
            if source.provider == "generic":
                if token or not item.get("credential"):
                    raise ValueError("Generic Git requires a Vaultline read secret")
                token = item["credential"]
            self.sources[name] = source, token, cron
            self.bindings[name] = self._binding(item)
            self.status[name] = self._idle(item)
        if self.catalog_path and self.catalog_path.exists():
            for item in json.loads(self.catalog_path.read_text(encoding="utf-8")):
                source = self._validate(item)
                if item["id"] in self.sources or len(self.sources) >= 100:
                    raise ValueError("Duplicate or excess Git source")
                self._install(item, source)
        self.lock = RLock()
        self.io = Lock()
        self.reading = None
        self.closing = False
        self.cancel = Event()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cp-git")

    @staticmethod
    def _idle(item):
        return {"id": item["id"], "provider": item["provider"], "repository": item["repository"],
                "cron": item.get("cron"), "state": "idle"}

    def _validate(self, item):
        fields = {"id", "provider", "repository", "cron", "credential"}
        if set(item) - {"storage_profile_id", "retention_policy_id"} != fields:
            raise ValueError("Invalid fields")
        if not all(isinstance(item[key], str) for key in ("id", "provider", "repository", "credential")):
            raise ValueError("Invalid fields")
        if not re.fullmatch("[A-Za-z0-9_-]{1,64}", item["id"]):
            raise ValueError("Invalid identifier")
        source = GitSource(item["provider"], item["repository"])
        item["repository"] = source.repository
        source.snapshot_scope = source.key + ":" + item["id"]
        cron = item["cron"]
        if cron is not None:
            if not isinstance(cron, str) or len(cron) > 128:
                raise ValueError("Invalid cron")
            _parse_cron_expression(cron)
        token = None
        if source.provider == "generic":
            if not item["credential"]:
                raise ValueError("Missing Git secret")
            token = item["credential"]
        elif item["credential"].startswith("secret:"):
            token = item["credential"].removeprefix("secret:")
        elif item["credential"] or item["provider"] == "azure":
            credential = self.credentials.get(item["credential"])
            if not credential or credential[0] != item["provider"]:
                raise ValueError("Invalid credential")
            token = credential[1]
        return source, token, cron

    def _read_secret(self, source, secret_id):
        if not self.service:
            raise ValueError("Missing secret service")
        secret = self.service.get_secret(secret_id)
        if secret.secret_type != "generic" or READ_SCOPES.get(secret.scope) != source.provider:
            raise ValueError("Invalid Git read secret")
        value = self.service.secret_codec.decrypt(secret.ciphertext)
        if source.provider == "generic":
            bound_fields(source, value)
        else:
            value = value.strip()
            if not value or any(c.isspace() for c in value):
                raise ValueError("Invalid Git token")
        return value

    def _binding(self, item):
        fields = ("storage_profile_id", "retention_policy_id")
        if any(item.get(k) is not None and (not isinstance(item[k], str) or not item[k]) for k in fields):
            raise ValueError("Invalid Git binding")
        if not item.get("storage_profile_id") and not self.destination:
            raise ValueError("Missing Git storage profile")
        return tuple(item.get(k) for k in fields)

    def _install(self, item, source):
        name = item["id"]
        self.bindings[name] = self._binding(item)
        self.managed[name] = dict(item)
        self.sources[name] = source
        self.status[name] = self._idle(item)

    def catalog(self):
        profiles, policies = self.storage.options()
        secrets = self.service.list_secrets() if self.service else []
        restore_credentials = self.cross.credentials(secrets)
        readers = [{"alias": s.id if READ_SCOPES[s.scope] == "generic" else "secret:" + s.id,
                    "name": s.name, "provider": READ_SCOPES[s.scope]} for s in secrets
                   if s.secret_type == "generic" and s.scope in READ_SCOPES]
        with self.lock:
            return {"enabled": bool(self.catalog_path), "items": list(self.managed.values()),
                    "restore_credentials": restore_credentials,
                    "storage_profiles": profiles, "retention_policies": policies,
                    "legacy": bool(self.destination),
                    "credentials": [{"alias": key, "provider": value[0]}
                                    for key, value in self.credentials.items()] + readers}

    def change(self, body):
        item = dict(body)
        action = item.pop("action", None)
        name = item.get("id")
        if action not in ("create", "update", "delete") or not isinstance(name, str):
            raise ValueError("Invalid action")
        with self.lock:
            if not self.catalog_path or self.closing or self.reading == name:
                return False
            if action == "create":
                if name in self.sources or len(self.sources) >= 100:
                    return False
            elif name not in self.managed or self.status[name]["state"] in ("queued", "running"):
                return False
            updated = self.managed.copy()
            if action == "delete":
                if set(item) != {"id"}:
                    raise ValueError("Invalid fields")
                del updated[name]
            else:
                source = self._validate(item)
                if isinstance(source[1], str):
                    self._read_secret(source[0], source[1])
                profile, policy = self._binding(item)
                self.storage.resolve(profile, source[0].key)
                self.storage.retention(policy, source[0].snapshot_scope)
                updated[name] = item
            folder = self.catalog_path.parent
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            temp = tempfile.NamedTemporaryFile(mode="w", dir=folder, delete=False, encoding="utf-8")
            try:
                with temp:
                    json.dump(list(updated.values()), temp, indent=2)
                    temp.flush()
                    os.fsync(temp.fileno())
                os.replace(temp.name, self.catalog_path)
            finally:
                Path(temp.name).unlink(missing_ok=True)
            if action == "delete":
                del self.managed[name], self.sources[name], self.status[name]
                del self.bindings[name]
                self.last.pop(name, None)
            else:
                self._install(item, source)
            return True

    def listing(self):
        profiles, policies = self.storage.options()
        stores = {p["id"]: p["name"] for p in profiles}
        rules = {p["id"]: p["name"] for p in policies}
        with self.lock:
            result = []
            for name, row in self.status.items():
                profile, policy = self.bindings[name]
                result.append(dict(row, storage_name=stores.get(profile, "Local" if not profile else None),
                                   policy_name=rules.get(policy, "—" if not policy else None),
                                   has_profile=bool(profile), legacy_available=bool(profile and self.destination)))
            return result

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
        with self.lock:
            for name, (_, _, cron) in self.sources.items():
                if cron and cron_matches(cron, now):
                    self.submit(name, now)

    @contextmanager
    def recovery(self, name, storage):
        # Allow the previous HTTP response to finish closing its staging tree.
        if not self.io.acquire(timeout=1):
            raise BlockingIOError
        try:
            with self.lock:
                source = self.sources[name][0]
                profile = self.bindings[name][0]
                if storage == "legacy" and profile and self.destination:
                    profile = None
                elif storage != "current":
                    raise LookupError
                self.reading = name
                unique = sum(s.key == source.key for s, _, _ in self.sources.values()) == 1
            self.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
            budget = Budget(self.cache, self.seconds, self.limit, self.cancel)
            with self.storage.destination(profile, source.key) as destination:
                yield GitRecovery(source, budget, destination, include_legacy=unique)
        finally:
            with self.lock:
                self.reading = None
            self.io.release()

    def _execute(self, name):
        with self.io:
            self._backup(name)

    def _token(self, source, reference):
        if isinstance(reference, str):
            return self._read_secret(source, reference)
        if reference is None:
            return ""
        token = reference.read_text(encoding="utf-8").strip()
        if not token:
            raise BackupError("empty credential")
        return token

    def check_connection(self, body):
        if not isinstance(body, dict) or set(body) != {"provider", "repository", "credential"}:
            raise ValueError("Invalid fields")
        source, reference, _ = self._validate(dict(body, id="probe", cron=None))
        if not self.io.acquire(blocking=False):
            raise BlockingIOError
        try:
            token = self._token(source, reference)
            with tempfile.TemporaryDirectory(prefix="git-check-") as work, access(source, token) as env:
                budget = Budget(Path(work), min(self.seconds, 20), self.limit, self.cancel)
                budget.run(["git", "ls-remote", "--", source.url, "HEAD"], env)
            return {"repository": source.repository}
        finally:
            self.io.release()

    def _backup(self, name):
        source, reference, _ = self.sources[name]
        with self.lock:
            self.status[name].update(state="running", updated_at=utc_now())
        try:
            token = self._token(source, reference)
            self.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
            budget = Budget(self.cache, self.seconds, self.limit, self.cancel)
            profile, policy = self.bindings[name]
            command = self.storage.retention(policy, source.snapshot_scope)
            with self.storage.destination(profile, source.key) as destination:
                result = snapshot(source, token, budget, destination)
                if command:
                    try:
                        self.storage.forget(budget, destination, command)
                    except Exception:
                        with self.lock:
                            self.status[name].update(state="failed", snapshot_id=result,
                                error="Snapshot saved; retention failed", updated_at=utc_now())
                        return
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
