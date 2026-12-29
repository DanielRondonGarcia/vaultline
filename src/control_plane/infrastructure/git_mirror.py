"""Control Plane Git acquisition. No working tree, inherited credentials or shell."""
import base64
import hashlib
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from .git_access import access, generic_url


class BackupError(Exception):
    """Only fixed diagnostic codes may cross the API boundary."""


def child_environment():
    return {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "LANG")
            if key in os.environ}


def _clone_name(provider, value):
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError("Invalid Git address")
    if provider == "generic" or "://" not in value:
        return value
    if any(c in value for c in "\r\n\t?#") or not value.startswith("https://"):
        raise ValueError("Expected a clean HTTPS clone URL")
    url = urlsplit(value)
    parts = [unquote(p, errors="strict") for p in url.path.removesuffix("/").split("/")[1:]]
    if any("/" in part for part in parts):
        raise ValueError("Invalid path component")
    if provider == "github" and url.netloc.lower() == "github.com" and len(parts) == 2:
        return "/".join(parts).removesuffix(".git")
    if provider == "azure" and len(parts) == 4 and parts[2] == "_git":
        org, project, _, repo = parts
        if url.netloc.lower() in ("dev.azure.com", org.lower() + "@dev.azure.com"):
            return "/".join((org, project, repo))
    raise ValueError("Unexpected clone URL for provider")


class GitSource:
    def __init__(self, provider: str, repository: str):
        self.repository = repository = _clone_name(provider, repository)
        parts = repository.split("/")
        if provider == "generic":
            self.url = generic_url(repository)
        elif not all(re.fullmatch(r"[A-Za-z0-9_. -]{1,150}", part)
                   and part.strip(" .") and part == part.strip() for part in parts):
            raise ValueError("Invalid Git repository name")
        elif provider == "github" and len(parts) == 2 and " " not in repository:
            self.url = f"https://github.com/{repository}.git"
        elif provider == "azure" and len(parts) == 3:
            org, project, repo = map(quote, parts)
            self.url = f"https://dev.azure.com/{org}/{project}/_git/{repo}"
        else:
            raise ValueError("Expected github owner/repo or azure organization/project/repo")
        self.key = hashlib.sha256(self.url.encode()).hexdigest()
        self.provider = provider
        # Mirrors share URL cache bytes, never the lifecycle of a catalog entry.
        self.snapshot_scope = self.key

    def environment(self, token: str, *, username="vaultline"):
        env = child_environment()
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https",
                   GIT_LFS_SKIP_SMUDGE="1", GIT_NO_REPLACE_OBJECTS="1")
        options = {
            "credential.helper": "", "http.followRedirects": "false",
            "core.hooksPath": os.devnull, "gc.auto": "0", "pack.threads": "1",
            "fetch.fsckObjects": "true", "lfs.concurrenttransfers": "2",
            "lfs.url": self.url if self.url.startswith("ssh://") else self.url + "/info/lfs",
            "lfs.skipdownloaderrors": "false",
        }
        if token:
            auth = base64.b64encode(f"{username}:{token}".encode()).decode()
            options[f"http.{self.url}.extraHeader"] = "Authorization: Basic " + auth
        env["GIT_CONFIG_COUNT"] = str(len(options))
        for index, (key, value) in enumerate(options.items()):
            env[f"GIT_CONFIG_KEY_{index}"] = key
            env[f"GIT_CONFIG_VALUE_{index}"] = value
        return env


class Budget:
    """One wall clock deadline across Git, LFS and Restic; single cache owner."""
    def __init__(self, root: Path, seconds: float, max_bytes: int, stop=None):
        self.root = root
        self.deadline = time.monotonic() + seconds
        self.max_bytes = max_bytes
        self.stop = stop

    def check(self):
        if self.stop is not None and self.stop.is_set():
            raise BackupError("cancelled")
        if time.monotonic() >= self.deadline:
            raise BackupError("timeout")
        used = 0
        for folder, _, files in os.walk(self.root):
            for name in files:
                try:
                    used += os.stat(os.path.join(folder, name), follow_symlinks=False).st_size
                except FileNotFoundError:
                    continue  # packfiles can be renamed during fetch
                if used > self.max_bytes:
                    raise BackupError("cache quota exceeded")

    def run(self, args, env, *, capture=False, limit=None, stdin=None):
        self.check()
        with tempfile.TemporaryFile() as output:
            with subprocess.Popen(
                args, cwd=self.root, env=env, start_new_session=os.name == "posix",
                stdin=stdin if stdin is not None else subprocess.DEVNULL,
                stdout=output if capture else subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as process:
                try:
                    while True:
                        try:
                            process.wait(timeout=max(0.01, min(2, self.deadline - time.monotonic())))
                            break
                        except subprocess.TimeoutExpired:
                            self.check()
                finally:
                    if process.poll() is None:
                        if os.name == "posix":
                            os.killpg(process.pid, signal.SIGKILL)
                        else:
                            process.kill()
                self.check()
                if process.returncode:
                    raise BackupError(f"{args[0]} failed")
                if capture:
                    if limit:
                        if output.tell() > limit:
                            raise BackupError("Output limit exceeded")
                        output.seek(0)
                        return output.read(limit)
                    # Restic emits the summary last, after optional progress events.
                    output.seek(max(0, output.tell() - 65536))
                    return output.read(65536)


def _refresh_head(git, url, budget, env):
    # The mirror refspec only covers refs/*, not the remote's symbolic HEAD.
    lines = budget.run(git + ["ls-remote", "--symref", url, "HEAD"], env, capture=True).splitlines()
    if not lines:
        if budget.run(git + ["for-each-ref", "--count=1", "refs/heads"], env, capture=True):
            raise BackupError("missing remote HEAD")
        return  # Empty repository.
    match = re.fullmatch(rb"ref: (refs/heads/[^\s]+)\tHEAD", lines[0])
    if not match or len(lines) != 2:
        raise BackupError("invalid remote HEAD")
    branch = match[1].decode("utf-8")
    oid = budget.run(git + ["rev-parse", "--verify", branch], env, capture=True).strip()
    if lines[1] != oid + b"\tHEAD":
        raise BackupError("remote HEAD changed during fetch")
    budget.run(git + ["symbolic-ref", "HEAD", branch], env)


def _retry_readonly_file(function, path, error):
    if (os.name != "nt" or function not in (os.unlink, os.remove)
            or not isinstance(error[1], PermissionError) or os.path.islink(path)):
        raise error[1]
    os.chmod(path, stat.S_IWRITE)
    function(path)


def acquire(source: GitSource, token: str, budget: Budget) -> Path:
    with access(source, token) as env:
        return _acquire(source, env, budget)


def _acquire(source, env, budget):
    mirror = budget.root / (source.key + ".git")
    if mirror.is_symlink():
        raise BackupError("invalid cache")
    git = ["git", "-C", str(mirror)]
    try:
        if not mirror.exists():
            budget.run(["git", "clone", "--mirror", "--", source.url, str(mirror)], env)
        else:
            budget.run(git + ["fetch", "--prune", "--no-recurse-submodules",
                              source.url, "+refs/*:refs/*"], env)
            _refresh_head(git, source.url, budget, env)
        budget.run(git + ["lfs", "fetch", "--all", "origin"], env)
        return mirror
    except Exception:
        # Interrupted fetches can leave stale locks. Never reuse a partial mirror.
        if mirror.is_dir():
            shutil.rmtree(mirror, onerror=_retry_readonly_file)
        raise
