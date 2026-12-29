"""Publish only portable Git refs from a disposable Restic restore."""
import os
import re
import tempfile
from urllib.parse import urlsplit

from .git_mirror import BackupError, GitSource, child_environment


class Occupied(BackupError):
    pass


class PublicationUnconfirmed(BackupError):
    pass


def _address(source):
    url = urlsplit(source.url)
    port = url.port or (22 if url.scheme == "ssh" else 443)
    path = url.path
    if url.hostname in ("github.com", "dev.azure.com"):
        path = path.casefold()
        if url.hostname == "github.com":
            path = path.removesuffix(".git")
    return url.scheme, url.hostname, port, path


def destination(origin, provider, repository):
    if not isinstance(repository, str) or (provider != "generic" and repository.lower().endswith(".git")):
        raise ValueError("Expected a repository name")
    target = GitSource(provider, repository)
    if _address(target) == _address(origin):
        raise ValueError("Choose a different repository")
    return target


class GitTransfer:
    def __init__(self, budget, mirror, target, env):
        self.budget = budget
        self.env = env
        local = child_environment()
        local.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                     GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
        # Never run network commands with the original mirror's config or hooks.
        original = ["git", "-C", str(mirror)]
        raw = budget.run(original + ["for-each-ref", "--format=%(objectname) %(refname)",
                                     "refs/heads", "refs/tags"], local, capture=True, limit=1024**2)
        self.refs = {}
        for line in raw.decode("utf-8").splitlines():
            oid, ref = line.split(" ", 1)
            if not re.fullmatch("[a-f0-9]{40}", oid) or not ref.startswith(("refs/heads/", "refs/tags/")):
                raise BackupError("Invalid portable reference")
            self.refs[ref] = oid
        self.head = budget.run(original + ["symbolic-ref", "HEAD"], local, capture=True).decode().strip()
        if self.head not in self.refs or not self.head.startswith("refs/heads/"):
            raise BackupError("No default branch in snapshot")
        if (mirror / "objects/info/alternates").exists():
            raise BackupError("External Git objects are not supported")
        clean = mirror.parent / "publish.git"
        clean.mkdir()
        (mirror / "objects").rename(clean / "objects")
        if (mirror / "lfs/objects").is_dir():
            (clean / "lfs").mkdir()
            (mirror / "lfs/objects").rename(clean / "lfs/objects")
        self.git = ["git", "-C", str(clean)]
        budget.run(self.git + ["init", "--bare"], local)
        with tempfile.TemporaryFile() as stream:
            for ref, oid in self.refs.items():
                stream.write(f"create {ref} {oid}\n".encode())
            stream.seek(0)
            budget.run(self.git + ["update-ref", "--stdin"], local, stdin=stream)
        budget.run(self.git + ["symbolic-ref", "HEAD", self.head], local)
        budget.run(self.git + ["remote", "add", "destination", target.url], local)
        if target.url.startswith("https://"):
            endpoint = target.url + "/info/lfs"
            for key, value in (("lfs.pushurl", endpoint), ("remote.destination.lfspushurl", endpoint),
                               ("lfs.allowincompletepush", "false"), ("lfs.skipdownloaderrors", "false")):
                budget.run(self.git + ["config", key, value], local)
        names = [self.head] + sorted(set(self.refs) - {self.head})
        # Empty expected values impose create-only semantics even after a concurrent push.
        self.push = ["push", "--no-verify", "--no-follow-tags", "--recurse-submodules=no"]
        self.push.extend("--force-with-lease=" + ref + ":" for ref in names)
        self.push.extend(["destination", *(ref + ":" + ref for ref in names)])
        if sum(len(arg.encode()) + 1 for arg in self.push) > (24000 if os.name == "nt" else 512000):
            raise BackupError("Too many references for a single push")

    def _remote(self):
        raw = self.budget.run(self.git + ["ls-remote", "--refs", "destination"], self.env,
                              capture=True, limit=2 * 1024**2)
        return {ref: oid for oid, ref in (line.split("\t", 1) for line in raw.decode().splitlines())}

    def _empty(self):
        if self._remote():
            raise Occupied("Non-empty destination")

    def validate(self):
        self._empty()
        self.budget.run(self.git + ["push", "--dry-run", *self.push[1:]], self.env)
        branches = sum(ref.startswith("refs/heads/") for ref in self.refs)
        return {"branches": branches, "tags": len(self.refs) - branches,
                "branch": self.head.removeprefix("refs/heads/")}

    def publish(self):
        self._empty()
        try:
            self.budget.run(self.git + ["lfs", "push", "--all", "destination"], self.env)
            self._empty()
            self.budget.run(self.git + self.push, self.env)
            if self._remote() != self.refs:
                raise BackupError("Remote references differ")
        except (BackupError, OSError, ValueError) as error:
            raise PublicationUnconfirmed("Check destination before retrying") from error
