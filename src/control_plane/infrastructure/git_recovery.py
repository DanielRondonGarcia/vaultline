"""Point-in-time reads. Resolve full IDs under a fixed Git host and source tag."""
import hashlib
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile

from .git_mirror import BackupError, child_environment


class GitRecovery:
    def __init__(self, source, budget, destination, include_legacy=False):
        self.budget = budget
        self.source = source
        self.include_legacy = include_legacy
        self.env = dict(child_environment(), **destination, GOMAXPROCS="2")

    def history(self):
        tags = ["git:" + self.source.snapshot_scope]
        if self.include_legacy and self.source.snapshot_scope != self.source.key:
            tags.append("git:" + self.source.key)
        command = ["restic", "--no-cache", "snapshots", "--json", "--host", "vaultline-git"]
        for tag in tags:
            command.extend(["--tag", tag])
        raw = self.budget.run(command, self.env, capture=True, limit=8 * 1024**2)
        items = []
        for record in json.loads(raw):
            if (record.get("hostname") != "vaultline-git" or record.get("tags") not in [[tag] for tag in tags]
                    or not re.fullmatch("[a-f0-9]{64}", record["id"])):
                continue
            items.append({"id": record["id"], "time": record["time"]})
        return sorted(items, key=lambda row: datetime.fromisoformat(row["time"]), reverse=True)

    def restore(self, ref, stage):
        rows = self.history()
        selected = next((row for row in rows if ref in ("latest", row["id"])), None)
        if not selected:
            raise LookupError("Snapshot not found")
        self.budget.run(["restic", "--no-cache", "restore", selected["id"], "--target", str(stage)],
                        self.env)
        mirrors = list(stage.rglob(self.source.key + ".git"))
        if len(mirrors) != 1 or not mirrors[0].is_dir():
            raise BackupError("Unexpected snapshot layout")
        for folder, dirs, files in os.walk(stage):
            if any((Path(folder) / name).is_symlink() for name in dirs + files):
                raise BackupError("Unsafe mirror layout")
        mirror = mirrors[0]
        self.git(mirror, "fsck", "--full")
        return selected["id"], mirror

    def git(self, mirror, *args):
        env = child_environment()
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
        self.budget.run(["git", "-C", str(mirror), "-c", "core.hooksPath=" + os.devnull,
                         *args], env)

    def publish(self, mirror, name, sid):
        folder = self.budget.root / "restored"
        if folder.is_symlink():
            raise BackupError("Invalid restore directory")
        folder.mkdir(exist_ok=True, mode=0o700)
        directory = f"{name}-{sid[:12]}-{uuid4().hex}.git"
        mirror.rename(folder / directory)
        return directory

    def archive(self, stage, mirror, name, kind):
        output = stage / "download.zip"
        self.next_check = time.monotonic()
        self.remaining = self.budget.max_bytes
        with ZipFile(output, "x", compression=ZIP_DEFLATED, allowZip64=True) as archive:
            if kind == "mirror":
                for path in mirror.rglob("*"):
                    if path.is_file():
                        entry = name + ".git/" + path.relative_to(mirror).as_posix()
                        with path.open("rb") as file:
                            self._copy(archive, entry, file)
            else:
                tree = stage / "tree.zip"
                self.git(mirror, "archive", "--format=zip", "-0", "--output=" + str(tree), "HEAD")
                with ZipFile(tree) as files:
                    for entry in files.infolist():
                        if entry.is_dir():
                            continue
                        filename = entry.filename
                        if (filename.startswith("/") or "\\" in filename or ":" in filename
                                or ".." in filename.split("/")):
                            raise BackupError("Invalid Git path")
                        oid = None
                        if entry.file_size <= 1024:
                            pointer = files.read(entry)
                            if pointer.startswith(b"version https://git-lfs.github.com/spec/v1\n"):
                                oid = re.search(rb"(?m)^oid sha256:([0-9a-f]{64})$", pointer)
                        if oid:
                            digest = oid[1].decode()
                            blob = mirror / "lfs" / "objects" / digest[:2] / digest[2:4] / digest
                            with blob.open("rb") as file:
                                self._copy(archive, filename, file, digest)
                        else:
                            with files.open(entry) as file:
                                self._copy(archive, filename, file)
        self.budget.check()
        return output

    def _copy(self, archive, name, file, digest=None):
        checksum = hashlib.sha256() if digest else None
        with archive.open(name, "w", force_zip64=True) as stream:
            while chunk := file.read(256 * 1024):
                self.remaining -= len(chunk)
                if self.remaining < 0:
                    raise BackupError("Export quota exceeded")
                if time.monotonic() >= self.next_check:
                    self.budget.check()
                    self.next_check = time.monotonic() + 1
                if checksum:
                    checksum.update(chunk)
                stream.write(chunk)
        if checksum and checksum.hexdigest() != digest:
            raise BackupError("Invalid LFS content")
