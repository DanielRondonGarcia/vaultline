"""Snapshot a complete mirror to an existing operator-managed repository."""
import json
import re

from .git_mirror import BackupError, Budget, GitSource, acquire, child_environment


def snapshot_id(output: bytes) -> str:
    for line in reversed(output.splitlines()):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("message_type") == "summary":
            value = record.get("snapshot_id")
            if isinstance(value, str) and re.fullmatch("[a-f0-9]{8,64}", value):
                return value
    raise BackupError("missing snapshot confirmation")


def snapshot(source: GitSource, token: str, budget: Budget, destination: dict) -> str:
    mirror = acquire(source, token, budget)
    # Never pass Git credentials or the parent service environment to Restic.
    env = child_environment()
    env.update(destination, GOMAXPROCS="2", RESTIC_PROGRESS_FPS="0.01")
    output = budget.run([
        "restic", "--no-cache", "backup", "--json", "--host", "vaultline-git",
        "--tag", "git:" + source.snapshot_scope, mirror.name,
    ], env, capture=True)
    return snapshot_id(output)
