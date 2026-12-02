"""Write one manual export to a preconfigured Restic/rclone repository."""

import json
import re
import subprocess

from src.manual_backup_limits import MAX_MANUAL_BACKUP_BYTES
from src.restic_executable import (
    resolve_restic_executable,
    restic_command_with_backend_options,
    restic_subprocess_environment,
)


__all__ = ["MAX_MANUAL_BACKUP_BYTES", "MANUAL_BACKUP_SNAPSHOT_PATH", "ManualBackupError", "write_manual_snapshot"]


MANUAL_BACKUP_SNAPSHOT_PATH = "/manual-export"


class ManualBackupError(RuntimeError):
    """A failure safe to report without Restic diagnostics or export contents."""


def _confirmed_snapshot_id(output: bytes) -> str | None:
    snapshot_id = None
    for line in output.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if not isinstance(event, dict) or event.get("message_type") != "summary":
            continue
        candidate = event.get("snapshot_id")
        if snapshot_id is not None or not isinstance(candidate, str) or not re.fullmatch(r"[0-9a-f]{64}", candidate):
            return None
        snapshot_id = candidate
    return snapshot_id


def write_manual_snapshot(contents: bytes, environment: dict[str, str]) -> str:
    """Return the full snapshot ID only after Restic exits successfully and confirms it.

    The worker must supply trusted, target-specific repository settings. The export travels
    only over binary stdin; its original name and change metadata are not needed by Restic.
    This operation does not initialize repositories, run retention or publish versions.
    """
    if len(contents) > MAX_MANUAL_BACKUP_BYTES:
        raise ManualBackupError("Manual export exceeds the size limit.")
    repository = environment.get("RESTIC_REPOSITORY", "")
    if not repository.startswith("rclone:") or not repository.removeprefix("rclone:").strip():
        raise ManualBackupError("Manual backups require an explicit rclone repository.")

    snapshot_id = None
    try:
        command = restic_command_with_backend_options(
            [resolve_restic_executable(), "backup", "--json", "--stdin",
             "--stdin-filename", MANUAL_BACKUP_SNAPSHOT_PATH.removeprefix("/")],
            environment,
        )
        result = subprocess.run(
            command,
            env=restic_subprocess_environment(environment),
            input=contents,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=120,
        )
        if result.returncode == 0:
            snapshot_id = _confirmed_snapshot_id(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        # Do not attach failures from Restic or JSON decoding: they can carry sensitive data.
        pass

    if snapshot_id is None:
        raise ManualBackupError("Manual backup did not confirm a snapshot.")
    return snapshot_id
