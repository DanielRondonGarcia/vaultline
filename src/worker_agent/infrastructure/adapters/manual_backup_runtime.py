"""Write one manual export to a preconfigured Restic/rclone repository.

T2 adds exactly one opt-in capability to this adapter: a managed
initialization bounded to the exact Vaultline-derived manual-target namespace
(``manual-targets/<generated-UUID>``). The caller must explicitly opt in (the
worker service passes the strict export-environment marker as the
``initialize_repository`` argument); the adapter itself refuses the opt-in for
any repository outside that namespace, never deletes, reinitializes or
overwrites an existing repository, suppresses every initialize/verify
diagnostic and keeps separate bounded time budgets. A snapshot is still only
reported after Restic itself confirms it.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from src.manual_backup_limits import (
    MAX_MANUAL_BACKUP_BYTES,
    is_vaultline_derived_manual_repository,
)
from src.restic_executable import (
    resolve_restic_executable,
    restic_command_with_backend_options,
    restic_subprocess_environment,
)


__all__ = [
    "MAX_MANUAL_BACKUP_BYTES",
    "MANUAL_BACKUP_SNAPSHOT_PATH",
    "ManualBackupError",
    "manual_rclone_environment",
    "write_manual_snapshot",
]


MANUAL_BACKUP_SNAPSHOT_PATH = "/manual-export"

#: Bounded managed initialization budget: one fresh ``restic init`` attempt.
_MANUAL_BACKUP_INIT_TIMEOUT_SECONDS = 120
#: Bounded verification of an already-initialized repository ``cat config``.
_MANUAL_BACKUP_EXISTING_TIMEOUT_SECONDS = 60
#: Bounded single prefix resolution lookup for a short summary snapshot ID.
_MANUAL_BACKUP_SNAPSHOT_RESOLVE_TIMEOUT_SECONDS = 60
#: The backup child keeps its own, unchanged bounded budget.
_MANUAL_BACKUP_BACKUP_TIMEOUT_SECONDS = 120

_MANUAL_BACKUP_FULL_SNAPSHOT_ID_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_MANUAL_BACKUP_SHORT_SNAPSHOT_ID_PATTERN = re.compile(r"[0-9a-f]{8}\Z")


class ManualBackupError(RuntimeError):
    """A failure safe to report without Restic diagnostics or export contents."""


def _confirmed_snapshot_id(output: bytes) -> str | None:
    """The raw summary snapshot ID of the single summary record, if clean.

    Restic 0.18+ summarizes a full 64-hex ID; Restic 0.14 summarizes an 8-hex
    lowercase short ID (resolved separately, on successful backups only).
    Multiple summary records or any other value return ``None`` — never a
    malformed candidate."""
    snapshot_id = None
    for line in output.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if not isinstance(event, dict) or event.get("message_type") != "summary":
            continue
        candidate = event.get("snapshot_id")
        if snapshot_id is not None or not isinstance(candidate, str) or not (
            _MANUAL_BACKUP_FULL_SNAPSHOT_ID_PATTERN.fullmatch(candidate)
            or _MANUAL_BACKUP_SHORT_SNAPSHOT_ID_PATTERN.fullmatch(candidate)
        ):
            return None
        snapshot_id = candidate
    return snapshot_id


def _resolved_snapshot_id(short_id, environment, prepared) -> str | None:
    """One bounded ``snapshots --json <prefix>`` resolution of an 8-hex ID.

    Only an exit-0 answer listing exactly one record whose valid full 64-hex
    ID carries the exact prefix confirms; every failure, malformed record,
    ambiguity or non-match is a silent ``None`` (fail closed, generic).
    """
    command = restic_command_with_backend_options(
        [resolve_restic_executable(), "snapshots", "--json", short_id], environment,
    )
    try:
        result = subprocess.run(
            command,
            env=restic_subprocess_environment(prepared),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=_MANUAL_BACKUP_SNAPSHOT_RESOLVE_TIMEOUT_SECONDS,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if result.returncode != 0 or not result.stdout:
        return None
    try:
        records = json.loads(result.stdout)
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
        return None
    full_id = records[0].get("id")
    if (
        not isinstance(full_id, str)
        or _MANUAL_BACKUP_FULL_SNAPSHOT_ID_PATTERN.fullmatch(full_id) is None
        or not full_id.startswith(short_id)
    ):
        return None
    return full_id


def manual_rclone_environment(environment):
    """Return ``(prepared_environment, temp_dir)``; materialize an rclone
    configuration bound to a private temporary file only when the transient
    environment carries its content without a usable file path. The caller
    removes ``temp_dir`` (when set) in its ``finally`` block; failures inside
    the helper clean it up themselves. Neither the content nor its path is
    ever logged. The private file is what rclone sees for Restic children —
    the worker host's default configuration is never substituted.

    The transient manual environment carries only the trusted keys; a Restic
    child keeps the parent PATH (the packaged rclone dir is injected in
    frozen mode) and, for its own blob staging and cache fallback, the
    parent's system temp variables when the trusted environment does not
    carry them (no credential or configuration value is ever copied)."""
    prepared = dict(environment)
    if "PATH" not in prepared:
        prepared["PATH"] = os.environ.get("PATH", "")
    for temp_variable in ("TMPDIR", "TMP", "TEMP"):
        if temp_variable not in prepared and temp_variable in os.environ:
            prepared[temp_variable] = os.environ[temp_variable]
    temp_dir = None
    try:
        content = prepared.get("RCLONE_CONF_CONTENT")
        if isinstance(content, str) and content and not isinstance(prepared.get("RCLONE_CONFIG"), str):
            temp_dir = tempfile.mkdtemp(prefix="manual-backup-rclone-", dir=tempfile.gettempdir())
            conf_path = Path(temp_dir) / "rclone.conf"
            with open(conf_path, "w", encoding="utf-8") as handle:
                handle.write(content)
            try:
                os.chmod(conf_path, 0o600)
            except OSError:
                pass
            prepared["RCLONE_CONFIG"] = str(conf_path)
        return prepared, temp_dir
    except Exception:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def _is_vaultline_derived_repository(repository: str) -> bool:
    """The exact shared managed shape (T2): the one predicate both boundaries
    consume, so the worker refuses exactly what the Control Plane's derived
    composition validated at target creation."""
    try:
        return is_vaultline_derived_manual_repository(repository)
    except Exception:
        return False


def _bounded_restic(arguments, environment, timeout_seconds):
    """One bounded Restic child; every diagnostic is discarded, never logged."""
    command = restic_command_with_backend_options(
        [resolve_restic_executable(), *arguments], environment,
    )
    try:
        return subprocess.run(
            command,
            env=restic_subprocess_environment(environment),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def _ensure_managed_repository(environment):
    """Bounded idempotent initialization of a Vaultline-managed repository.

    One fresh ``restic init``; only when it fails, an existing repository is
    verified with ``cat config`` (L4: that command succeeds exclusively with
    the correct password on an initialized repository). Nothing is ever
    deleted, reinitialized or overwritten, and every output is suppressed."""
    initialization = _bounded_restic(
        ["init"], environment, _MANUAL_BACKUP_INIT_TIMEOUT_SECONDS,
    )
    if initialization is not None and initialization.returncode == 0:
        return
    existing = _bounded_restic(
        ["cat", "config"], environment, _MANUAL_BACKUP_EXISTING_TIMEOUT_SECONDS,
    )
    if existing is None or existing.returncode != 0:
        raise ManualBackupError("Managed repository preparation failed.")


def write_manual_snapshot(
    contents: bytes,
    environment: dict[str, str],
    *,
    initialize_repository: bool = False,
) -> str:
    """Return the full snapshot ID only after Restic exits successfully and confirms it.

    The worker must supply trusted, target-specific repository settings. The export travels
    only over binary stdin; its original name and change metadata are not needed by Restic.
    This operation does not run retention or publish versions. ``initialize_repository``
    is an explicit opt-in for the managed initialization of a Vaultline-derived repository
    and is refused for any other repository shape; explicit repositories are never
    auto-initialized.
    """
    if len(contents) > MAX_MANUAL_BACKUP_BYTES:
        raise ManualBackupError("Manual export exceeds the size limit.")
    repository = environment.get("RESTIC_REPOSITORY", "")
    if not repository.startswith("rclone:") or not repository.removeprefix("rclone:").strip():
        raise ManualBackupError("Manual backups require an explicit rclone repository.")

    try:
        prepared, temp_dir = manual_rclone_environment(environment)
    except Exception:
        raise ManualBackupError("Manual backup did not confirm a snapshot.") from None
    try:
        if initialize_repository:
            if not _is_vaultline_derived_repository(repository):
                raise ManualBackupError(
                    "Manual backups require a managed manual-targets/<UUID> repository."
                )
            _ensure_managed_repository(prepared)

        snapshot_id = None
        try:
            command = restic_command_with_backend_options(
                [resolve_restic_executable(), "backup", "--json", "--stdin",
                 "--stdin-filename", MANUAL_BACKUP_SNAPSHOT_PATH.removeprefix("/")],
                environment,
            )
            result = subprocess.run(
                command,
                env=restic_subprocess_environment(prepared),
                input=contents,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=_MANUAL_BACKUP_BACKUP_TIMEOUT_SECONDS,
            )
            if result.returncode == 0:
                snapshot_id = _confirmed_snapshot_id(result.stdout)
                # Restic 0.14: successful backup summaries report an 8-hex
                # short ID only; resolve it exactly, on successful backups
                # only. Full 64-hex summaries never run the extra lookup and
                # any other value fails closed without one.
                if snapshot_id is not None and _MANUAL_BACKUP_SHORT_SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id):
                    snapshot_id = _resolved_snapshot_id(snapshot_id, environment, prepared)
        except (OSError, subprocess.SubprocessError, ValueError):
            # Do not attach failures from Restic or JSON decoding: they can carry sensitive data.
            pass

        if snapshot_id is None:
            raise ManualBackupError("Manual backup did not confirm a snapshot.")
        return snapshot_id
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
