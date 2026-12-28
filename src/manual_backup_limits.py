"""Shared bounded-size limits for manual backup submissions.

The worker runtime adapter and the Control Plane staging service enforce the
same per-export ceiling, imported from this module so the two boundaries can
never drift apart.
"""

import re

MAX_MANUAL_BACKUP_BYTES = 16 * 1024 * 1024

#: Durable (normal-poll, non-interactive) command recorded on the ``JobRecord``
#: dispatched for a manual backup submission. The worker claims it through the
#: ordinary durable job poll and then performs the leased, authenticated read
#: of the staged export bytes (T9); the command value itself carries nothing.
MANUAL_BACKUP_WRITE_COMMAND = "manual_backup.write"


#: T2: the single Vaultline-derived manual repository shape, shared by the
#: Control Plane's derived composition and the worker's managed-init opt-in
#: guard so a target can never be created with a repository the worker would
#: refuse. Canonical form:
#
#     rclone:<remote alias>[:<Settings base>]/manual-targets/<generated UUID>
#
#: Documented constraints (checked on both ends, byte-for-byte):
#: - the remote alias is 1..255 characters without whitespace, ``:`` or ``/``;
#: - the composed base path segments are nonempty (one leading segment is
#:   allowed for a POSIX absolute path) and never ``.`` or ``..`` (no
#:   traversal), never contain a backslash or control character, and keep
#:   their original case;
#: - the exact namespace segment ``manual-targets`` appears exactly once,
#:   immediately before the final segment, and the id is the lowercase
#:   canonical UUID generated for the immutable manual target id.
MANUAL_BACKUP_DERIVED_NAMESPACE = "manual-targets"
_MANUAL_BACKUP_DERIVED_TARGET_ID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
_MANUAL_BACKUP_DERIVED_ALIAS_PATTERN = re.compile(r"[^\s/:]{1,255}\Z")


def is_vaultline_derived_manual_repository(repository) -> bool:
    """Whether ``repository`` is the exact managed derived shape above.

    Any other value refuses the worker's managed-initialization opt-in and —
    through the Control Plane's derived composition — fails target creation
    closed instead of creating a target whose writes would refuse the opt-in.
    """
    if not isinstance(repository, str):
        return False
    prefix, separator, rest = repository.partition(":")
    if prefix != "rclone" or not separator:
        return False
    alias, separator, path = rest.partition(":")
    if not separator or _MANUAL_BACKUP_DERIVED_ALIAS_PATTERN.fullmatch(alias) is None:
        return False
    if "\\" in path or any(ord(character) < 0x20 or ord(character) == 0x7F for character in path):
        return False
    segments = path.split("/")
    # One leading empty segment is a POSIX absolute path (exactly what the
    # Control Plane's own base subpath rule accepts); any other empty segment
    # is still an unsafe composed path and stays refused.
    if segments and segments[0] == "":
        segments = segments[1:]
    if len(segments) < 2 or segments[-2] != MANUAL_BACKUP_DERIVED_NAMESPACE:
        return False
    if _MANUAL_BACKUP_DERIVED_TARGET_ID_PATTERN.fullmatch(segments[-1]) is None:
        return False
    base_segments = segments[:-2]
    if any(segment == MANUAL_BACKUP_DERIVED_NAMESPACE for segment in base_segments):
        return False
    return all(segment not in ("", ".", "..") for segment in base_segments)
