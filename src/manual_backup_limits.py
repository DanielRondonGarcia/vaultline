"""Shared bounded-size limits for manual backup submissions.

The worker runtime adapter and the Control Plane staging service enforce the
same per-export ceiling, imported from this module so the two boundaries can
never drift apart.
"""

MAX_MANUAL_BACKUP_BYTES = 16 * 1024 * 1024

#: Durable (normal-poll, non-interactive) command recorded on the ``JobRecord``
#: dispatched for a manual backup submission. The worker claims it through the
#: ordinary durable job poll and then performs the leased, authenticated read
#: of the staged export bytes (T9); the command value itself carries nothing.
MANUAL_BACKUP_WRITE_COMMAND = "manual_backup.write"
