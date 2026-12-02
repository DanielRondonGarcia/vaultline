"""Shared bounded-size limits for manual backup submissions.

The worker runtime adapter and the Control Plane staging service enforce the
same per-export ceiling, imported from this module so the two boundaries can
never drift apart.
"""

MAX_MANUAL_BACKUP_BYTES = 16 * 1024 * 1024
