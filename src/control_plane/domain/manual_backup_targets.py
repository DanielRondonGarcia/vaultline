"""Manual backup target metadata record.

A manual target describes the device or system an authorized operator can
submit an exported configuration file to. The record carries identifiers and
access metadata only: export bytes, credentials, schedules and runtime paths
are never accepted or persisted, and the target never joins the generic
``targets`` table whose list feeds scheduler, restore, snapshot reads,
dashboard and worker ownership paths.

The record is intentionally frozen: stored target metadata is durable state,
so consumers read it and every legitimate change is an explicit replacement
saved through the repository. Updates therefore carry the same identifier and
never mutate an in-flight record in place.
"""

from dataclasses import dataclass, field
from typing import Optional, Tuple
from uuid import uuid4


@dataclass(frozen=True)
class ManualBackupTargetRecord:
    """Metadata for one isolated manual backup target.

    ``allowed_usernames`` is the explicit non-admin access list keyed by the
    existing auth identity (``AuthUser.username``). It is stored as an
    immutable tuple (empty by default so only administrators have implicit
    reach until membership is granted) and callers receive the same tuple
    the record round-trips with.
    """

    name: str
    worker_id: str
    storage_profile_id: str
    retention_policy_id: Optional[str] = None
    allowed_usernames: Tuple[str, ...] = ()
    enabled: bool = True
    id: str = field(default_factory=lambda: str(uuid4()))

    def __post_init__(self):
        object.__setattr__(
            self,
            "allowed_usernames",
            tuple(username for username in (self.allowed_usernames or ())),
        )
