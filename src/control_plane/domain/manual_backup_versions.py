"""Manual backup version metadata record.

A version record is the durable metadata for one manual export submission
keyed by the Control Plane job that produced it. It carries identifiers and
change metadata only: export bytes, credentials, storage-adapter settings,
job payloads, statuses and log fields are never accepted or persisted
here. The confirmed version ID is the job ID, so a version is addressable
with the same identifier the submission was registered under.

The record is intentionally frozen: stored version metadata is durable
state, so confirmation replaces the persisted row atomically inside the
repository and never mutates a record in place. ``snapshot_id`` and
``confirmed_at`` travel as one pair and stay absent until the trusted
coordinator confirms the Restic snapshot; ``repository_fingerprint`` is the
full 64-character lowercase SHA-256 identity handed over by the trusted
coordinator, never derived from caller input.

Explicit UTC-aware timestamps are required so stored instants are ordered
chronologically; records normalize them to UTC at construction so a
persisted round-trip compares equal to the submitted record.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

_FULL_HEX_ID_RE = re.compile(r"[0-9a-f]{64}")


def ensure_full_hex_id(value, label):
    """Validate a full 64-character lowercase hex identifier by shape only."""
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    if not _FULL_HEX_ID_RE.fullmatch(value):
        raise ValueError(
            f"{label} must be a full 64-character lowercase hex identifier"
        )
    return value


def ensure_utc_aware(moment, label):
    """Validate an explicitly timezone-aware datetime by type only."""
    if not isinstance(moment, datetime):
        raise TypeError(f"{label} must be a datetime")
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError(f"{label} must be an explicitly timezone-aware datetime")
    return moment


def _ensure_text(value, label):
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    if value == "" or value.strip() != value:
        raise ValueError(
            f"{label} must be non-empty text without surrounding whitespace"
        )
    return value


@dataclass(frozen=True)
class ManualBackupSubmissionHead:
    """Bounded newest-submission projection for the submission-status read.

    Only the metadata the status projection needs is carried: the durable
    job identifier that anchors the association to a matching
    ``manual_backup.write`` job and whether the submission is confirmed.
    Nothing else — no filename, note, fingerprint, uploader name or snapshot
    material — is ever selected into or travels with this head.
    """

    job_id: str
    is_confirmed: bool

    def __post_init__(self):
        object.__setattr__(self, "job_id", _ensure_text(self.job_id, "job_id"))
        if not isinstance(self.is_confirmed, bool):
            raise TypeError("is_confirmed must be a bool")


@dataclass(frozen=True)
class ManualBackupVersionRecord:
    """Metadata for one manual backup version submission or confirmed version.

    Pending records carry ``snapshot_id=None`` and ``confirmed_at=None``;
    a confirmed record carries both as one pair. ``job_id`` is the version
    identifier once confirmed, so ``register`` rejects reuse of a job ID and
    ``confirm`` can only ever set one outcome per known pending job.
    """

    job_id: str
    target_id: str
    uploader_username: str
    filename: str
    repository_fingerprint: str
    submitted_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    change_ticket: Optional[str] = None
    note: Optional[str] = None
    snapshot_id: Optional[str] = None
    confirmed_at: Optional[datetime] = None

    @property
    def is_pending(self) -> bool:
        return self.snapshot_id is None and self.confirmed_at is None

    def __post_init__(self):
        object.__setattr__(self, "job_id", _ensure_text(self.job_id, "job_id"))
        object.__setattr__(
            self, "target_id", _ensure_text(self.target_id, "target_id")
        )
        object.__setattr__(
            self,
            "uploader_username",
            _ensure_text(self.uploader_username, "uploader_username"),
        )
        object.__setattr__(self, "filename", _ensure_text(self.filename, "filename"))
        if self.change_ticket is not None:
            object.__setattr__(
                self, "change_ticket", _ensure_text(self.change_ticket, "change_ticket")
            )
        if self.note is not None:
            object.__setattr__(self, "note", _ensure_text(self.note, "note"))
        object.__setattr__(
            self,
            "repository_fingerprint",
            ensure_full_hex_id(self.repository_fingerprint, "repository_fingerprint"),
        )
        object.__setattr__(
            self,
            "submitted_at",
            ensure_utc_aware(self.submitted_at, "submitted_at").astimezone(timezone.utc),
        )
        if (self.snapshot_id is None) != (self.confirmed_at is None):
            raise ValueError(
                "snapshot_id and confirmed_at must travel together as one pair"
            )
        if self.snapshot_id is not None:
            object.__setattr__(
                self,
                "snapshot_id",
                ensure_full_hex_id(self.snapshot_id, "snapshot_id"),
            )
            object.__setattr__(
                self,
                "confirmed_at",
                ensure_utc_aware(self.confirmed_at, "confirmed_at").astimezone(
                    timezone.utc
                ),
            )
