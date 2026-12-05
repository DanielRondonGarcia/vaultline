"""HTTP boundary for manual backup target management and listing.

Semantics of the routes this boundary serves:

- ``GET|HEAD /api/v1/manual-backup-targets`` — any authenticated role
  ``viewer`` or above may list; administrators receive every target, other
  roles only the targets they are an explicit member of. Member items carry
  only ``id``, ``name`` and ``enabled``; administrator items additionally
  carry ``worker_id``, ``storage_profile_id``, ``retention_policy_id`` and
  ``allowed_usernames``, plus ``allowed_roles`` only for role-managed targets.
  No response ever contains a repository value, secret reference or
  credential material.
- ``GET|HEAD /api/v1/manual-backup-targets/{id}`` — same serialization; a
  nonmember and an absent target are the same miss.
- ``POST /api/v1/manual-backup-targets`` — administrators only. Reads and
  validates its own body after authentication: ``application/json`` required,
  read against a 2 MiB metadata bound, incomplete or oversized bodies
  rejected, UTF-8 decoded and JSON-parsed exactly once. A nonobject or
  unknown-field body is rejected without mutation; actor identity fields are
  always taken from the authenticated session, never from the body.
- ``PATCH /api/v1/manual-backup-targets/{id}`` — administrators only, same
  body handling; only passed metadata fields are replaced and the storage
  profile binding of a target is immutable.
- ``DELETE /api/v1/manual-backup-targets/{id}`` — administrators only and
  metadata-only: an unused target's registry record is removed and nothing
  else. Authentication precedes any check. The response is bodyless ``204``
  with ``Cache-Control: no-store``; an absent target is the uniform ``404``;
  a target still pinned by a confirmed version answers ``409`` with ``code``
  ``manual_backup_target_has_versions``, and one pinned by a queued,
  running, still-reconcilable (including pending submissions whose job is
  missing, command-mismatching or succeeded-but-unconfirmed) manual write
  attempt or in-flight retention work answers ``409`` with ``code``
  ``manual_backup_target_has_active_jobs``. Failed or canceled attempts
  never block and their audit/version metadata is never erased, and no
  Restic call is ever issued and no storage profile, credential, worker or
  legacy-target record is touched.

Every response is private (``Cache-Control: no-store``) and ``HEAD`` serves
bytes only through ``Content-Length``. Requests without authentication, with
an insufficient role or against an application built without the manual
target service never reach the body reader.
"""

import json
import logging

from src.control_plane.application.services.manual_backup_targets import (
    ManualBackupTargetAccessDenied,
    ManualBackupTargetConflict,
    ManualBackupTargetDeleteBlocked,
    ManualBackupTargetUnavailable,
)
from src.control_plane.auth import ROLE_ADMIN, ROLE_VIEWER

#: Member-visible fields (viewers/operators): identity and state only.
MANUAL_TARGET_MEMBER_FIELDS = ("id", "name", "enabled")
#: Admin-visible fields: metadata and membership, never storage internals.
MANUAL_TARGET_ADMIN_FIELDS = (
    "id",
    "name",
    "enabled",
    "worker_id",
    "storage_profile_id",
    "retention_policy_id",
    "allowed_usernames",
)
#: Accepted request fields; anything else is rejected, including actor
#: identity fields (username/role always come from the authenticated session).
MANUAL_TARGET_CREATE_FIELDS = frozenset(
    {"name", "worker_id", "storage_profile_id", "retention_policy_id", "enabled", "allowed_usernames", "allowed_roles"}
)
#: ``storage_profile_id`` is immutable after creation; a PATCH carrying it is
#: rejected at the boundary instead of forwarding an unusable edit.
MANUAL_TARGET_PATCH_FIELDS = frozenset(
    {"name", "worker_id", "retention_policy_id", "enabled", "allowed_usernames", "allowed_roles"}
)

#: Metadata write bound: the same 2 MiB the shared JSON body reader enforces.
MANUAL_TARGET_BODY_BOUND_BYTES = 2 * 1024 * 1024

_NO_STORE = {"Cache-Control": "no-store"}
_NOT_FOUND = {"error": "not found"}
_FORBIDDEN = {"error": "forbidden"}

logger = logging.getLogger(__name__)


class ManualBackupTargetsHTTPMixin:
    """GET/HEAD list and detail plus admin POST/PATCH for target metadata."""

    def _manual_backup_target_service(self):
        return getattr(self.server.application, "manual_backup_target_service", None)

    @staticmethod
    def _serialize_manual_backup_target(target, *, admin_view: bool) -> dict:
        payload = {}
        for field in MANUAL_TARGET_ADMIN_FIELDS if admin_view else MANUAL_TARGET_MEMBER_FIELDS:
            value = getattr(target, field, None)
            payload[field] = list(value) if field == "allowed_usernames" else value
        if admin_view and target.allowed_roles is not None:
            payload["allowed_roles"] = list(target.allowed_roles)
        return payload

    # --- reads ---------------------------------------------------------------

    def _handle_manual_backup_targets_list(self, head_only: bool):
        session = self._require_auth(ROLE_VIEWER, head_only=head_only, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_target_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, head_only=head_only, extra_headers=_NO_STORE)
        try:
            admin_view = session["role"] == ROLE_ADMIN
            targets = service.list_targets(session["username"], session["role"])
        except ManualBackupTargetAccessDenied:
            # A service-level denial stays a client-visible rejection instead
            # of an unhandled path; the message stays uniformly safe.
            return self._write_json(403, _FORBIDDEN, head_only=head_only, extra_headers=_NO_STORE)
        items = [
            self._serialize_manual_backup_target(target, admin_view=admin_view)
            for target in targets
        ]
        return self._write_json(
            200, {"items": items}, head_only=head_only, extra_headers=_NO_STORE
        )

    def _handle_manual_backup_target_detail(self, target_id: str, head_only: bool):
        session = self._require_auth(ROLE_VIEWER, head_only=head_only, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_target_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, head_only=head_only, extra_headers=_NO_STORE)
        try:
            target = service.view_target(session["username"], session["role"], target_id)
        except ManualBackupTargetAccessDenied:
            return self._write_json(403, _FORBIDDEN, head_only=head_only, extra_headers=_NO_STORE)
        if target is None:
            # Non-member and absent targets are the same miss.
            return self._write_json(
                404,
                {"error": "manual backup target not found"},
                head_only=head_only,
                extra_headers=_NO_STORE,
            )
        payload = self._serialize_manual_backup_target(
            target, admin_view=session["role"] == ROLE_ADMIN
        )
        return self._write_json(200, payload, head_only=head_only, extra_headers=_NO_STORE)

    # --- admin management -----------------------------------------------------

    def _manual_backup_target_write_payload(self, allowed_fields) -> dict | None:
        """Authenticates-free read-and-validate of one JSON write body.

        Must only run after the focused handler's own role check. Validates
        the content type, reads against the metadata bound (including
        incomplete lengths), decodes and parses exactly once, then rejects
        nonobject payloads and unknown fields. Returns the parsed mapping, or
        ``None`` after writing the rejection; malformed input is never
        echoed back into the response.
        """
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._write_json(
                415, {"error": "Content-Type must be application/json"}, extra_headers=_NO_STORE
            )
            return None
        try:
            raw = self._read_raw_body(MANUAL_TARGET_BODY_BOUND_BYTES)
        except ValueError as error:
            self._write_json(413, {"error": str(error)}, extra_headers=_NO_STORE)
            return None
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, ValueError):
            self._write_json(
                400,
                {"error": "request body is invalid or exceeds the permitted bound"},
                extra_headers=_NO_STORE,
            )
            return None
        if not isinstance(parsed, dict):
            self._write_json(
                400, {"error": "request body must be an object"}, extra_headers=_NO_STORE
            )
            return None
        unsupported = sorted(set(parsed) - allowed_fields)
        if unsupported:
            self._write_json(
                400, {"error": f"unsupported field: {unsupported[0]}"}, extra_headers=_NO_STORE
            )
            return None
        return parsed

    def _handle_manual_backup_target_create(self):
        session = self._require_auth(ROLE_ADMIN, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_target_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        payload = self._manual_backup_target_write_payload(MANUAL_TARGET_CREATE_FIELDS)
        if payload is None:
            return
        missing = [field for field in ("name", "worker_id", "storage_profile_id") if payload.get(field) is None]
        if missing:
            self._write_json(
                400, {"error": f"missing field: {missing[0]}"}, extra_headers=_NO_STORE
            )
            return
        try:
            record = service.create_target(
                session["username"],
                session["role"],
                name=payload["name"],
                worker_id=payload["worker_id"],
                storage_profile_id=payload["storage_profile_id"],
                retention_policy_id=payload.get("retention_policy_id"),
                enabled=payload.get("enabled", True),
                # The service distinguishes an omitted grant field from null.
                **{field: payload[field] for field in ("allowed_usernames", "allowed_roles") if field in payload},
            )
        except (ManualBackupTargetConflict, ManualBackupTargetUnavailable) as error:
            return self._write_json(400, {"error": str(error)}, extra_headers=_NO_STORE)
        except ManualBackupTargetAccessDenied as error:
            self._log_manual_target_denial(error, "/api/v1/manual-backup-targets")
            return self._write_json(403, _FORBIDDEN, extra_headers=_NO_STORE)
        serialized = self._serialize_manual_backup_target(record, admin_view=True)
        return self._write_json(201, serialized, extra_headers=_NO_STORE)

    def _handle_manual_backup_target_update(self, target_id: str):
        session = self._require_auth(ROLE_ADMIN, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_target_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        payload = self._manual_backup_target_write_payload(MANUAL_TARGET_PATCH_FIELDS)
        if payload is None:
            return
        changes = {field: payload[field] for field in MANUAL_TARGET_PATCH_FIELDS if field in payload}
        try:
            record = service.update_target(
                session["username"], session["role"], target_id, **changes
            )
        except ManualBackupTargetConflict as error:
            if str(error) == "unknown manual backup target":
                return self._write_json(
                    404, {"error": "manual backup target not found"}, extra_headers=_NO_STORE
                )
            return self._write_json(400, {"error": str(error)}, extra_headers=_NO_STORE)
        except ManualBackupTargetAccessDenied as error:
            self._log_manual_target_denial(error, f"/api/v1/manual-backup-targets/{target_id}")
            return self._write_json(403, _FORBIDDEN, extra_headers=_NO_STORE)
        serialized = self._serialize_manual_backup_target(record, admin_view=True)
        return self._write_json(200, serialized, extra_headers=_NO_STORE)

    def _handle_manual_backup_target_delete(self, target_id: str):
        """Admin-only guarded delete; authenticates before any check or change.

        Responses are private (``no-store``); success is the bodyless ``204``,
        an absent target the uniform ``404`` and a pinned target the tracker
        ``409`` with its ``code``. The service owns the guard and the shared
        lifecycle lock; nothing here decides idleness.
        """
        session = self._require_auth(ROLE_ADMIN, api_mode=True)
        if session is None:
            return
        service = self._manual_backup_target_service()
        if service is None:
            return self._write_json(404, _NOT_FOUND, extra_headers=_NO_STORE)
        try:
            service.delete_target(session["username"], session["role"], target_id)
        except ManualBackupTargetDeleteBlocked as blocked:
            return self._write_json(
                409,
                {"error": str(blocked), "code": blocked.code},
                extra_headers=_NO_STORE,
            )
        except ManualBackupTargetConflict as error:
            if str(error) == "unknown manual backup target":
                return self._write_json(
                    404,
                    {"error": "manual backup target not found"},
                    extra_headers=_NO_STORE,
                )
            return self._write_json(400, {"error": str(error)}, extra_headers=_NO_STORE)
        except ManualBackupTargetAccessDenied as error:
            self._log_manual_target_denial(
                error, f"/api/v1/manual-backup-targets/{target_id}"
            )
            return self._write_json(403, _FORBIDDEN, extra_headers=_NO_STORE)
        return self._write_empty(204, extra_headers=_NO_STORE)

    def _log_manual_target_denial(self, error, path: str):
        logger.info(
            "manual backup target management denied for %s: %s", path, type(error).__name__
        )
