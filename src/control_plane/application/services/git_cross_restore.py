"""Short-lived admin confirmations. No tokens or repository data in jobs."""
import logging
import secrets
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from src.control_plane.infrastructure.git_access import access
from src.control_plane.infrastructure.git_transfer import (
    GitTransfer, Occupied, PublicationUnconfirmed, destination,
)
from src.control_plane.infrastructure.git_mirror import BackupError


log = logging.getLogger(__name__)
PROVIDERS = ("github", "azure", "generic")
SCOPES = {prefix + p: p for p in PROVIDERS for prefix in ("git:", "git-restore:")}
READ_SCOPES = {"git:" + p: p for p in PROVIDERS}
READ_SCOPES.update({"git-read:generic": "generic", "git-restore:github": "github", "git-restore:azure": "azure"})


@dataclass(frozen=True)
class Approval:
    expires: float
    actor: str
    source: str
    storage: str
    snapshot: str
    provider: str
    repository: str
    secret_id: str
    secret_version: str


class GitCrossRestore:
    def __init__(self, lane, service):
        self.lane = lane
        self.service = service
        self.pending = {}

    def credentials(self, records=None):
        if not self.service:
            return []
        return [{"id": s.id, "name": s.name, "provider": SCOPES[s.scope]}
                for s in (self.service.list_secrets() if records is None else records)
                if s.secret_type == "generic" and s.scope in SCOPES]

    def _consume(self, actor, source, storage, ref, body):
        if set(body) != {"ticket", "confirm"} or not isinstance(body["ticket"], str):
            raise ValueError
        approval = self.pending.pop(body["ticket"], None)
        if (not approval or time.monotonic() >= approval.expires or approval.actor != actor
                or approval.source != source or approval.storage != storage
                or approval.snapshot != ref or approval.repository != body["confirm"]):
            raise Occupied("Validation expired")
        return approval

    def _remember(self, approval):
        now = time.monotonic()
        self.pending = {key: entry for key, entry in self.pending.items() if entry.expires > now}
        if len(self.pending) >= 64:
            self.pending.pop(next(iter(self.pending)))
        ticket = secrets.token_urlsafe(32)
        self.pending[ticket] = approval
        return ticket

    def execute(self, actor, name, ref, storage, body, publish):
        if not isinstance(body, dict):
            raise ValueError
        # recovery() holds the exclusive lane through validation, push and cleanup.
        with self.lane.recovery(name, storage) as reader:
            scope = reader.source.snapshot_scope
            if publish:
                grant = self._consume(actor, scope, storage, ref, body)
                provider, repo, secret_id = grant.provider, grant.repository, grant.secret_id
            else:
                if set(body) != {"provider", "repository", "secret_id"}:
                    raise ValueError
                provider, repo, secret_id = body["provider"], body["repository"], body["secret_id"]
            target = destination(reader.source, provider, repo)
            repo = target.repository
            if not isinstance(secret_id, str):
                raise ValueError
            secret = self.service.get_secret(secret_id)
            if secret.secret_type != "generic" or SCOPES.get(secret.scope) != provider:
                raise ValueError
            version = secret.updated_at.isoformat()
            if publish and version != grant.secret_version:
                raise Occupied("Secret changed")
            with tempfile.TemporaryDirectory(prefix="cross-", dir=self.lane.cache) as folder:
                sid, mirror = reader.restore(ref, Path(folder))
                token = self.service.secret_codec.decrypt(secret.ciphertext).strip()
                if not token or (provider != "generic" and any(c.isspace() for c in token)):
                    raise ValueError
                with access(target, token) as env:
                    transfer = GitTransfer(reader.budget, mirror, target, env)
                    result = dict(transfer.validate(), snapshot_id=sid, provider=provider, repository=repo)
                    if not publish:
                        result["ticket"] = self._remember(Approval(time.monotonic() + 300, actor, scope,
                                                                  storage, sid, provider, repo, secret_id, version))
                        return result
                    log.info("Git restore started actor=%r source=%s snapshot=%s destination=%s",
                             actor, name, sid, target.url)
                    transfer.publish()
                    log.info("Git restore verified source=%s snapshot=%s destination=%s", name, sid, target.url)
                    return result


def cross_restore_http(handler, parts, storage, body):
    from src.control_plane.auth import ROLE_ADMIN

    session = handler._require_auth(ROLE_ADMIN, api_mode=True)
    if not session:
        return
    if (handler.headers.get_content_type() != "application/json"
            or handler.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none")):
        return handler._write_json(403, {"error": "Same-origin JSON required"})
    lane = handler.server.application.git_backups
    if not lane:
        return handler._write_json(404, {"error": "Git backups disabled"})
    publish = parts[6] == "cross-restore"
    try:
        result = lane.cross.execute(session["username"], parts[3], parts[5], storage, body, publish)
    except (BlockingIOError, Occupied):
        code, error = 409, "Destination occupied, validation expired or recovery busy"
    except LookupError:
        code, error = 404, "Source or snapshot not found"
    except ValueError:
        code, error = 400, "Invalid destination or write credential"
    except PublicationUnconfirmed:
        log.warning("Git publish unconfirmed; inspect destination before retrying")
        code, error = 502, "Publication unconfirmed; check destination before retrying"
    except (BackupError, OSError, RuntimeError):
        code, error = 503, "Check snapshot, destination and permissions"
    else:
        return handler._write_json(200, result, extra_headers={"Cache-Control": "no-store"})
    return handler._write_json(code, {"error": error})
