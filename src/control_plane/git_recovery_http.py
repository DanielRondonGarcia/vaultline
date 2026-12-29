"""Authenticated, source-scoped history, download and local restore routes."""
import shutil
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from src.control_plane.auth import ROLE_OPERATOR, ROLE_VIEWER
from src.control_plane.infrastructure.git_mirror import BackupError


def git_recovery(handler, parts, head_only=False):
    lane = handler.server.application.git_backups
    name = parts[3]
    action = "history" if len(parts) == 5 else parts[6]
    post = handler.command == "POST"
    if (post != (action == "restore") or action not in ("history", "restore", "code", "mirror")
            or (len(parts) != 5 and action == "history")):
        return handler._write_json(404, {"error": "Unknown action"}, head_only=head_only)
    if not handler._require_auth(ROLE_VIEWER if action == "history" else ROLE_OPERATOR,
                                 head_only=head_only, api_mode=True):
        return
    if not lane:
        return handler._write_json(404, {"error": "Git backups disabled"}, head_only=head_only)
    query = parse_qs(urlparse(handler.path).query)
    started = False
    try:
        offset = max(0, int(query.get("offset", ["0"])[0]))
        with lane.recovery(name, query.get("storage", ["current"])[0]) as reader:
            if action == "history":
                rows = reader.history()
                return handler._write_json(200, {"items": rows[offset:offset+25], "total": len(rows)},
                                           head_only=head_only)
            with tempfile.TemporaryDirectory(prefix="export-", dir=lane.cache) as directory:
                stage = Path(directory)
                sid, mirror = reader.restore(parts[5], stage)
                if action == "restore":
                    result = reader.publish(mirror, name, sid)
                    return handler._write_json(200, {"directory": result, "snapshot_id": sid})
                path = reader.archive(stage, mirror, name, action)
                filename = f"{name}-{sid[:12]}-{action}.zip"
                with path.open("rb") as stream:
                    started = True
                    handler.send_response(200)
                    handler.send_header("Content-Type", "application/zip")
                    handler.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                    handler.send_header("Content-Length", str(path.stat().st_size))
                    handler.send_header("Cache-Control", "no-store")
                    handler.end_headers()
                    if not head_only:
                        handler.connection.settimeout(30)
                        shutil.copyfileobj(stream, handler.wfile, 256 * 1024)
                return
    except LookupError:
        code, message = 404, "Git snapshot not found"
    except BlockingIOError:
        code, message = 409, "Git backups busy"
    except (ValueError, BackupError, OSError, RuntimeError):
        code, message = 503, "Git recovery unavailable"
    if not started:
        return handler._write_json(code, {"error": message}, head_only=head_only)
