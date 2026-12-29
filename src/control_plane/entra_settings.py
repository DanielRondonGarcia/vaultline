"""Admin-only Entra configuration, isolated from the general settings and secrets APIs."""
import json
import os
import re
import secrets
from threading import Lock
from urllib.parse import urlsplit
from uuid import UUID

from src.control_plane.entra import APP_ROLES, Entra, is_local_http

PATH = "/api/v1/settings/entra"


class EntraSettings:
    def __init__(self, auth, repository, codec):
        self.auth, self.repo, self.codec = auth, repository, codec
        self.lock = Lock()
        self.revision = secrets.token_hex(16)
        provider = auth.entra
        self.forced = os.getenv("CONTROL_PLANE_ENTRA_FORCE_LOCAL", "").lower() == "true"
        self.config = dict(enabled=False, origin="", tenant="", client="", secret="")
        self.requires_review = False
        self.unavailable = False
        try:
            encrypted = repository.get_entra()
            if encrypted:
                self.config = json.loads(codec.decrypt(encrypted))
                # Do not silently expand permissions under a legacy policy.
                if self.config.get("groups") or self.config.get("app_roles", APP_ROLES) != APP_ROLES:
                    self.config["enabled"] = False
                    self.requires_review = True
            elif provider.enabled:
                self.config = dict(enabled=True, origin=os.environ["CONTROL_PLANE_PUBLIC_URL"].rstrip("/"), tenant=provider.tenant,
                                   client=provider.client, secret=provider.secret)
        except Exception:
            # Never silently re-enable an old environment policy after a storage failure.
            self.unavailable = True
        auth.entra = self._provider(self.config)

    def _provider(self, config):
        return Entra(self.auth.session_ttl_seconds, {"enabled": False} if self.forced else config)

    def update(self, data):
        if not isinstance(data, dict) or type(data.get("enabled")) is not bool:
            raise ValueError
        if data.get("revision") != self.revision:
            return 409, {"error": "La configuración cambió. Recarga la página."}
        tenant, client, origin = (data[k].strip() for k in ("tenant", "client", "origin"))
        origin = origin.rstrip("/")
        if origin and not is_local_http(origin):
            parsed = urlsplit(origin)
            if (not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?", origin)
                    or not parsed.hostname or parsed.port == 0):
                return 400, {"error": "Usa una URL HTTPS sin ruta. HTTP solo se permite en localhost."}
        tenant = str(UUID(tenant)) if tenant else ""
        client = str(UUID(client)) if client else ""
        if data.get("groups", {}) != {} or data.get("app_roles", APP_ROLES) != APP_ROLES:
            return 400, {"error": "Los roles de Vaultline son fijos. Asigna usuarios y grupos en Microsoft Entra."}
        secret = data.get("secret", "").strip()
        clear = data.get("clear_secret", False)
        if type(clear) is not bool or (clear and secret):
            return 400, {"error": "Elige reemplazar o eliminar el secreto, no ambas acciones."}
        if not secret and not clear:
            secret = self.config["secret"]
            if secret and (tenant, client) != (self.config["tenant"], self.config["client"]):
                return 400, {"error": "Al cambiar de directorio o aplicación, reemplaza o elimina el secreto."}
        if data["enabled"] and not (origin and tenant and client and secret):
            return 400, {"error": "Completa el proveedor antes de activar SSO."}
        candidate = dict(enabled=data["enabled"], tenant=tenant, client=client, origin=origin,
                         secret=secret)
        provider = self._provider(candidate)
        self.repo.save_entra(self.codec.encrypt(json.dumps(candidate)))
        self.config, self.auth.entra = candidate, provider
        self.requires_review = False
        self.revision = secrets.token_hex(16)
        return None

    def respond(self, handler, *, write=False, head_only=False):
        data = handler._read_json_body() if write else None
        with self.lock:
            status, response = 503, {"error": "No se pudo acceder a la configuración SSO. Revisa el almacenamiento y la clave."}
            if not self.unavailable:
                try:
                    failure = self.update(data) if write else None
                    public = {k: self.config[k] for k in ("enabled", "tenant", "client", "origin")}
                    public.update(app_roles=APP_ROLES, requires_review=self.requires_review)
                    public.update(revision=self.revision, has_secret=bool(self.config["secret"]), forced=self.forced)
                    status, response = failure or (200, public)
                except (ValueError, KeyError, AttributeError, TypeError):
                    status, response = 400, {"error": "Verifica la URL, los identificadores y las asignaciones."}
                except Exception:
                    pass
        return handler._write_json(status, response, head_only=head_only, extra_headers={"Cache-Control": "no-store"})
