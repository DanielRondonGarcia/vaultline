"""Optional, single-tenant Microsoft Entra authorization-code flow."""
import base64
import hashlib
import json
import os
import secrets
import threading
import time
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import UUID

import jwt
import requests

ROOT = "/api/v1/auth/entra"
FLOW_COOKIE = "__Host-vl-flow"


class Entra:
    def __init__(self, ttl, config=None):
        self.enabled = False
        self.ttl = ttl
        self.lock = threading.Lock()
        self.pending = {}
        self.sessions = {}
        self.app_roles = {}
        if config is not None:
            if config["enabled"]:
                self.tenant, self.client, self.secret = config["tenant"], config["client"], config["secret"]
                self.redirect = config["origin"] + ROOT + "/callback"
                self.authority = "https://login.microsoftonline.com/" + self.tenant
                self.roles, self.app_roles = config["groups"], config["app_roles"]
                self.enabled = True
            return
        if os.getenv("CONTROL_PLANE_ENTRA_ENABLED", "").lower() != "true":
            return
        try:
            self.tenant = str(UUID(os.environ["CONTROL_PLANE_ENTRA_TENANT_ID"]))
            self.client = str(UUID(os.environ["CONTROL_PLANE_ENTRA_CLIENT_ID"]))
            self.secret = os.environ["CONTROL_PLANE_ENTRA_CLIENT_SECRET"].strip()
            origin = urlsplit(os.environ["CONTROL_PLANE_PUBLIC_URL"])
            if (origin.scheme != "https" or not origin.hostname or origin.username is not None
                    or origin.path not in ("", "/") or origin.query or origin.fragment or not self.secret):
                return
            self.redirect = "https://" + origin.netloc + ROOT + "/callback"
            self.authority = "https://login.microsoftonline.com/" + self.tenant
            groups = json.loads(os.environ["CONTROL_PLANE_ENTRA_GROUPS"])
            if not isinstance(groups, dict) or not groups:
                return
            self.roles = {str(UUID(k)): v for k, v in groups.items()}
            self.enabled = all(role in ("viewer", "operator", "admin") for role in self.roles.values())
        except (KeyError, ValueError):
            return  # A broken SSO configuration must not block emergency local access.

    def _store(self, pool, key, expiry, value):
        with self.lock:
            now = time.time()
            for stale in [k for k, (end, _) in pool.items() if end <= now]:
                del pool[stale]
            if len(pool) >= 2048 or expiry <= now:
                raise ValueError("Session unavailable")
            pool[key] = expiry, value

    def start(self):
        binding, state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(4))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        self._store(self.pending, binding, time.time() + 300, (state, nonce, verifier))
        params = urlencode(dict(client_id=self.client, redirect_uri=self.redirect, scope="openid profile",
                                response_type="code", response_mode="query", state=state, nonce=nonce,
                                code_challenge=challenge, code_challenge_method="S256"))
        return self.authority + "/oauth2/v2.0/authorize?" + params, binding

    def complete(self, binding, query, users):
        args = parse_qs(query, max_num_fields=16)
        if "error" in args or len(args.get("code", [])) != 1:
            raise ValueError
        with self.lock:
            expiry, (state, nonce, verifier) = self.pending.pop(binding)
        if expiry <= time.time() or args.get("state") != [state]:
            raise ValueError
        token = requests.post(self.authority + "/oauth2/v2.0/token", timeout=10, allow_redirects=False,
                              data=dict(client_id=self.client, client_secret=self.secret, code=args["code"][0],
                                        redirect_uri=self.redirect, grant_type="authorization_code", code_verifier=verifier))
        if token.status_code != 200:
            raise ValueError
        raw = token.json()["id_token"]
        kid = jwt.get_unverified_header(raw)["kid"]
        keys = requests.get(self.authority + "/discovery/v2.0/keys", timeout=10, allow_redirects=False)
        if keys.status_code != 200 or not isinstance(kid, str) or not kid:
            raise ValueError
        issuer = self.authority + "/v2.0"
        key, = [k for k in keys.json()["keys"] if k.get("kid") == kid and k.get("use") == "sig"
                and k.get("kty") == "RSA" and k.get("issuer", issuer).replace("{tenantid}", self.tenant) == issuer]
        claims = jwt.decode(raw, jwt.PyJWK.from_dict(key, algorithm="RS256").key, algorithms=["RS256"],
                            issuer=issuer, audience=self.client,
                            options={"strict_aud": True, "require": ["exp", "nbf", "iat", "sub"]})
        groups, roles = claims.get("groups", []), claims.get("roles", [])
        if (claims["tid"] != self.tenant or claims["ver"] != "2.0" or claims["nonce"] != nonce
                or not claims["sub"] or not isinstance(groups, list) or not isinstance(roles, list)
                or (self.roles and ("hasgroups" in claims or "groups" in claims.get("_claim_names", {})))):
            raise ValueError
        matched = {self.roles[g] for g in groups if g in self.roles}
        matched.update(self.app_roles[r] for r in roles if r in self.app_roles)
        role, = matched
        username = f"entra:{self.tenant}:{UUID(claims['oid'])}"
        if username in users:
            raise ValueError
        session = "entra-" + secrets.token_urlsafe(32)
        self._store(self.sessions, session, min(claims["exp"], time.time() + self.ttl),
                    dict(username=username, role=role, must_change_password=False, provider="entra"))
        return session

    def lookup(self, token, users):
        with self.lock:
            expiry, identity = self.sessions.get(token, (0, None))
            if expiry > time.time() and identity["username"] not in users:
                return identity.copy()
            self.sessions.pop(token, None)

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token, None)


def handle_entra(handler, path, head_only):
    auth = handler._auth_service()
    provider = auth.entra
    if path == ROOT:
        return handler._write_json(200, {"enabled": provider.enabled}, head_only=head_only,
                                   extra_headers={"Cache-Control": "no-store"})
    if head_only or not provider.enabled or path not in (ROOT + "/login", ROOT + "/callback"):
        return handler._write_json(404, {"error": "not found"}, head_only=head_only)
    location, binding, session = "/login?entra=failed", "", None
    try:
        if path == ROOT + "/login":
            location, binding = provider.start()
        else:
            cookie = SimpleCookie(handler.headers.get("Cookie", ""))
            session = provider.complete(cookie[FLOW_COOKIE].value, urlsplit(handler.path).query, auth.users)
            location = "/"
    except Exception:
        # Never send or log provider responses, callback parameters or HTTP exceptions.
        pass
    handler.send_response(303)
    handler.send_header("Location", location)
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Set-Cookie", f"{FLOW_COOKIE}={binding}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={300 if binding else 0}")
    if session:
        handler.send_header("Set-Cookie", f"cp_session={session}; Path=/; Secure; HttpOnly; SameSite=Lax")
    handler.send_header("Content-Length", "0")
    handler.end_headers()
