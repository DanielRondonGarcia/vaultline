"""Optional, single-tenant Microsoft Entra authorization-code flow."""
import base64
import hashlib
import logging
import os
import re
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
APP_ROLES = {"Vaultline.Reader": "viewer", "Vaultline.Operator": "operator", "Vaultline.Admin": "admin"}


class _EntraFailure(ValueError):
    """Only fixed internal stage names may be passed here."""


def _profile(claims):
    """Display data only. Authorization and ownership always use tenant + oid."""
    def text(key):
        value = claims.get(key)
        if not isinstance(value, str):
            return ""
        return " ".join("".join(c if c.isprintable() else " " for c in value).split())

    for key in ("email", "preferred_username", "upn"):
        email = text(key)
        if len(email) <= 254 and re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", email):
            break
    else:
        email = ""
    return {"display_name": text("name")[:120], "email": email}


def entra_requester(session):
    if not session or session.get("provider") != "entra":
        return ""
    name, email = session.get("display_name"), session.get("email")
    label = f"{name} <{email}>" if name and email and name != email else name or email or session["username"]
    return "Entra: " + label


def is_local_http(origin):
    if not re.fullmatch(r"http://localhost(?::[0-9]{1,5})?", origin):
        return False
    try:
        return urlsplit(origin).port != 0
    except ValueError:
        return False


class Entra:
    def __init__(self, ttl, config=None):
        self.enabled = False
        self.ttl = ttl
        self.lock = threading.Lock()
        self.pending = {}
        self.sessions = {}
        if config is not None:
            if config["enabled"]:
                self.tenant, self.client, self.secret = config["tenant"], config["client"], config["secret"]
                self.redirect = config["origin"] + ROOT + "/callback"
                self.authority = "https://login.microsoftonline.com/" + self.tenant
                self.enabled = True
            return
        if os.getenv("CONTROL_PLANE_ENTRA_ENABLED", "").lower() != "true":
            return
        try:
            self.tenant = str(UUID(os.environ["CONTROL_PLANE_ENTRA_TENANT_ID"]))
            self.client = str(UUID(os.environ["CONTROL_PLANE_ENTRA_CLIENT_ID"]))
            self.secret = os.environ["CONTROL_PLANE_ENTRA_CLIENT_SECRET"].strip()
            public_url = os.environ["CONTROL_PLANE_PUBLIC_URL"]
            origin = urlsplit(public_url)
            if ((origin.scheme != "https" and not is_local_http(public_url.removesuffix("/")))
                    or not origin.hostname or origin.username is not None
                    or origin.path not in ("", "/") or origin.query or origin.fragment or not self.secret):
                return
            self.redirect = origin.scheme + "://" + origin.netloc + ROOT + "/callback"
            self.authority = "https://login.microsoftonline.com/" + self.tenant
            self.enabled = True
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
            raise _EntraFailure("authorization")
        with self.lock:
            pending = self.pending.pop(binding, None)
        if not pending:
            raise _EntraFailure("flow_expired_or_consumed")
        expiry, (state, nonce, verifier) = pending
        if expiry <= time.time() or args.get("state") != [state]:
            raise _EntraFailure("state")
        token = requests.post(self.authority + "/oauth2/v2.0/token", timeout=10, allow_redirects=False,
                              data=dict(client_id=self.client, client_secret=self.secret, code=args["code"][0],
                                        redirect_uri=self.redirect, grant_type="authorization_code", code_verifier=verifier))
        if token.status_code != 200:
            raise _EntraFailure("token_exchange")
        raw = token.json()["id_token"]
        kid = jwt.get_unverified_header(raw)["kid"]
        keys = requests.get(self.authority + "/discovery/v2.0/keys", timeout=10, allow_redirects=False)
        if keys.status_code != 200 or not isinstance(kid, str) or not kid:
            raise _EntraFailure("signing_keys")
        issuer = self.authority + "/v2.0"
        candidates = [k for k in keys.json()["keys"] if k.get("kid") == kid and k.get("use") == "sig"
                and k.get("kty") == "RSA" and k.get("issuer", issuer).replace("{tenantid}", self.tenant) == issuer]
        if len(candidates) != 1:
            raise _EntraFailure("signing_key_selection")
        key = candidates[0]
        claims = jwt.decode(raw, jwt.PyJWK.from_dict(key, algorithm="RS256").key, algorithms=["RS256"],
                            issuer=issuer, audience=self.client,
                            options={"strict_aud": True, "require": ["exp", "nbf", "iat", "sub"]})
        roles = claims.get("roles", [])
        if (claims.get("tid") != self.tenant or claims.get("ver") != "2.0" or claims.get("nonce") != nonce
                or not claims["sub"] or not isinstance(roles, list) or not all(isinstance(r, str) for r in roles)):
            raise _EntraFailure("claims")
        matched = {APP_ROLES[r] for r in roles if r in APP_ROLES}
        if not matched:
            raise _EntraFailure("no_matching_role")
        # AuthService imports Entra; defer the import to reuse its permission hierarchy.
        from src.control_plane.auth import ROLE_ORDER
        role = max(matched, key=ROLE_ORDER.__getitem__)
        username = f"entra:{self.tenant}:{UUID(claims['oid'])}"
        if username in users:
            raise _EntraFailure("identity_conflict")
        session = "entra-" + secrets.token_urlsafe(32)
        self._store(self.sessions, session, min(claims["exp"], time.time() + self.ttl),
                    dict(username=username, role=role, must_change_password=False, provider="entra", **_profile(claims)))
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
            if FLOW_COOKIE not in cookie:
                raise _EntraFailure("flow_cookie")
            session = provider.complete(cookie[FLOW_COOKIE].value, urlsplit(handler.path).query, auth.users)
            handler._log_identity = provider.lookup(session, auth.users)
            location = "/"
    except Exception as exc:
        # Never log provider responses, callback parameters or exception messages.
        session = None
        stage = exc.args[0] if isinstance(exc, _EntraFailure) else "unexpected"
        logging.getLogger(__name__).warning("Entra sign-in failed stage=%s type=%s", stage, type(exc).__name__)
    handler.send_response(303)
    handler.send_header("Location", location)
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Set-Cookie", f"{FLOW_COOKIE}={binding}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={300 if binding else 0}")
    if session:
        handler.send_header("Set-Cookie", f"cp_session={session}; Path=/; Secure; HttpOnly; SameSite=Lax")
    handler.send_header("Content-Length", "0")
    handler.end_headers()
