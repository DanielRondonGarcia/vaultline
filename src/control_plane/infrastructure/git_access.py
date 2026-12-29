"""Repository-bound Git access. Never persist authentication in a mirror."""
import json
import os
import re
import shlex
import tempfile
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit


def generic_url(url):
    if not isinstance(url, str) or len(url) > 1024 or not re.fullmatch(
        r"(?:https://|ssh://[A-Za-z0-9_][A-Za-z0-9_.-]*@)"
        r"[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?(?:/[A-Za-z0-9_.~-]+)+", url
    ):
        raise ValueError("Expected an HTTPS or SSH clone URL")
    parsed = urlsplit(url)
    if parsed.port == 0 or any(not part.strip(".") for part in parsed.path[1:].split("/")):
        raise ValueError("Invalid Git address")
    return url


def bound_fields(source, value):
    try:
        data = json.loads(value)
    except (ValueError, TypeError):
        raise ValueError("Invalid Git secret") from None
    if not isinstance(data, dict) or data.get("url") != source.url:
        raise ValueError("Git credential does not match repository")
    if not all(isinstance(v, str) and v.strip() and "\0" not in v for v in data.values()):
        raise ValueError("Invalid Git credential fields")
    if source.url.startswith("https://"):
        if set(data) != {"url", "username", "password"} or re.search(r"[:\r\n]", data["username"]):
            raise ValueError("Expected HTTPS credentials")
    elif (set(data) != {"url", "private_key", "host_key"}
          or not re.fullmatch(r"(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp(?:256|384|521)) [a-zA-Z0-9+/]+=*", data["host_key"])
          or not data["private_key"].startswith("-----BEGIN ")):
        raise ValueError("Expected a private key and a single SSH server public key")
    return data


@contextmanager
def access(source, value):
    if source.provider != "generic":
        yield source.environment(value)
        return
    data = bound_fields(source, value)
    if source.url.startswith("https://"):
        yield source.environment(data["password"], username=data["username"])
        return

    with tempfile.TemporaryDirectory(prefix="vl-git-") as folder:
        key = Path(folder) / "identity"
        known = Path(folder) / "known_hosts"
        with open(key, "w", encoding="utf-8", newline="\n",
                  opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
            stream.write(data["private_key"].replace("\r", "").strip() + "\n")
        known.write_text("vaultline " + data["host_key"] + "\n", encoding="ascii")
        env = source.environment("")
        env.update(GIT_ALLOW_PROTOCOL="ssh", GIT_SSH_VARIANT="ssh", GIT_SSH_COMMAND=shlex.join([
            "ssh", "-F", "none", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oIdentityAgent=none", "-oStrictHostKeyChecking=yes", "-oHostKeyAlias=vaultline",
            "-oGlobalKnownHostsFile=none", "-oUserKnownHostsFile=" + known.as_posix(),
            "-oPreferredAuthentications=publickey", "-i", key.as_posix(),
        ]))
        yield env
