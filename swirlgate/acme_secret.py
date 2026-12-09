"""The DNS provider's API token for ACME: /etc/swirlgate/acme.secret, root 0600, one line in
certbot's credentials format (`dns_cloudflare_api_token = <token>`) that `certbot --dns-<provider>-credentials`
reads. Never in swirlgate.toml, the history, a backup listing, the audit log, a log line or a page: the
console can learn only *whether* it is set, and for which provider.

write() takes the token from the caller (swirlgate-priv reads it from stdin, never argv, so it is not
in `ps` or the sudo log) and refuses what could break out of the one-line file."""
from __future__ import annotations

import re
from pathlib import Path

from swirlgate import config, fsio

SECRET = "etc/swirlgate/acme.secret"
TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{8,256}$")     # what API tokens look like; no space, no quote


class SecretError(ValueError):
    pass


def check(provider: str, token: str) -> None:
    if provider not in config.ACME_PROVIDERS:
        raise SecretError("provider: " + " | ".join(config.ACME_PROVIDERS))
    if not TOKEN_RE.match(token):
        raise SecretError("8-256 characters: letters, digits and . _ ~ + / = - (no spaces, no quotes)")


def write(root: Path | str, provider: str, token: str) -> Path:
    check(provider, token)
    path = Path(root) / SECRET
    path.parent.mkdir(parents=True, exist_ok=True)
    fsio.atomic_write(path, f"{config.ACME_PROVIDERS[provider].secret_key} = {token}\n", mode=0o600)
    return path


def remove(root: Path | str) -> bool:
    try:
        (Path(root) / SECRET).unlink()
        return True
    except FileNotFoundError:
        return False


def read_token(root: Path | str) -> str | None:
    """The token, for redacting it from what certbot prints. Never returned to a caller outside
    swirlgate/console_cert.py."""
    try:
        line = (Path(root) / SECRET).read_text().strip()
    except OSError:
        return None
    key, sep, value = line.partition("=")
    return value.strip() if sep and key.strip() else None


def is_set(root: Path | str) -> bool:
    return provider_of(root) is not None


def provider_of(root: Path | str) -> str | None:
    """The provider the stored token is for (judged by the key on its line), or None: no file, or a
    line no provider owns."""
    try:
        text = (Path(root) / SECRET).read_text()
    except OSError:
        return None
    key = text.partition("=")[0].strip()
    return next((name for name, p in config.ACME_PROVIDERS.items() if p.secret_key == key), None)
