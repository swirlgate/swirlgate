"""SSH public keys an admin adds in the console ([[ssh_key]] in swirlgate.toml).

A key line ends up in /run/swirlgate/ssh/<user>.keys, which sshd reads next to ~/.ssh/authorized_keys
(packaging/ssh/09-swirlgate-keys.conf). So whatever passes here can log in: the check is strict, and
it is the same in the console, in `swirlgate validate` and in apply.

Accepted: `<type> <base64> [comment]`, one line, nothing else.
- type: ed25519, ECDSA (nistp256/384/521) and their FIDO (sk-) forms, and RSA of at least 3072 bits.
  No DSA, no RSA under 3072.
- the base64 must decode, and the blob must name the same type it was declared as (a key pasted
  under the wrong type is refused rather than guessed).
- no options in front (`command=`, `from=`, `no-pty`…): a key with options means something else
  than "this person may log in", and swirlgate does not render that.
- the comment is printable text up to 200 characters.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct

TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
         "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-rsa")
MIN_RSA_BITS = 3072
MAX_LINE = 16 * 1024
MAX_COMMENT = 200
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")


class SshKeyError(ValueError):
    """Why a key line is refused (shown as is in the console and in config errors)."""


def _string(blob: bytes, at: int) -> tuple[bytes, int]:
    if at + 4 > len(blob):
        raise SshKeyError("the key data is cut short")
    (n,) = struct.unpack(">I", blob[at:at + 4])
    if at + 4 + n > len(blob):
        raise SshKeyError("the key data is cut short")
    return blob[at + 4:at + 4 + n], at + 4 + n


def parse(line: str) -> tuple[str, bytes, str]:
    """A key line → (type, blob, comment), or SshKeyError with the reason."""
    if not isinstance(line, str) or not line.strip():
        raise SshKeyError("empty")
    if len(line) > MAX_LINE:
        raise SshKeyError(f"longer than {MAX_LINE} characters")
    line = line.strip()            # a browser sends the line end of a pasted key as CR LF: it is no second line
    if "\n" in line or "\r" in line:
        raise SshKeyError("one key per line")
    parts = line.split(None, 2)
    if parts[0] not in TYPES:
        if any(parts[0].startswith(o) for o in ("command=", "from=", "no-", "restrict", "permit",
                                                 "environment=", "principals=", "tunnel=", "expiry-time=")):
            raise SshKeyError("options in front of the key are not accepted: paste only '<type> <key> [comment]'")
        if parts[0] in ("ssh-dss",):
            raise SshKeyError("DSA keys are not accepted (use ed25519)")
        raise SshKeyError(f"not a key type swirlgate accepts: {parts[0][:40]!r} (use ssh-ed25519)")
    if len(parts) < 2:
        raise SshKeyError("the key data is missing")
    kind, data = parts[0], parts[1]
    comment = parts[2] if len(parts) > 2 else ""
    try:
        blob = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise SshKeyError("the key data is not valid base64") from None
    inner, at = _string(blob, 0)
    if inner.decode("ascii", "replace") != kind:
        raise SshKeyError(f"the key data is a {inner.decode('ascii', 'replace')[:40]!r} key, not {kind!r}")
    if kind == "ssh-rsa":
        _e, at = _string(blob, at)
        n, at = _string(blob, at)
        bits = int.from_bytes(n, "big").bit_length()
        if bits < MIN_RSA_BITS:
            raise SshKeyError(f"RSA key of {bits} bits: at least {MIN_RSA_BITS} (or use ed25519)")
    if len(comment) > MAX_COMMENT or not comment.isprintable():
        raise SshKeyError(f"the comment must be printable text of at most {MAX_COMMENT} characters")
    return kind, blob, comment


def normalize(line: str) -> str:
    """The one form swirlgate stores and renders: `type base64 [comment]`, single spaces."""
    kind, blob, comment = parse(line)
    out = f"{kind} {base64.b64encode(blob).decode()}"
    return f"{out} {comment}" if comment else out


def fingerprint(line: str) -> str:
    """OpenSSH's SHA256 fingerprint (what `ssh-keygen -lf` and the login log show)."""
    _, blob, _ = parse(line)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def describe(line: str) -> dict:
    kind, _, comment = parse(line)
    return {"type": kind, "fingerprint": fingerprint(line), "comment": comment}
