"""Password hashing with the standard library's scrypt — no extra package to ship in the .deb.

n=2**14, r=8 costs 16 MB and roughly 50 ms per hash on an old desktop: slow enough to make
offline guessing expensive, fast enough that a sign-in does not stall the console.
"""
import base64
import hashlib
import hmac
import secrets

N, R, P = 2**14, 8, 1
MIN_LENGTH = 10
MIN_DIFFERENT = 4          # different characters: `aaaaaaaaaa` and `1212121212` are long and no password


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, dklen=32)
    return f"scrypt${N}${R}${P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt),
                                n=int(n), r=int(r), p=int(p), dklen=len(expected))
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


def check_strength(password: str) -> str | None:
    """A reason the password is refused, or None."""
    if len(password) < MIN_LENGTH:
        return f"Use at least {MIN_LENGTH} characters."
    if len(set(password)) < MIN_DIFFERENT:
        return f"Use at least {MIN_DIFFERENT} different characters."
    return None


# Dummy hash for unknown usernames: verifying against it takes as long as a real check, so
# response time does not reveal which usernames exist.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
