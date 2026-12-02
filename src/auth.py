"""Simple stdlib password hashing (PBKDF2-SHA256) and signed session cookies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from typing import Optional

SESSION_COOKIE_NAME = "idscam_session"
SESSION_TTL_SECONDS = 7 * 24 * 3600
PBKDF2_ITERATIONS = 200_000
DEFAULT_DEV_PASSWORD = "imphnen2026"


def hash_password(password: str, *, salt_hex: Optional[str] = None) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password tidak boleh kosong.")
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived, expected)


def get_session_secret() -> str:
    """Return signing secret from AUTH_SECRET or derive deterministically from SUPABASE_SERVICE_KEY."""
    explicit = os.getenv("AUTH_SECRET", "").strip()
    if explicit:
        return explicit
    fallback_seed = os.getenv("SUPABASE_SERVICE_KEY", "").strip() or "id-scam-pipeline-local-secret"
    return hashlib.sha256(f"idscam-session:{fallback_seed}".encode("utf-8")).hexdigest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def create_session_token(
    username: str,
    *,
    secret: Optional[str] = None,
    ttl_seconds: int = SESSION_TTL_SECONDS,
) -> str:
    """Create a signed, expiring session token for `username`."""
    key = (secret or get_session_secret()).encode("utf-8")
    payload = {
        "u": username.strip(),
        "exp": int(time.time()) + max(60, int(ttl_seconds)),
    }
    body = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_session_token(token: Optional[str], *, secret: Optional[str] = None) -> Optional[str]:
    """Verify signature and expiry of a session token; return username or None."""
    if not token or "." not in token:
        return None
    body, sig = token.split(".", 1)
    key = (secret or get_session_secret()).encode("utf-8")
    expected_sig = _b64url_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        data = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception:
        return None
    username = str(data.get("u") or "").strip()
    exp = int(data.get("exp") or 0)
    if not username or exp < int(time.time()):
        return None
    return username


def main(argv: Optional[list[str]] = None) -> int:
    """CLI helper: `python -m src.auth hash <password>`."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) >= 2 and args[0] == "hash":
        print(hash_password(args[1]))
        return 0
    print("Usage: python -m src.auth hash <password>", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
