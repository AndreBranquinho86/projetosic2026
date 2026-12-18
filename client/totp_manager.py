"""TOTP second-factor manager for SecureLabBLE Client (§8).

Wraps `pyotp` (RFC 6238) and prevents reuse of the same TOTP code within its time window.
Never logs or persists plaintext TOTP secrets or one-time codes.
"""

from __future__ import annotations

import hmac
import time
from typing import Any

import pyotp

from .crypto_storage import decrypt_secret, encrypt_secret


DEFAULT_TOTP_DIGITS = 6
DEFAULT_TOTP_INTERVAL = 30
DEFAULT_ISSUER = "SecureLabBLE"
DEFAULT_VALID_WINDOW = 1


def _totp_aad(user_id: str) -> bytes:
    return f"securelabble:totp-secret:{user_id}".encode("utf-8")


def generate_totp_secret() -> str:
    """Generate a random Base32 TOTP secret."""
    return pyotp.random_base32()


def build_provisioning_uri(
    secret: str,
    username: str,
    issuer: str = DEFAULT_ISSUER,
) -> str:
    """Build an otpauth:// provisioning URI suitable for authenticator apps."""
    totp = pyotp.TOTP(
        secret,
        digits=DEFAULT_TOTP_DIGITS,
        interval=DEFAULT_TOTP_INTERVAL,
    )
    return totp.provisioning_uri(name=username, issuer_name=issuer)


def encrypt_totp_secret(secret: str, password: str, user_id: str) -> dict[str, Any]:
    """Encrypt a Base32 TOTP secret at rest bound to `user_id`."""
    return encrypt_secret(secret.encode("ascii"), password, aad=_totp_aad(user_id))


def decrypt_totp_secret(envelope: dict[str, Any], password: str, user_id: str) -> bytearray:
    """Decrypt a Base32 TOTP secret into a mutable bytearray."""
    return decrypt_secret(envelope, password, aad=_totp_aad(user_id))


def verify_totp_code(
    secret: str | bytes | bytearray,
    code: str,
    last_used_step: int | None = None,
    now: float | None = None,
    interval: int = DEFAULT_TOTP_INTERVAL,
    valid_window: int = DEFAULT_VALID_WINDOW,
) -> tuple[bool, int | None, str]:
    """Verify a 6-digit TOTP code with local replay prevention.

    Returns `(accepted, new_last_used_step, reason_code)`.
    """
    if not isinstance(code, str):
        return False, last_used_step, "AUTH_TOTP_INVALID"
    candidate = code.strip()
    if len(candidate) != DEFAULT_TOTP_DIGITS or not candidate.isascii() or not candidate.isdigit():
        return False, last_used_step, "AUTH_TOTP_INVALID"

    secret_str = (
        secret.decode("ascii") if isinstance(secret, (bytes, bytearray)) else secret
    )
    ts = float(time.time() if now is None else now)
    current_step = int(ts // interval)
    totp = pyotp.TOTP(secret_str, digits=DEFAULT_TOTP_DIGITS, interval=interval)

    matched_step: int | None = None
    # Check ascending offsets inside valid_window using constant-time comparison.
    for delta in range(-valid_window, valid_window + 1):
        step = current_step + delta
        if step < 0:
            continue
        expected = totp.at(step * interval)
        if hmac.compare_digest(candidate, expected):
            matched_step = step
            break

    if matched_step is None:
        return False, last_used_step, "AUTH_TOTP_INVALID"

    # Anti-replay: reject codes from a time step already consumed by this user.
    if last_used_step is not None and matched_step <= last_used_step:
        return False, last_used_step, "AUTH_TOTP_REPLAYED"

    return True, matched_step, "OK"
