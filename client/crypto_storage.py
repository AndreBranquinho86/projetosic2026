"""Standard password hashing (Scrypt), secret encryption at rest (AES-256-GCM),
safe file writes, and in-memory zeroization helpers.

Uses only established primitives from the `cryptography` library (§10.1).
Never logs plaintext passwords, salts, keys, or OTP codes (§8).
"""

from __future__ import annotations

import base64
import hmac
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


DEFAULT_SCRYPT_PARAMS: dict[str, int] = {
    "n": 2**14,
    "r": 8,
    "p": 1,
    "dklen": 32,
}
MIN_PASSWORD_LENGTH = 8
SALT_SIZE_BYTES = 16
NONCE_SIZE_BYTES = 12
ENVELOPE_VERSION = 1


class CryptoStorageError(Exception):
    """Raised when hashing, encrypting, or decrypting local secrets fails."""


def zeroize(buffer: bytearray | None) -> None:
    """Best-effort overwrite of a mutable bytearray holding sensitive material."""
    if buffer is None:
        return
    for i in range(len(buffer)):
        buffer[i] = 0


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def _derive_scrypt_key(
    password: str,
    salt: bytes,
    params: dict[str, int] | None = None,
) -> tuple[bytes, dict[str, int]]:
    if not isinstance(password, str) or not password:
        raise CryptoStorageError("Password must be a non-empty string.")
    p = dict(DEFAULT_SCRYPT_PARAMS if params is None else params)
    n = int(p["n"])
    r = int(p["r"])
    parallel = int(p["p"])
    dklen = int(p["dklen"])
    kdf = Scrypt(salt=salt, length=dklen, n=n, r=r, p=parallel)
    derived = kdf.derive(password.encode("utf-8"))
    return derived, {"n": n, "r": r, "p": parallel, "dklen": dklen}


def hash_password(
    password: str,
    params: dict[str, int] | None = None,
) -> tuple[str, str, dict[str, int]]:
    """Hash a password with Scrypt and a fresh per-user random salt.

    Returns (password_hash_b64, salt_b64, kdf_params).
    """
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise CryptoStorageError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    salt = os.urandom(SALT_SIZE_BYTES)
    derived, used_params = _derive_scrypt_key(password, salt, params)
    return _b64e(derived), _b64e(salt), used_params


def verify_password(
    password: str,
    password_hash_b64: str,
    salt_b64: str,
    params: dict[str, int],
) -> bool:
    """Verify a password against a stored Scrypt hash in constant time."""
    if not isinstance(password, str) or not password:
        return False
    try:
        expected = _b64d(password_hash_b64)
        salt = _b64d(salt_b64)
        candidate, _ = _derive_scrypt_key(password, salt, params)
    except Exception:
        return False
    return hmac.compare_digest(candidate, expected)


def encrypt_secret(
    plaintext: bytes,
    password: str,
    aad: bytes,
    params: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Encrypt a secret (e.g., user private key or TOTP seed) with AES-256-GCM.

    Key is derived from `password` with Scrypt and a fresh random salt.
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise CryptoStorageError("Plaintext secret must be bytes or bytearray.")
    salt = os.urandom(SALT_SIZE_BYTES)
    nonce = os.urandom(NONCE_SIZE_BYTES)
    key, used_params = _derive_scrypt_key(password, salt, params)
    try:
        ciphertext = AESGCM(key).encrypt(nonce, bytes(plaintext), aad)
    finally:
        # Clear local Python reference promptly (note: immutable bytes cannot be overwritten)
        del key
    return {
        "version": ENVELOPE_VERSION,
        "cipher": "AES-256-GCM",
        "kdf": "scrypt",
        "kdf_params": used_params,
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
    }


def decrypt_secret(
    envelope: dict[str, Any],
    password: str,
    aad: bytes,
) -> bytearray:
    """Decrypt an AES-256-GCM envelope and return plaintext inside a mutable bytearray."""
    if not isinstance(envelope, dict):
        raise CryptoStorageError("Invalid encrypted secret envelope.")
    if envelope.get("version") != ENVELOPE_VERSION:
        raise CryptoStorageError("Unsupported encrypted secret envelope version.")
    if envelope.get("cipher") != "AES-256-GCM" or envelope.get("kdf") != "scrypt":
        raise CryptoStorageError("Unsupported cipher or KDF in encrypted secret envelope.")
    try:
        salt = _b64d(envelope["salt"])
        nonce = _b64d(envelope["nonce"])
        ciphertext = _b64d(envelope["ciphertext"])
        params = dict(envelope["kdf_params"])
    except (KeyError, ValueError, TypeError) as exc:
        raise CryptoStorageError("Malformed encrypted secret envelope.") from exc

    key, _ = _derive_scrypt_key(password, salt, params)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoStorageError("Failed to decrypt secret: invalid password or tampered data.") from exc
    finally:
        del key
    return bytearray(plaintext)


def write_private_bytes(path: str | Path, data: bytes) -> Path:
    """Atomically write sensitive bytes with restrictive file permissions (0600 on POSIX)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp_", suffix=".sec")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise
    return target


def write_private_json(path: str | Path, payload: dict[str, Any]) -> Path:
    """Atomically write a JSON object with restrictive permissions."""
    encoded = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    return write_private_bytes(path, encoded)


def read_json_file(path: str | Path) -> dict[str, Any]:
    """Read and parse a JSON object from disk."""
    raw = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise CryptoStorageError(f"Expected JSON object in {path}.")
    return data
