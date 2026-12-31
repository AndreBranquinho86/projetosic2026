"""Small wrappers around vetted cryptographic primitives from cryptography."""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.exceptions import InvalidSignature


class CryptoError(ValueError):
    """Raised when key material or a cryptographic operation is invalid."""


def canonical_json(value: Any) -> bytes:
    """Canonical JSON encoding shared by signed protocol messages."""
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise CryptoError("Value cannot be represented as canonical JSON.") from exc


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value: str, *, max_bytes: int = 65536) -> bytes:
    if not isinstance(value, str) or len(value) > max_bytes * 2:
        raise CryptoError("Invalid or oversized Base64 value.")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise CryptoError("Malformed Base64 value.") from exc
    if len(decoded) > max_bytes:
        raise CryptoError("Decoded value exceeds size limit.")
    return decoded


def generate_ephemeral_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def serialize_public_key(key: ec.EllipticCurvePublicKey) -> str:
    return b64e(key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))


def load_ec_public_key(encoded: str) -> ec.EllipticCurvePublicKey:
    try:
        raw = b64d(encoded, max_bytes=1024)
        key = serialization.load_der_public_key(raw)
    except Exception as exc:
        raise CryptoError("Invalid ephemeral public key.") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise CryptoError("Only P-256 ephemeral public keys are accepted.")
    return key


def sign(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> str:
    return b64e(private_key.sign(data, ec.ECDSA(hashes.SHA256())))


def verify(public_key: ec.EllipticCurvePublicKey, signature: str, data: bytes) -> None:
    try:
        public_key.verify(b64d(signature, max_bytes=256), data, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, CryptoError, ValueError) as exc:
        raise CryptoError("Digital signature verification failed.") from exc


def load_private_key_pem(pem: bytes | bytearray, password: bytes | None = None):
    try:
        key = serialization.load_pem_private_key(bytes(pem), password=password)
    except (ValueError, TypeError) as exc:
        raise CryptoError("Unable to load private key PEM.") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise CryptoError("Identity signing key must be ECDSA P-256.")
    return key


def load_certificate_pem(pem_or_b64: str) -> x509.Certificate:
    try:
        raw = b64d(pem_or_b64, max_bytes=32768)
        return x509.load_pem_x509_certificate(raw)
    except Exception as exc:
        raise CryptoError("Invalid X.509 certificate encoding.") from exc


def certificate_fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def certificate_public_key(cert: x509.Certificate) -> ec.EllipticCurvePublicKey:
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise CryptoError("Certificate must contain an ECDSA P-256 public key.")
    return key


def ecdh_shared_secret(private_key, peer_public_key) -> bytes:
    try:
        return private_key.exchange(ec.ECDH(), peer_public_key)
    except Exception as exc:
        raise CryptoError("Ephemeral ECDH failed.") from exc


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()
