"""Cryptographic verification for certificates, signed policies, and revocation bundles.

Fail-closed: any missing key, invalid signature, expired timestamp, or rollback attempt
is explicitly rejected with a stable reason code (§7.2, §7.4, §19).
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .models import CredentialStatus, SignedBundle, canonical_json_bytes


class VerificationError(Exception):
    """Raised when signature, certificate, expiry, or anti-rollback validation fails."""

    def __init__(self, message: str, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def load_public_key_from_cert_or_pem(pem_path: str | Path) -> ec.EllipticCurvePublicKey:
    """Load an EC P-256 public key from an X.509 certificate PEM or public key PEM."""
    raw = Path(pem_path).read_bytes()
    try:
        cert = x509.load_pem_x509_certificate(raw)
        pub = cert.public_key()
    except ValueError:
        from cryptography.hazmat.primitives import serialization

        pub = serialization.load_pem_public_key(raw)
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise VerificationError(
            "Authority signing key must be an ECDSA P-256 (secp256r1) public key.",
            "INVALID_KEY_TYPE",
        )
    return pub


def inspect_x509_certificate(
    cert_path: str | Path,
    *,
    ca_cert_path: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate basic X.509 fields (fingerprint, validity, optional CA signature)."""
    raw = Path(cert_path).read_bytes()
    try:
        cert = x509.load_pem_x509_certificate(raw)
    except Exception as exc:
        raise VerificationError(f"Unable to parse X.509 certificate: {exc}", "CERT_INVALID") from exc

    ref_time = datetime.now(timezone.utc) if now is None else now
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    status = CredentialStatus.VALID.value
    if ref_time < not_before or ref_time > not_after:
        status = CredentialStatus.EXPIRED.value

    if ca_cert_path is not None:
        try:
            ca_cert = x509.load_pem_x509_certificate(Path(ca_cert_path).read_bytes())
            if cert.issuer != ca_cert.subject:
                raise VerificationError("Certificate issuer does not match CA subject.", "CERT_CHAIN_INVALID")
            ca_pub = ca_cert.public_key()
            if isinstance(ca_pub, ec.EllipticCurvePublicKey):
                ca_pub.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    ec.ECDSA(cert.signature_hash_algorithm),
                )
            else:
                raise VerificationError("Unsupported CA public key type.", "CERT_CHAIN_INVALID")
        except VerificationError:
            raise
        except Exception as exc:
            raise VerificationError(
                f"Certificate chain signature validation failed: {exc}",
                "CERT_CHAIN_INVALID",
            ) from exc

    return {
        "fingerprint": fingerprint,
        "serial": f"{cert.serial_number:x}",
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "credential_status": status,
    }


def parse_iso_utc(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def verify_signed_bundle(
    bundle: SignedBundle,
    *,
    authority_public_key: ec.EllipticCurvePublicKey,
    expected_type: str | None = None,
    current_version: int = 0,
    now: datetime | None = None,
) -> None:
    """Verify integrity, issuer signature, freshness, and strict anti-rollback on a bundle.

    Raises `VerificationError` with a stable `reason_code` on any failure (fail-closed).
    """
    if expected_type is not None and bundle.bundle_type != expected_type:
        raise VerificationError(
            f"Expected bundle type '{expected_type}', got '{bundle.bundle_type}'.",
            "BUNDLE_TYPE_MISMATCH",
        )

    # Anti-rollback (§7.4): version MUST be strictly greater than current installed version.
    if bundle.version <= current_version:
        raise VerificationError(
            f"Rollback rejected for {bundle.bundle_type}: version {bundle.version} <= current {current_version}.",
            "BUNDLE_ROLLBACK_REJECTED",
        )

    # Validity check
    ref_time = datetime.now(timezone.utc) if now is None else now
    try:
        issued_dt = parse_iso_utc(bundle.issued_at)
    except ValueError as exc:
        raise VerificationError("Invalid issued_at timestamp.", "BUNDLE_MALFORMED") from exc
    if issued_dt > ref_time:
        # Allow a tiny 60-second clock skew tolerance only
        if (issued_dt - ref_time).total_seconds() > 60:
            raise VerificationError("Bundle issued_at is in the future.", "BUNDLE_NOT_YET_VALID")

    if bundle.expires_at is not None:
        try:
            expires_dt = parse_iso_utc(bundle.expires_at)
        except ValueError as exc:
            raise VerificationError("Invalid expires_at timestamp.", "BUNDLE_MALFORMED") from exc
        if ref_time > expires_dt:
            raise VerificationError("Bundle has expired.", "BUNDLE_EXPIRED")

    # Signature check (ECDSA P-256 + SHA-256 over canonical JSON)
    try:
        sig_bytes = base64.b64decode(bundle.signature.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise VerificationError("Malformed Base64 signature.", "BUNDLE_SIGNATURE_INVALID") from exc

    message = canonical_json_bytes(bundle.unsigned_body())
    try:
        authority_public_key.verify(sig_bytes, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise VerificationError(
            "Bundle digital signature verification failed.",
            "BUNDLE_SIGNATURE_INVALID",
        ) from exc
