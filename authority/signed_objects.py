"""Creation of authority-signed grants, policies and revocation bundles."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import re
import secrets
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from common.crypto import CryptoError, canonical_json, sign
from device.constants import KNOWN_ROLES
from device.signed_objects import (
    AuthorizationGrant,
    DevicePolicy,
    RevocationList,
    SignedBundle,
    SignedObjectError,
)

from .pki import (
    AuthorityError,
    certificate_identity,
    certificate_roles,
    validate_certificate,
    validate_signing_key,
)


KNOWN_DEVICE_TYPES = frozenset(
    {"storage-cabinet", "environmental-sensor", "equipment-controller"}
)
HEX128_RE = re.compile(r"[0-9a-f]{32}")
HEX256_RE = re.compile(r"[0-9a-f]{64}")


# Normalize revocation values and remove duplicates before signing.
def _revocation_entries(values: list[str] | tuple[str, ...], field: str) -> list[str]:
    if not isinstance(values, (list, tuple)) or len(values) > 10_000:
        raise AuthorityError(f"{field} must be a list of at most 10000 entries.")
    normalized: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value:
            raise AuthorityError(f"{field} entries must be non-empty strings.")
        entry = value.strip().lower()
        if field in {"revoked_ids", "revoked_grant_ids"}:
            if not HEX128_RE.fullmatch(entry):
                raise AuthorityError(f"{field} entries must be 128-bit hexadecimal IDs.")
        elif field == "revoked_cert_fingerprints":
            if not HEX256_RE.fullmatch(entry):
                raise AuthorityError(f"{field} entries must be SHA-256 fingerprints.")
        else:
            serial = entry.removeprefix("0x")
            if not re.fullmatch(r"[0-9a-f]{1,64}", serial):
                raise AuthorityError(f"{field} entries must be hexadecimal certificate serials.")
            entry = serial.lstrip("0") or "0"
        normalized.append(entry)
    return list(dict.fromkeys(normalized))


def _timestamp(value: datetime, name: str) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise AuthorityError(f"{name} must be a timezone-aware datetime.")
    return value.astimezone(timezone.utc).isoformat()


def _json_object(value: dict[str, Any], name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AuthorityError(f"{name} must be a JSON object.")
    try:
        return json.loads(canonical_json(value))
    except (CryptoError, ValueError) as exc:
        raise AuthorityError(f"{name} is not valid canonical JSON: {exc}") from exc


# Build a grant only for roles certified on the subject's trusted certificate.
def sign_authorization_grant(
    signing_key: ec.EllipticCurvePrivateKey,
    *,
    subject_certificate: x509.Certificate,
    trust_anchor: x509.Certificate,
    role: str,
    actions: list[str] | tuple[str, ...],
    device_types: list[str] | tuple[str, ...] = (),
    device_ids: list[str] | tuple[str, ...] = (),
    policy_version: int = 1,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    context: dict[str, Any] | None = None,
    issuer_id: str = "policy-authority",
    grant_id: str | None = None,
) -> dict[str, Any]:
    """Build and locally verify a grant in the exact format consumed by the device."""
    signing_key = validate_signing_key(signing_key)
    if not isinstance(issuer_id, str) or not issuer_id.strip():
        raise AuthorityError("issuer_id must be a non-empty string.")
    validate_certificate(subject_certificate, trust_anchor, "user-client")
    subject_id = certificate_identity(subject_certificate)
    if role not in certificate_roles(subject_certificate):
        raise AuthorityError("Grant role is not certified for this user.")
    if not isinstance(actions, (list, tuple)) or not actions:
        raise AuthorityError("Grant actions must be a non-empty list.")
    if not isinstance(device_types, (list, tuple)) or not isinstance(device_ids, (list, tuple)):
        raise AuthorityError("Grant device scopes must be lists.")
    if any(not isinstance(item, str) or not item for item in actions):
        raise AuthorityError("Grant actions must contain non-empty strings.")
    if any(not isinstance(item, str) or not item for item in device_types):
        raise AuthorityError("Grant device types must contain non-empty strings.")
    if any(not isinstance(item, str) or not item for item in device_ids):
        raise AuthorityError("Grant device IDs must contain non-empty strings.")
    ref = datetime.now(timezone.utc)
    nbf = not_before or ref - timedelta(minutes=5)
    naf = not_after or ref + timedelta(hours=8)
    data: dict[str, Any] = {
        "grant_format": 1,
        "grant_id": grant_id or secrets.token_hex(16),
        "subject_id": subject_id,
        "issuer_id": issuer_id,
        "role": role,
        "device_types": list(device_types),
        "device_ids": list(device_ids),
        "actions": list(actions),
        "not_before": _timestamp(nbf, "not_before"),
        "not_after": _timestamp(naf, "not_after"),
        "policy_version": policy_version,
    }
    if context is not None:
        data["context"] = _json_object(context, "context")
    if naf <= nbf:
        raise AuthorityError("Grant not_after must be later than not_before.")
    if role not in KNOWN_ROLES:
        raise AuthorityError(f"Unknown grant role: {role!r}.")
    if isinstance(policy_version, bool) or not isinstance(policy_version, int) or policy_version <= 0:
        raise AuthorityError("policy_version must be a positive integer.")
    if any(device_type != "*" and device_type not in KNOWN_DEVICE_TYPES for device_type in device_types):
        raise AuthorityError("Grant contains an unknown device type.")
    try:
        # Sign canonical data, then parse it with the device's own grant validator.
        data["signature"] = sign(signing_key, canonical_json(data))
        AuthorizationGrant.parse_and_verify(data, public_key=signing_key.public_key())
    except (CryptoError, SignedObjectError, TypeError, ValueError) as exc:
        raise AuthorityError(f"Grant is invalid: {exc}") from exc
    return data


def sign_bundle(
    signing_key: ec.EllipticCurvePrivateKey,
    *,
    bundle_type: str,
    version: int,
    payload: dict[str, Any],
    issuer_id: str = "policy-authority",
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict[str, Any]:
    """Sign a policy or revocation bundle and validate its payload before returning it."""
    signing_key = validate_signing_key(signing_key)
    if bundle_type not in {"policy", "revocation"}:
        raise AuthorityError("bundle_type must be 'policy' or 'revocation'.")
    if isinstance(version, bool) or not isinstance(version, int) or version <= 0:
        raise AuthorityError("Bundle version must be a positive integer.")
    if not isinstance(issuer_id, str) or not issuer_id.strip():
        raise AuthorityError("issuer_id must be a non-empty string.")
    issued = issued_at or datetime.now(timezone.utc)
    body: dict[str, Any] = {
        "bundle_type": bundle_type,
        "version": version,
        "issued_at": _timestamp(issued, "issued_at"),
        "issuer_id": issuer_id.strip(),
        "payload": _json_object(payload, "payload"),
    }
    if expires_at is not None:
        body["expires_at"] = _timestamp(expires_at, "expires_at")
        if expires_at <= issued:
            raise AuthorityError("expires_at must be later than issued_at.")
    try:
        # Reuse device-side parsing so invalid payloads cannot be published.
        body["signature"] = sign(signing_key, canonical_json(body))
        parsed = SignedBundle.from_dict(body)
        if bundle_type == "policy":
            DevicePolicy.from_bundle(parsed)
        else:
            RevocationList.from_bundle(parsed)
    except (CryptoError, SignedObjectError, TypeError, ValueError) as exc:
        raise AuthorityError(f"Bundle is invalid: {exc}") from exc
    return body


def sign_policy(
    signing_key: ec.EllipticCurvePrivateKey,
    *,
    version: int,
    payload: dict[str, Any],
    issuer_id: str = "policy-authority",
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict[str, Any]:
    # Keep policy creation on the same signing and validation path as other bundles.
    return sign_bundle(
        signing_key,
        bundle_type="policy",
        version=version,
        payload=payload,
        issuer_id=issuer_id,
        issued_at=issued_at,
        expires_at=expires_at,
    )


def sign_revocations(
    signing_key: ec.EllipticCurvePrivateKey,
    *,
    version: int,
    revoked_ids: list[str] | tuple[str, ...] = (),
    revoked_cert_fingerprints: list[str] | tuple[str, ...] = (),
    revoked_cert_serials: list[str] | tuple[str, ...] = (),
    revoked_grant_ids: list[str] | tuple[str, ...] = (),
    issuer_id: str = "policy-authority",
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict[str, Any]:
    # Normalize each revocation category before placing it in the signed payload.
    payload = {
        "revoked_ids": _revocation_entries(revoked_ids, "revoked_ids"),
        "revoked_cert_fingerprints": _revocation_entries(
            revoked_cert_fingerprints, "revoked_cert_fingerprints"
        ),
        "revoked_cert_serials": _revocation_entries(
            revoked_cert_serials, "revoked_cert_serials"
        ),
        "revoked_grant_ids": _revocation_entries(revoked_grant_ids, "revoked_grant_ids"),
    }
    return sign_bundle(
        signing_key,
        bundle_type="revocation",
        version=version,
        payload=payload,
        issuer_id=issuer_id,
        issued_at=issued_at,
        expires_at=expires_at,
    )
