"""Provisioning packages consumed by the existing SecureLabBLE client and device."""

from __future__ import annotations

import json
from pathlib import Path
import re
import secrets
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from device.constants import KNOWN_ROLES
from device.signed_objects import (
    DevicePolicy,
    RevocationList,
    SignedBundle,
    SignedObjectError,
    verify_bundle,
)

from .pki import (
    AuthorityError,
    certificate_pem,
    issue_certificate,
    validate_certificate,
    validate_certificate_keypair,
    write_private_key,
)
from .signed_objects import sign_authorization_grant

DEVICE_TYPES = frozenset(
    {"storage-cabinet", "environmental-sensor", "equipment-controller"}
)
# Provisioned identities use the same 128-bit hexadecimal IDs as the handshake.
HEX128_RE = re.compile(r"[0-9a-f]{32}")


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _new_output_dir(path: str | Path) -> Path:
    output = Path(path)
    if output.exists():
        raise AuthorityError(f"Provisioning output already exists: '{output}'.")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.mkdir()
    return output


def _load_signed_bundle(
    path: str | Path,
    *,
    expected_type: str,
    authority_cert: x509.Certificate,
) -> tuple[dict[str, Any], SignedBundle]:
    # Parse, authenticate and validate the initial policy or revocation data.
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise AuthorityError(f"Signed {expected_type} bundle must be a JSON object.")
        bundle = SignedBundle.from_dict(data)
    except AuthorityError:
        raise
    except SignedObjectError as exc:
        raise AuthorityError(
            f"Malformed signed {expected_type} bundle '{path}': {exc}"
        ) from exc
    except (OSError, ValueError, TypeError) as exc:
        raise AuthorityError(f"Cannot read signed {expected_type} bundle '{path}': {exc}") from exc
    if bundle.bundle_type != expected_type:
        raise AuthorityError(
            f"Expected a signed {expected_type} bundle, got {bundle.bundle_type!r}."
        )
    try:
        verify_bundle(
            bundle,
            public_key=authority_cert.public_key(),
            current_version=0,
        )
        if expected_type == "policy":
            DevicePolicy.from_bundle(bundle)
        else:
            RevocationList.from_bundle(bundle)
    except SignedObjectError as exc:
        raise AuthorityError(
            f"Signed {expected_type} bundle failed verification: {exc} [{exc.reason_code}]"
        ) from exc
    return data, bundle


def provision_user(
    *,
    ca_cert: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    authority_cert: x509.Certificate,
    authority_key: ec.EllipticCurvePrivateKey,
    roles: list[str],
    grant_role: str,
    actions: list[str],
    device_types: list[str],
    device_ids: list[str],
    policy_version: int,
    output_dir: str | Path,
    user_id: str | None = None,
    validity_days: int = 365,
    key_passphrase: bytes,
) -> dict[str, Any]:
    """Create a user certificate, encrypted key and role/device-scoped signed grant."""
    # Check the authority signer and requested identity before issuing credentials.
    if user_id is not None and not isinstance(user_id, str):
        raise AuthorityError("User ID must be a hexadecimal string.")
    identity = (user_id or secrets.token_hex(16)).lower()
    if not isinstance(key_passphrase, bytes) or len(key_passphrase) < 12:
        raise AuthorityError("Private-key passphrase must contain at least 12 bytes.")
    validate_certificate(authority_cert, ca_cert, "policy-authority")
    validate_certificate_keypair(authority_cert, authority_key)
    if not HEX128_RE.fullmatch(identity):
        raise AuthorityError("User ID must be a 128-bit lowercase hexadecimal identifier.")
    if not roles or any(role not in KNOWN_ROLES for role in roles):
        raise AuthorityError("Provisioning requires one or more recognized user roles.")
    if len(roles) != len(set(roles)):
        raise AuthorityError("User roles must not contain duplicates.")
    if grant_role not in roles:
        raise AuthorityError("Grant role must be one of the user's certified roles.")
    if not all(isinstance(action, str) and action for action in actions):
        raise AuthorityError("Provisioning requires non-empty grant actions.")

    cert_key, cert = issue_certificate(
        ca_cert,
        ca_key,
        identity,
        "user-client",
        roles=roles,
        validity_days=validity_days,
    )
    validate_certificate(cert, ca_cert, "user-client", identity=identity)
    grant = sign_authorization_grant(
        authority_key,
        subject_certificate=cert,
        trust_anchor=ca_cert,
        role=grant_role,
        actions=actions,
        device_types=device_types,
        device_ids=device_ids,
        policy_version=policy_version,
    )

    # Write a self-contained package for importing the user into the client.
    output = _new_output_dir(output_dir)
    (output / "certificate.crt").write_bytes(certificate_pem(cert))
    (output / "ca.crt").write_bytes(certificate_pem(ca_cert))
    (output / "policy-authority.crt").write_bytes(certificate_pem(authority_cert))
    _write_json(output / "grant.json", grant)
    write_private_key(output / "private.key", cert_key, key_passphrase)
    metadata = {
        "user_id": identity,
        "roles": roles,
        "certificate": "certificate.crt",
        "private_key": "private.key",
        "grant": "grant.json",
        "ca_certificate": "ca.crt",
        "policy_authority_certificate": "policy-authority.crt",
    }
    _write_json(output / "provisioning.json", metadata)
    return metadata


def provision_device(
    *,
    ca_cert: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    authority_cert: x509.Certificate,
    authority_key: ec.EllipticCurvePrivateKey,
    policy_path: str | Path,
    revocation_path: str | Path | None,
    device_type: str,
    name: str,
    zone: str,
    output_dir: str | Path,
    device_id: str | None = None,
    validity_days: int = 365,
    adapter: str | None = None,
    key_passphrase: bytes,
) -> dict[str, Any]:
    """Create a device identity and a ready-to-edit device config directory."""
    # Validate signer, device metadata and any signed bundles before writing files.
    if device_id is not None and not isinstance(device_id, str):
        raise AuthorityError("Device ID must be a hexadecimal string.")
    identity = (device_id or secrets.token_hex(16)).lower()
    if not isinstance(key_passphrase, bytes) or len(key_passphrase) < 12:
        raise AuthorityError("Private-key passphrase must contain at least 12 bytes.")
    validate_certificate(authority_cert, ca_cert, "policy-authority")
    validate_certificate_keypair(authority_cert, authority_key)
    if not HEX128_RE.fullmatch(identity):
        raise AuthorityError("Device ID must be a 128-bit lowercase hexadecimal identifier.")
    if device_type not in DEVICE_TYPES:
        raise AuthorityError(f"Unsupported device type: {device_type!r}.")
    if not isinstance(name, str) or not name.strip() or len(name) > 64:
        raise AuthorityError("Device name must contain 1 to 64 characters.")
    if not isinstance(zone, str) or not zone.strip() or len(zone) > 64:
        raise AuthorityError("Device zone must contain 1 to 64 characters.")

    policy_data, _ = _load_signed_bundle(
        policy_path, expected_type="policy", authority_cert=authority_cert
    )
    revocation_data = None
    if revocation_path is not None:
        revocation_data, _ = _load_signed_bundle(
            revocation_path, expected_type="revocation", authority_cert=authority_cert
        )

    cert_key, cert = issue_certificate(
        ca_cert,
        ca_key,
        identity,
        "device",
        validity_days=validity_days,
    )
    validate_certificate(cert, ca_cert, "device", identity=identity)

    # Package the device's credentials, trust certificates and initial state.
    output = _new_output_dir(output_dir)
    (output / "certificate.crt").write_bytes(certificate_pem(cert))
    (output / "ca.crt").write_bytes(certificate_pem(ca_cert))
    (output / "policy-authority.crt").write_bytes(certificate_pem(authority_cert))
    _write_json(output / "policy.json", policy_data)
    if revocation_data is not None:
        _write_json(output / "revocation.json", revocation_data)
    write_private_key(output / "private.key", cert_key, key_passphrase)

    device_entry: dict[str, Any] = {
        "device_id": identity,
        "name": name.strip(),
        "device_type": device_type,
        "zone": zone.strip(),
        "cert": "certificate.crt",
        "key": "private.key",
        "ca_cert": "ca.crt",
        "policy_authority_cert": "policy-authority.crt",
        "initial_policy": "policy.json",
        "state_dir": f"state/{identity}",
    }
    if revocation_data is not None:
        device_entry["initial_revocation"] = "revocation.json"
    if adapter:
        device_entry["adapter"] = adapter
    config = {
        "session_protocol": "common.handshake:create_device_protocol",
        "devices": [device_entry],
    }
    _write_json(output / "devices.json", config)
    metadata = {
        "device_id": identity,
        "device_type": device_type,
        "name": name.strip(),
        "certificate": "certificate.crt",
        "private_key": "private.key",
        "config": "devices.json",
        "ca_certificate": "ca.crt",
        "policy_authority_certificate": "policy-authority.crt",
        "policy": "policy.json",
        "revocation": "revocation.json" if revocation_data is not None else None,
    }
    _write_json(output / "provisioning.json", metadata)
    return metadata
