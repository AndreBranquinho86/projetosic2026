"""Automated tests for Gateway device/user registry, signed bundle verification,
anti-rollback, revocation propagation, and minimal HTTP distribution server.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import threading
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from gateway.distributor import DistributionService, build_http_server
from gateway.models import CredentialStatus, SignedBundle, canonical_json_bytes
from gateway.registry import GatewayRegistry, RegistryError
from gateway.verifier import VerificationError


def _sign_bundle(
    priv_key: ec.EllipticCurvePrivateKey,
    bundle_type: str,
    version: int,
    payload: dict,
    *,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
    issuer_id: str = "authority-01",
) -> dict:
    now = datetime.now(timezone.utc) if issued_at is None else issued_at
    body = {
        "bundle_type": bundle_type,
        "version": version,
        "issued_at": now.isoformat(),
        "issuer_id": issuer_id,
        "payload": payload,
    }
    if expires_at is not None:
        body["expires_at"] = expires_at.isoformat()
    sig = priv_key.sign(canonical_json_bytes(body), ec.ECDSA(hashes.SHA256()))
    body["signature"] = base64.b64encode(sig).decode("ascii")
    return body


def test_device_registration_validation_and_rbac(tmp_path: Path) -> None:
    reg = GatewayRegistry(tmp_path / "registry.json")
    dev_id = "11112222333344445555666677778888"
    fp = "a" * 64

    # Lab Operator and Auditor must not modify Gateway registry.
    with pytest.raises(RegistryError) as e_unauth:
        reg.register_device(
            device_id=dev_id,
            name="Cabinet 1",
            device_type="storage-cabinet",
            cert_fingerprint=fp,
            actor_role="lab-operator",
        )
    assert e_unauth.value.reason_code == "GATEWAY_ADMIN_UNAUTHORIZED"

    with pytest.raises(RegistryError):
        reg.register_device(
            device_id=dev_id,
            name="Cabinet 1",
            device_type="storage-cabinet",
            cert_fingerprint=fp,
            actor_role="auditor",
        )

    # MAC address rejected as device identifier.
    with pytest.raises(ValueError):
        reg.register_device(
            device_id="AA:BB:CC:DD:EE:FF",
            name="Bad",
            device_type="storage-cabinet",
            cert_fingerprint=fp,
        )

    dev = reg.register_device(
        device_id=dev_id,
        name="Cabinet 1",
        device_type="storage-cabinet",
        cert_fingerprint=fp,
        ble_address="AA:BB:CC:DD:EE:01",
    )
    assert dev.credential_status == CredentialStatus.VALID.value

    # Duplicate ID rejected.
    with pytest.raises(RegistryError):
        reg.register_device(
            device_id=dev_id,
            name="Cabinet 1 dup",
            device_type="storage-cabinet",
            cert_fingerprint=fp,
        )


def test_publish_policy_revocation_anti_rollback_and_tamper(tmp_path: Path) -> None:
    authority_priv = ec.generate_private_key(ec.SECP256R1())
    rogue_priv = ec.generate_private_key(ec.SECP256R1())
    reg = GatewayRegistry(tmp_path / "registry.json")
    dev_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    reg.register_device(
        device_id=dev_id,
        name="Sensor 1",
        device_type="environmental-sensor",
        cert_fingerprint="b" * 64,
    )

    dist = DistributionService(
        reg,
        authority_public_key=authority_priv.public_key(),
        state_path=tmp_path / "dist_state.json",
    )

    # Publish valid policy v2
    pol_v2 = _sign_bundle(authority_priv, "policy", 2, {"rules": ["allow-read"]})
    bundle = dist.publish_bundle(pol_v2, expected_type="policy")
    assert isinstance(bundle, SignedBundle)
    assert dist.current_policy_version == 2

    # Rollback to v1 or replay v2 must be rejected.
    pol_v1 = _sign_bundle(authority_priv, "policy", 1, {"rules": []})
    with pytest.raises(VerificationError) as e_rb1:
        dist.publish_bundle(pol_v1, expected_type="policy")
    assert e_rb1.value.reason_code == "BUNDLE_ROLLBACK_REJECTED"

    with pytest.raises(VerificationError) as e_rb2:
        dist.publish_bundle(pol_v2, expected_type="policy")
    assert e_rb2.value.reason_code == "BUNDLE_ROLLBACK_REJECTED"

    # Tampered payload rejected.
    tampered = _sign_bundle(authority_priv, "policy", 3, {"rules": ["allow-read"]})
    tampered["payload"]["rules"] = ["allow-all"]
    with pytest.raises(VerificationError) as e_sig:
        dist.publish_bundle(tampered, expected_type="policy")
    assert e_sig.value.reason_code == "BUNDLE_SIGNATURE_INVALID"

    # Untrusted signer rejected.
    rogue = _sign_bundle(rogue_priv, "policy", 3, {"rules": []})
    with pytest.raises(VerificationError) as e_rogue:
        dist.publish_bundle(rogue, expected_type="policy")
    assert e_rogue.value.reason_code == "BUNDLE_SIGNATURE_INVALID"

    # Expired bundle rejected.
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    expired = _sign_bundle(
        authority_priv,
        "policy",
        3,
        {"rules": []},
        issued_at=past - timedelta(hours=1),
        expires_at=past,
    )
    with pytest.raises(VerificationError) as e_exp:
        dist.publish_bundle(expired, expected_type="policy")
    assert e_exp.value.reason_code == "BUNDLE_EXPIRED"

    # Publish valid revocation v1 revoking Sensor 1 -> registry updated automatically.
    rev_v1 = _sign_bundle(
        authority_priv,
        "revocation",
        1,
        {"revoked_ids": [dev_id], "revoked_grant_ids": ["grant-99"]},
    )
    dist.publish_bundle(rev_v1, expected_type="revocation")
    assert dist.current_revocation_version == 1
    assert reg.get_device(dev_id).credential_status == CredentialStatus.REVOKED.value


def test_http_distribution_endpoints(tmp_path: Path) -> None:
    authority_priv = ec.generate_private_key(ec.SECP256R1())
    reg = GatewayRegistry(tmp_path / "registry.json")
    dist = DistributionService(
        reg,
        authority_public_key=authority_priv.public_key(),
        state_path=tmp_path / "dist_state.json",
    )
    dist.publish_bundle(_sign_bundle(authority_priv, "policy", 1, {"rules": ["r1"]}))

    server = build_http_server(dist, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/status") as resp:
            status_data = json.loads(resp.read().decode("utf-8"))
        assert status_data["policy_version"] == 1
        assert status_data["revocation_version"] == 0

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/policy/latest") as resp:
            pol_data = json.loads(resp.read().decode("utf-8"))
        assert pol_data["version"] == 1

        with pytest.raises(urllib.error.HTTPError) as e_404:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/revocation/latest")
        assert e_404.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
