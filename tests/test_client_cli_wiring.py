"""Tests for client CLI session-adapter wiring, revocation checks, and key fingerprint display."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from authority.pki import create_ca, issue_certificate
from client.ble_client import SecureLabBleClient
from client.cli import build_session_adapter, render_status_panel
from client.models import AuthSession, BleSessionInfo, Role
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from gateway.models import canonical_json_bytes


def _write_pem_cert(path: Path, cert) -> Path:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def _write_revocation_bundle(path: Path, authority_key, *, revoked_ids: list[str], version: int = 1) -> Path:
    now = datetime.now(timezone.utc)
    body = {
        "bundle_type": "revocation",
        "version": version,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=7)).isoformat(),
        "issuer_id": "policy-authority",
        "payload": {
            "revoked_ids": revoked_ids,
            "revoked_cert_fingerprints": [],
            "revoked_cert_serials": [],
            "revoked_grant_ids": [],
        },
    }
    sig = authority_key.sign(canonical_json_bytes(body), ec.ECDSA(hashes.SHA256()))
    body["signature"] = base64.b64encode(sig).decode("ascii")
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def test_render_status_panel_shows_key_fingerprint() -> None:
    session = AuthSession(
        session_id="s1",
        user_id="1" * 32,
        username="alice",
        active_role=Role.LAB_OPERATOR,
        available_roles=(Role.LAB_OPERATOR,),
        totp_verified=False,
        authenticated_at=0.0,
    )
    client = SecureLabBleClient()
    client.session_info = BleSessionInfo(
        state="established",
        session_id="abcd",
        peer_device_id="2" * 32,
        cipher_suite="ECDHE-P256_ECDSA-P256_AES-128-GCM_HKDF-SHA256",
        protocol_version="1.0",
        key_fingerprint="0123456789abcdef",
    )
    rendered = render_status_panel(session, client, None)
    assert "key_fp=0123456789abcdef" in rendered


def test_build_session_adapter_validates_device_and_revocation(tmp_path: Path) -> None:
    ca_key, ca_cert = create_ca()
    pa_key, pa_cert = issue_certificate(
        ca_cert, ca_key, profile="policy-authority", identity="policy-authority"
    )
    user_id = "1" * 32
    dev_id = "2" * 32
    _, user_cert = issue_certificate(
        ca_cert, ca_key, profile="user-client", identity=user_id, roles=("lab-operator",)
    )
    _, dev_cert = issue_certificate(
        ca_cert, ca_key, profile="device", identity=dev_id
    )

    ca_path = _write_pem_cert(tmp_path / "ca.crt", ca_cert)
    pa_path = _write_pem_cert(tmp_path / "pa.crt", pa_cert)
    user_cert_path = _write_pem_cert(tmp_path / "user.crt", user_cert)

    # Valid device trusted when pinned and unrevoked.
    adapter = build_session_adapter(
        cert_path=user_cert_path,
        ca_cert_path=ca_path,
        expected_device_id=dev_id,
    )
    assert adapter.trust_peer(dev_cert, "device") == dev_id

    # Wrong pinned device ID rejected.
    wrong_adapter = build_session_adapter(
        cert_path=user_cert_path,
        ca_cert_path=ca_path,
        expected_device_id="3" * 32,
    )
    with pytest.raises(ValueError, match="mismatch"):
        wrong_adapter.trust_peer(dev_cert, "device")

    # Revoked device rejected.
    rev_path = _write_revocation_bundle(tmp_path / "rev_v1.json", pa_key, revoked_ids=[dev_id])
    rev_adapter = build_session_adapter(
        cert_path=user_cert_path,
        ca_cert_path=ca_path,
        authority_cert_path=pa_path,
        revocation_bundle_path=rev_path,
    )
    with pytest.raises(ValueError, match="revoked"):
        rev_adapter.trust_peer(dev_cert, "device")

    # Revocation bundle without authority cert fails closed.
    with pytest.raises(ValueError, match="authority-cert"):
        build_session_adapter(
            cert_path=user_cert_path,
            ca_cert_path=ca_path,
            revocation_bundle_path=rev_path,
        )
