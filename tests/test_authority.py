"""Interoperability tests for Authority-issued certificates and signed objects."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from authority.pki import (
    AuthorityError,
    create_ca,
    issue_certificate,
    load_encrypted_private_key,
    validate_certificate,
    write_private_key,
)
from authority.provisioning import provision_device, provision_user
from authority.signed_objects import sign_authorization_grant, sign_policy, sign_revocations
from common.handshake import _extract_roles, _extract_subject_id
from device.signed_objects import (
    AuthorizationGrant,
    DevicePolicy,
    RevocationList,
    SignedBundle,
    SignedObjectError,
    verify_issued_by,
    verify_bundle,
)
from device.main import load_config
from gateway.models import SignedBundle as GatewaySignedBundle
from gateway.verifier import verify_signed_bundle

from _device_testkit import default_policy_payload, new_id


@pytest.fixture
def ca():
    return create_ca()


def test_issue_and_validate_user_certificate(ca) -> None:
    ca_key, ca_cert = ca
    user_id = new_id()
    user_key, cert = issue_certificate(
        ca_cert, ca_key, user_id, "user-client", roles=["lab-operator", "auditor"]
    )
    validate_certificate(cert, ca_cert, "user-client", identity=user_id)
    verify_issued_by(cert, ca_cert)
    assert isinstance(user_key, ec.EllipticCurvePrivateKey)
    assert cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    assert _extract_subject_id(cert) == user_id
    assert _extract_roles(cert) == ("lab-operator", "auditor")


def test_issue_certificate_rejects_unknown_profile_and_unbound_id(ca) -> None:
    ca_key, ca_cert = ca
    with pytest.raises(AuthorityError, match="Unsupported"):
        issue_certificate(ca_cert, ca_key, new_id(), "unknown")
    with pytest.raises(AuthorityError, match="128-bit"):
        issue_certificate(ca_cert, ca_key, "user-1", "user-client", roles=["auditor"])


def test_private_key_storage_is_encrypted_and_does_not_overwrite(tmp_path, ca) -> None:
    ca_key, _ = ca
    path = tmp_path / "authority.key"
    passphrase = b"long-development-passphrase"
    write_private_key(path, ca_key, passphrase)
    assert b"ENCRYPTED PRIVATE KEY" in path.read_bytes()
    loaded = load_encrypted_private_key(path, passphrase)
    assert loaded.public_key().public_numbers() == ca_key.public_key().public_numbers()
    with pytest.raises(AuthorityError, match="Refusing to overwrite"):
        write_private_key(path, ca_key, passphrase)


def test_certificate_validation_rejects_wrong_ca(ca) -> None:
    ca_key, ca_cert = ca
    other_key, other_cert = create_ca("Other CA")
    _, issued = issue_certificate(ca_cert, ca_key, new_id(), "device")
    with pytest.raises(AuthorityError, match="issuer"):
        validate_certificate(issued, other_cert, "device")
    assert isinstance(other_key, ec.EllipticCurvePrivateKey)


def test_authority_grant_is_accepted_by_device_verifier(ca) -> None:
    ca_key, ca_cert = ca
    policy_key, policy_cert = issue_certificate(
        ca_cert, ca_key, "policy-authority", "policy-authority"
    )
    grant = sign_authorization_grant(
        policy_key,
        subject_certificate=issue_certificate(
            ca_cert, ca_key, new_id(), "user-client", roles=["lab-operator"]
        )[1],
        trust_anchor=ca_cert,
        role="lab-operator",
        actions=["status"],
        device_types=["storage-cabinet"],
    )
    parsed = AuthorizationGrant.parse_and_verify(
        grant, public_key=policy_cert.public_key()
    )
    assert parsed.actions == ("status",)
    assert parsed.role == "lab-operator"
    tampered = dict(grant, role="technician")
    with pytest.raises(SignedObjectError, match="Signature"):
        AuthorizationGrant.parse_and_verify(
            tampered, public_key=policy_cert.public_key()
        )


def test_authority_will_not_grant_uncertified_role(ca) -> None:
    ca_key, ca_cert = ca
    policy_key, _ = issue_certificate(
        ca_cert, ca_key, "policy-authority", "policy-authority"
    )
    _, user_cert = issue_certificate(
        ca_cert, ca_key, new_id(), "user-client", roles=["auditor"]
    )
    with pytest.raises(AuthorityError, match="not certified"):
        sign_authorization_grant(
            policy_key,
            subject_certificate=user_cert,
            trust_anchor=ca_cert,
            role="technician",
            actions=["maintenance-mode"],
            device_types=["*"],
        )


def test_authority_policy_and_revocations_are_accepted_by_device(ca) -> None:
    ca_key, ca_cert = ca
    policy_key, policy_cert = issue_certificate(
        ca_cert, ca_key, "policy-authority", "policy-authority"
    )
    policy_raw = sign_policy(
        policy_key,
        version=1,
        payload=default_policy_payload(),
        expires_at=datetime.now(timezone.utc) + timedelta(days=1),
    )
    policy = SignedBundle.from_dict(policy_raw)
    verify_bundle(
        policy,
        public_key=policy_cert.public_key(),
        current_version=0,
    )
    verify_signed_bundle(
        GatewaySignedBundle.from_dict(policy_raw),
        authority_public_key=policy_cert.public_key(),
        current_version=0,
    )
    assert len(DevicePolicy.from_bundle(policy).rules) > 0

    revoked_id = new_id()
    revocation_raw = sign_revocations(
        policy_key, version=1, revoked_ids=[revoked_id]
    )
    revocation = SignedBundle.from_dict(revocation_raw)
    verify_bundle(
        revocation,
        public_key=policy_cert.public_key(),
        current_version=0,
    )
    verify_signed_bundle(
        GatewaySignedBundle.from_dict(revocation_raw),
        authority_public_key=policy_cert.public_key(),
        current_version=0,
    )
    assert revoked_id in RevocationList.from_bundle(revocation).revoked_ids


def test_policy_signing_rejects_invalid_payload(ca) -> None:
    ca_key, ca_cert = ca
    policy_key, _ = issue_certificate(
        ca_cert, ca_key, "policy-authority", "policy-authority"
    )
    with pytest.raises(AuthorityError, match="invalid"):
        sign_policy(policy_key, version=1, payload={"rules": "not-a-list"})


def test_revocation_signing_rejects_malformed_identifiers(ca) -> None:
    ca_key, ca_cert = ca
    policy_key, _ = issue_certificate(
        ca_cert, ca_key, "policy-authority", "policy-authority"
    )
    with pytest.raises(AuthorityError, match="128-bit"):
        sign_revocations(policy_key, version=1, revoked_ids=["not-an-id"])


def test_user_provisioning_package_contains_client_compatible_grant(tmp_path, ca) -> None:
    ca_key, ca_cert = ca
    policy_key, policy_cert = issue_certificate(
        ca_cert, ca_key, "policy-authority", "policy-authority"
    )
    result = provision_user(
        ca_cert=ca_cert,
        ca_key=ca_key,
        authority_cert=policy_cert,
        authority_key=policy_key,
        roles=["lab-operator"],
        grant_role="lab-operator",
        actions=["status", "unlock"],
        device_types=["storage-cabinet"],
        device_ids=[],
        policy_version=1,
        output_dir=tmp_path / "users" / "alice",
        key_passphrase=b"authority-key-passphrase",
    )

    cert = x509.load_pem_x509_certificate(
        (tmp_path / "users" / "alice" / result["certificate"]).read_bytes()
    )
    grant_data = json.loads(
        (tmp_path / "users" / "alice" / result["grant"]).read_text(encoding="utf-8")
    )
    grant = AuthorizationGrant.parse_and_verify(
        grant_data, public_key=policy_cert.public_key()
    )
    assert grant.subject_id == result["user_id"]
    assert _extract_subject_id(cert) == result["user_id"]
    assert Path(tmp_path / "users" / "alice" / result["private_key"]).exists()


def test_device_provisioning_package_is_loadable_by_device_config(tmp_path, ca) -> None:
    ca_key, ca_cert = ca
    policy_key, policy_cert = issue_certificate(
        ca_cert, ca_key, "policy-authority", "policy-authority"
    )
    policy = sign_policy(
        policy_key, version=1, payload=default_policy_payload()
    )
    policy_path = tmp_path / "policy-v1.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    output = tmp_path / "device-package"
    result = provision_device(
        ca_cert=ca_cert,
        ca_key=ca_key,
        authority_cert=policy_cert,
        authority_key=policy_key,
        policy_path=policy_path,
        revocation_path=None,
        device_type="storage-cabinet",
        name="Cabinet-A",
        zone="lab-1",
        output_dir=output,
        key_passphrase=b"authority-key-passphrase",
    )
    config, session_protocol = load_config(
        output / result["config"], result["device_id"]
    )

    assert session_protocol == "common.handshake:create_device_protocol"
    assert config.device_id == result["device_id"]
    assert config.cert.is_file()
    assert config.initial_policy is not None and config.initial_policy.is_file()


def test_device_provisioning_rejects_malformed_signed_policy(tmp_path, ca) -> None:
    ca_key, ca_cert = ca
    policy_key, policy_cert = issue_certificate(
        ca_cert, ca_key, "policy-authority", "policy-authority"
    )
    malformed_policy = tmp_path / "malformed-policy.json"
    malformed_policy.write_text("[]", encoding="utf-8")
    output = tmp_path / "device-package"
    with pytest.raises(AuthorityError, match="must be a JSON object"):
        provision_device(
            ca_cert=ca_cert,
            ca_key=ca_key,
            authority_cert=policy_cert,
            authority_key=policy_key,
            policy_path=malformed_policy,
            revocation_path=None,
            device_type="storage-cabinet",
            name="Cabinet-A",
            zone="lab-1",
            output_dir=output,
            key_passphrase=b"authority-key-passphrase",
        )
    assert not output.exists()
