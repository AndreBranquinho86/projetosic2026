"""Automated tests for local authentication, password hashing, TOTP, and user management."""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from authority.pki import create_ca, issue_certificate, write_private_key
from client.auth import AuthenticationError, LocalAuthenticator
from client.crypto_storage import (
    CryptoStorageError,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    verify_password,
    zeroize,
)
from client.models import Role, validate_128bit_id
from client.totp_manager import verify_totp_code
from client.user_store import UserStore, UserStoreError


def _extract_secret_from_uri(uri: str) -> str:
    parsed = urlparse(uri)
    params = parse_qs(parsed.query)
    return params["secret"][0]


def test_password_hashing_uses_unique_salt_and_verifies() -> None:
    h1, s1, p1 = hash_password("StrongLabPass!2026")
    h2, s2, p2 = hash_password("StrongLabPass!2026")
    assert s1 != s2
    assert h1 != h2
    assert verify_password("StrongLabPass!2026", h1, s1, p1)
    assert not verify_password("WrongPassword!2026", h1, s1, p1)
    assert verify_password("StrongLabPass!2026", h2, s2, p2)


def test_short_password_rejected() -> None:
    with pytest.raises(CryptoStorageError):
        hash_password("short")


def test_secret_encryption_at_rest_and_tamper_detection() -> None:
    aad = b"securelabble:test:123"
    plaintext = b"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"
    env = encrypt_secret(plaintext, "UserPass#1234", aad)
    assert b"SECRET" not in str(env).encode("utf-8")

    decrypted = decrypt_secret(env, "UserPass#1234", aad)
    assert bytes(decrypted) == plaintext
    zeroize(decrypted)
    assert all(b == 0 for b in decrypted)

    with pytest.raises(CryptoStorageError):
        decrypt_secret(env, "WrongPass#1234", aad)

    with pytest.raises(CryptoStorageError):
        decrypt_secret(env, "UserPass#1234", b"wrong-aad")


def test_128bit_id_validation_rejects_mac_address() -> None:
    valid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    assert validate_128bit_id(valid.upper()) == valid
    with pytest.raises(ValueError):
        validate_128bit_id("AA:BB:CC:DD:EE:FF")
    with pytest.raises(ValueError):
        validate_128bit_id("1234")


def test_totp_verification_and_replay_prevention() -> None:
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    now = 1_700_000_000.0
    code = totp.at(now)

    ok, step, reason = verify_totp_code(secret, code, last_used_step=None, now=now)
    assert ok and reason == "OK" and step is not None

    # Same code in same window must be rejected as replay.
    ok2, _, reason2 = verify_totp_code(secret, code, last_used_step=step, now=now)
    assert not ok2 and reason2 == "AUTH_TOTP_REPLAYED"

    # Next time step must succeed.
    next_time = now + 30.0
    next_code = totp.at(next_time)
    ok3, step3, reason3 = verify_totp_code(secret, next_code, last_used_step=step, now=next_time)
    assert ok3 and reason3 == "OK" and step3 == step + 1

    # Invalid format rejected.
    ok4, _, reason4 = verify_totp_code(secret, "abc123", last_used_step=step3, now=next_time)
    assert not ok4 and reason4 == "AUTH_TOTP_INVALID"


def test_technician_requires_totp_and_no_plaintext_secrets_on_disk(tmp_path: Path) -> None:
    store = UserStore(tmp_path / "users.json")
    pw = "TechStrong!Pass99"
    res = store.create_user("alice_tech", pw, [Role.TECHNICIAN])
    assert res.user.totp_enabled is True
    assert res.totp_provisioning_uri is not None

    raw_store = (tmp_path / "users.json").read_text(encoding="utf-8")
    secret = _extract_secret_from_uri(res.totp_provisioning_uri)
    assert pw not in raw_store
    assert secret not in raw_store

    clock = [1_700_000_100.0]
    auth = LocalAuthenticator(store, time_fn=lambda: clock[0])

    # Missing TOTP must fail closed.
    with pytest.raises(AuthenticationError) as exc_info:
        auth.authenticate("alice_tech", pw, active_role=Role.TECHNICIAN)
    assert exc_info.value.reason_code == "AUTH_TOTP_REQUIRED"

    # Valid TOTP succeeds.
    code = pyotp.TOTP(secret).at(clock[0])
    session = auth.authenticate("alice_tech", pw, active_role=Role.TECHNICIAN, totp_code=code)
    assert session.active and session.totp_verified and session.active_role == Role.TECHNICIAN

    # Replaying the same TOTP code fails.
    with pytest.raises(AuthenticationError) as exc_info2:
        auth.authenticate("alice_tech", pw, active_role=Role.TECHNICIAN, totp_code=code)
    assert exc_info2.value.reason_code == "AUTH_TOTP_REPLAYED"


def test_bounded_retries_backoff_lockout_and_logout_zeroize(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    store = UserStore(tmp_path / "users.json")
    pw = "OperatorPass!2026"
    fake_key = b"-----BEGIN PRIVATE KEY-----\nDEMO-KEY-MATERIAL\n-----END PRIVATE KEY-----"
    store.create_user("bob_op", pw, [Role.LAB_OPERATOR], private_key_pem=fake_key)

    clock = [1000.0]
    auth = LocalAuthenticator(
        store,
        max_retries=4,
        backoff_start=2,
        base_backoff_seconds=2.0,
        lockout_seconds=60.0,
        time_fn=lambda: clock[0],
    )

    # Attempt 1: wrong password (no backoff yet)
    with pytest.raises(AuthenticationError) as e1:
        auth.authenticate("bob_op", "wrong-1")
    assert e1.value.reason_code == "AUTH_INVALID_CREDENTIALS"

    # Attempt 2: triggers backoff (2s)
    with pytest.raises(AuthenticationError) as e2:
        auth.authenticate("bob_op", "wrong-2")
    assert e2.value.retry_after == 2.0

    # Immediate attempt blocked by backoff
    with pytest.raises(AuthenticationError) as eb:
        auth.authenticate("bob_op", pw)
    assert eb.value.reason_code == "AUTH_BACKOFF_ACTIVE"

    # Advance past backoff, fail attempts 3 and 4 -> lockout
    clock[0] += 3.0
    with pytest.raises(AuthenticationError):
        auth.authenticate("bob_op", "wrong-3")
    clock[0] += 5.0
    with pytest.raises(AuthenticationError) as e4:
        auth.authenticate("bob_op", "wrong-4")
    assert e4.value.reason_code == "AUTH_LOCKED_OUT"

    # Still locked out even with right password
    clock[0] += 10.0
    with pytest.raises(AuthenticationError) as elock:
        auth.authenticate("bob_op", pw)
    assert elock.value.reason_code == "AUTH_LOCKED_OUT"

    # After lockout expires, valid login succeeds and unlocks encrypted private key
    clock[0] += 60.0
    session = auth.authenticate("bob_op", pw, active_role=Role.LAB_OPERATOR)
    assert session.private_key_material is not None
    assert bytes(session.private_key_material) == fake_key

    # Explicit logout wipes key buffer in memory
    key_ref = session.private_key_material
    auth.logout(session)
    assert not session.active
    assert session.private_key_material is None
    assert all(b == 0 for b in key_ref)

    # Ensure no plaintext password leaked into logs
    assert pw not in caplog.text
    assert "wrong-1" not in caplog.text


def test_role_management_and_password_rotation(tmp_path: Path) -> None:
    store = UserStore(tmp_path / "users.json")
    pw1 = "InitialPass#111"
    pw2 = "RotatedPass#222"
    fake_key = b"PRIVATE-KEY-BYTES"
    store.create_user("carol", pw1, [Role.AUDITOR], private_key_pem=fake_key)

    # Adding technician without password for TOTP enrollment fails closed.
    with pytest.raises(UserStoreError):
        store.add_role("carol", Role.TECHNICIAN)

    uri = store.add_role("carol", Role.TECHNICIAN, password_for_totp_setup=pw1)
    assert uri is not None
    secret = _extract_secret_from_uri(uri)

    # Rotate password -> both TOTP secret and private key stay decryptable under pw2.
    store.rotate_password("carol", pw1, pw2)
    auth = LocalAuthenticator(store)
    code = pyotp.TOTP(secret).now()
    session = auth.authenticate("carol", pw2, active_role=Role.TECHNICIAN, totp_code=code)
    assert session.private_key_material is not None
    assert bytes(session.private_key_material) == fake_key
    auth.logout(session)

    # Removing role down to 1 works, removing last role fails.
    store.remove_role("carol", Role.AUDITOR)
    with pytest.raises(UserStoreError):
        store.remove_role("carol", Role.TECHNICIAN)


def test_import_encrypted_authority_key_for_local_client_use(tmp_path: Path) -> None:
    ca_key, ca_cert = create_ca()
    user_id = "0123456789abcdef0123456789abcdef"
    signing_key, cert = issue_certificate(
        ca_cert, ca_key, user_id, "user-client", roles=["lab-operator"]
    )
    cert_path = tmp_path / "user.crt"
    key_path = tmp_path / "user.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    authority_passphrase = b"authority-key-passphrase"
    write_private_key(key_path, signing_key, authority_passphrase)

    store = UserStore(tmp_path / "users.json")
    user_password = "LocalUserPass!2027"
    store.create_user(
        "alice",
        user_password,
        [Role.LAB_OPERATOR],
        user_id=user_id,
        cert_path=str(cert_path),
    )
    store.import_private_key(
        "alice",
        user_password,
        key_path,
        private_key_passphrase=authority_passphrase,
    )

    record = store.get_user("alice")
    assert record is not None and record.encrypted_key_path is not None
    encrypted_at_rest = Path(record.encrypted_key_path).read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" not in encrypted_at_rest
    key_material = store.decrypt_private_key(record, user_password)
    assert key_material is not None
    try:
        imported_key = serialization.load_pem_private_key(bytes(key_material), password=None)
    finally:
        zeroize(key_material)
    assert isinstance(imported_key, ec.EllipticCurvePrivateKey)
    assert imported_key.public_key().public_numbers() == cert.public_key().public_numbers()


def test_import_private_key_rejects_wrong_certificate_binding(tmp_path: Path) -> None:
    ca_key, ca_cert = create_ca()
    user_id = "0123456789abcdef0123456789abcdef"
    _, cert = issue_certificate(
        ca_cert, ca_key, user_id, "user-client", roles=["lab-operator"]
    )
    other_key, _ = issue_certificate(
        ca_cert, ca_key, "fedcba9876543210fedcba9876543210", "user-client",
        roles=["lab-operator"],
    )
    cert_path = tmp_path / "user.crt"
    key_path = tmp_path / "other.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    write_private_key(key_path, other_key, b"authority-key-passphrase")

    store = UserStore(tmp_path / "users.json")
    user_password = "LocalUserPass!2027"
    store.create_user(
        "alice",
        user_password,
        [Role.LAB_OPERATOR],
        user_id=user_id,
        cert_path=str(cert_path),
    )
    with pytest.raises(UserStoreError, match="does not match"):
        store.import_private_key(
            "alice",
            user_password,
            key_path,
            private_key_passphrase=b"authority-key-passphrase",
        )
