"""End-to-end tests for Member 4's client handshake against an in-memory device.

The simulated device is test-only. It deliberately implements the wire contract
from docs/member4_interfaces.md and does not replace Member 2's production code.
"""
from __future__ import annotations

import asyncio
import copy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from common.constants import (
    CIPHER_SUITE, MSG_CLIENT_AUTH, MSG_CLIENT_FINISHED, MSG_CLIENT_HELLO,
    MSG_DEVICE_FINISHED, MSG_DEVICE_HELLO, NONCE_SIZE, PROTOCOL_VERSION,
)
from common.crypto import (
    b64d, b64e, canonical_json, certificate_public_key, ecdh_shared_secret,
    generate_ephemeral_key, load_certificate_pem, load_ec_public_key,
    serialize_public_key, sign, verify,
)
from common.handshake import (
    HandshakeError, SecureSessionAdapterImpl, client_auth_signature_input,
)
from common.key_derivation import derive_session_material, finished_verify_data
from common.message_codec import decode_handshake, encode_handshake
from common.secure_record import SecureRecordLayer, RecordError


DEVICE_ID = "device-test-01"
CLIENT_ID = "user-test-01"


def make_identity(common_name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return key, cert, cert_pem, key_pem


class InMemoryHandshakeChannel:
    def __init__(self):
        self.client_to_device = asyncio.Queue()
        self.device_to_client = asyncio.Queue()

    async def client_send(self, data: bytes):
        await self.client_to_device.put(data)

    async def client_recv(self, timeout: float):
        return await asyncio.wait_for(self.device_to_client.get(), timeout)

    async def device_send(self, data: bytes):
        await self.device_to_client.put(data)

    async def device_recv(self, timeout: float = 2.0):
        return await asyncio.wait_for(self.client_to_device.get(), timeout)


class SimulatedDevice:
    """Minimal device-side handshake peer used only by these tests."""
    def __init__(self, *, key, cert_pem: bytes, client_trust, tamper_grant=False,
                 corrupt_device_signature=False):
        self.key = key
        self.cert_pem = cert_pem
        self.client_trust = client_trust
        self.tamper_grant = tamper_grant
        self.corrupt_device_signature = corrupt_device_signature
        self.record_layer = None
        self.session_id = None

    async def run_handshake(self, channel: InMemoryHandshakeChannel):
        client_hello_raw = await channel.device_recv()
        client_hello = decode_handshake(client_hello_raw)
        if client_hello.get("type") != MSG_CLIENT_HELLO:
            raise HandshakeError("Expected ClientHello.")
        if client_hello.get("version") != PROTOCOL_VERSION or client_hello.get("suite") != CIPHER_SUITE:
            raise HandshakeError("Unsupported client protocol selection.")

        client_cert = load_certificate_pem(client_hello["client_certificate"])
        client_id = self.client_trust(client_cert, "user-client")
        if client_id != client_hello.get("client_id"):
            raise HandshakeError("Client identity mismatch.")
        client_ephemeral = load_ec_public_key(client_hello["client_ephemeral"])
        client_nonce = b64d(client_hello["client_nonce"], max_bytes=NONCE_SIZE)
        if len(client_nonce) != NONCE_SIZE:
            raise HandshakeError("Invalid client nonce.")

        ephemeral = generate_ephemeral_key()
        device_nonce = __import__("secrets").token_bytes(NONCE_SIZE)
        self.session_id = __import__("secrets").token_bytes(16)
        unsigned_device_hello = {
            "type": MSG_DEVICE_HELLO,
            "version": PROTOCOL_VERSION,
            "suite": CIPHER_SUITE,
            "device_nonce": b64e(device_nonce),
            "device_ephemeral": serialize_public_key(ephemeral.public_key()),
            "device_certificate": b64e(self.cert_pem),
            "session_id": b64e(self.session_id),
        }
        transcript_1 = client_hello_raw + encode_handshake(unsigned_device_hello)
        device_signature = sign(self.key, transcript_1)
        if self.corrupt_device_signature:
            device_signature = b64e(b"invalid-signature")
        device_hello_raw = encode_handshake({**unsigned_device_hello, "signature": device_signature})
        await channel.device_send(device_hello_raw)

        client_auth_raw = await channel.device_recv()
        client_auth = decode_handshake(client_auth_raw)
        if client_auth.get("type") != MSG_CLIENT_AUTH:
            raise HandshakeError("Expected ClientAuth.")
        grant_data = client_auth.get("grant_data")
        if self.tamper_grant and isinstance(grant_data, dict):
            grant_data = {**grant_data, "grant_id": "tampered-grant"}
        transcript_2 = transcript_1 + canonical_json({"device_signature": device_signature})
        verify(
            certificate_public_key(client_cert),
            client_auth["client_signature"],
            client_auth_signature_input(transcript_2, grant_data),
        )

        transcript_3 = transcript_2 + client_auth_raw
        transcript_hash = __import__("hashlib").sha256(transcript_3).digest()
        shared = ecdh_shared_secret(ephemeral, client_ephemeral)
        keys = derive_session_material(
            shared,
            client_id=client_id,
            device_id=DEVICE_ID,
            client_nonce=client_nonce,
            device_nonce=device_nonce,
            transcript_hash=transcript_hash,
        )
        device_verify = finished_verify_data(keys["exporter"], "device", transcript_hash)
        await channel.device_send(encode_handshake({
            "type": MSG_DEVICE_FINISHED,
            "verify_data": device_verify,
        }))

        client_finished = decode_handshake(await channel.device_recv())
        if client_finished.get("type") != MSG_CLIENT_FINISHED:
            raise HandshakeError("Expected ClientFinished.")
        expected_client_verify = finished_verify_data(keys["exporter"], "client", transcript_hash)
        import secrets
        if not secrets.compare_digest(str(client_finished.get("verify_data", "")), expected_client_verify):
            raise HandshakeError("Client key confirmation failed.")

        self.record_layer = SecureRecordLayer(
            session_id=self.session_id,
            send_key=keys["device_to_client"],
            receive_key=keys["client_to_device"],
        )
        return self.record_layer


def build_pair(**device_options):
    client_key, client_cert, client_cert_pem, client_key_pem = make_identity(CLIENT_ID)
    device_key, device_cert, device_cert_pem, _ = make_identity(DEVICE_ID)
    known = {
        client_cert.fingerprint(hashes.SHA256()): CLIENT_ID,
        device_cert.fingerprint(hashes.SHA256()): DEVICE_ID,
    }

    def trust_peer(cert, role):
        identity = known.get(cert.fingerprint(hashes.SHA256()))
        expected_role = "user-client" if identity == CLIENT_ID else "device"
        if identity is None or role != expected_role:
            raise HandshakeError("Certificate not trusted.", "UNTRUSTED_CERTIFICATE")
        return identity

    adapter = SecureSessionAdapterImpl(certificate_pem=client_cert_pem, trust_peer=trust_peer)
    auth_session = SimpleNamespace(
        active=True,
        user_id=CLIENT_ID,
        totp_verified=True,
        active_role=SimpleNamespace(value="lab_operator"),
        private_key_material=bytearray(client_key_pem),
    )
    device = SimulatedDevice(
        key=device_key,
        cert_pem=device_cert_pem,
        client_trust=trust_peer,
        **device_options,
    )
    return adapter, auth_session, device


@pytest.mark.asyncio
async def test_full_mutual_handshake_and_bidirectional_records():
    adapter, auth_session, device = build_pair()
    channel = InMemoryHandshakeChannel()
    device_task = asyncio.create_task(device.run_handshake(channel))
    session = await adapter.establish_session(
        auth_session=auth_session,
        peer_address="mock://device-01",
        send_handshake=channel.client_send,
        recv_handshake=channel.client_recv,
        grant_data={"grant_id": "grant-123", "permissions": ["cabinet.status"]},
    )
    device_layer = await device_task

    assert session.state == "established"
    assert session.peer_device_id == DEVICE_ID
    request = adapter.protect_record(session, b'{"action":"status"}')
    assert device_layer.unprotect(request) == b'{"action":"status"}'
    response = device_layer.protect(b'{"status":"locked"}')
    assert adapter.unprotect_record(session, response) == b'{"status":"locked"}'


@pytest.mark.asyncio
async def test_handshake_rejects_tampered_grant():
    adapter, auth_session, device = build_pair(tamper_grant=True)
    channel = InMemoryHandshakeChannel()
    device_task = asyncio.create_task(device.run_handshake(channel))
    with pytest.raises(HandshakeError):
        await adapter.establish_session(
            auth_session=auth_session,
            peer_address="mock://device-01",
            send_handshake=channel.client_send,
            recv_handshake=channel.client_recv,
            grant_data={"grant_id": "grant-123", "permissions": ["cabinet.status"]},
        )
    with pytest.raises(Exception):
        await device_task


@pytest.mark.asyncio
async def test_handshake_rejects_invalid_device_signature():
    adapter, auth_session, device = build_pair(corrupt_device_signature=True)
    channel = InMemoryHandshakeChannel()
    device_task = asyncio.create_task(device.run_handshake(channel))
    with pytest.raises(HandshakeError):
        await adapter.establish_session(
            auth_session=auth_session,
            peer_address="mock://device-01",
            send_handshake=channel.client_send,
            recv_handshake=channel.client_recv,
            grant_data=None,
        )
    with pytest.raises(Exception):
        await device_task


@pytest.mark.asyncio
async def test_handshake_rejects_untrusted_device_certificate():
    adapter, auth_session, device = build_pair()
    original_trust = adapter.trust_peer

    def reject_device(cert, role):
        if role == "device":
            raise HandshakeError("Device certificate is not trusted.", "UNTRUSTED_CERTIFICATE")
        return original_trust(cert, role)

    adapter.trust_peer = reject_device
    channel = InMemoryHandshakeChannel()
    device_task = asyncio.create_task(device.run_handshake(channel))
    with pytest.raises(HandshakeError):
        await adapter.establish_session(
            auth_session=auth_session,
            peer_address="mock://device-01",
            send_handshake=channel.client_send,
            recv_handshake=channel.client_recv,
            grant_data=None,
        )
    with pytest.raises(Exception):
        await device_task


@pytest.mark.asyncio
async def test_handshake_rejects_local_auth_user_certificate_identity_mismatch():
    adapter, auth_session, device = build_pair()
    auth_session.user_id = "f" * 32
    channel = InMemoryHandshakeChannel()
    device_task = asyncio.create_task(device.run_handshake(channel))
    with pytest.raises(HandshakeError) as exc:
        await adapter.establish_session(
            auth_session=auth_session,
            peer_address="mock://device-01",
            send_handshake=channel.client_send,
            recv_handshake=channel.client_recv,
            grant_data=None,
        )
    assert exc.value.reason_code == "CLIENT_IDENTITY_MISMATCH"
    device_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await device_task


@pytest.mark.asyncio
async def test_authenticated_peer_close_invalidates_client_session():
    adapter, auth_session, device = build_pair()
    channel = InMemoryHandshakeChannel()
    device_task = asyncio.create_task(device.run_handshake(channel))
    session = await adapter.establish_session(
        auth_session=auth_session,
        peer_address="mock://device-01",
        send_handshake=channel.client_send,
        recv_handshake=channel.client_recv,
        grant_data=None,
    )
    device_layer = await device_task
    close_record = device_layer.protect(b"", message_type=2)
    with pytest.raises(HandshakeError) as exc:
        adapter.unprotect_record(session, close_record)
    assert exc.value.reason_code == "SESSION_CLOSED_BY_PEER"
    assert session.state == "closed"
    with pytest.raises(HandshakeError):
        adapter.protect_record(session, b"after close")
