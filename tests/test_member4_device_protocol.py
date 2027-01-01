from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from common.handshake import SecureSessionAdapterImpl, create_device_protocol
from common.message_codec import decode_handshake, encode_handshake
from client.ble_client import MockBleTransport, SecureLabBleClient, SERVICE_UUID
from client.models import AuthSession, DiscoveredDevice, Role
from device.ble_server import DeviceGattServer, advertised_name
import device.constants as dc
from test_device_manager import PKI, make_device
from device.session_interface import HandshakeContext, HandshakeError, SessionClosedByPeer


def _cert(subject, key, issuer, issuer_key, *, ca=False, client_auth=False):
    now = datetime.now(timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(issuer.subject if issuer else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if not ca:
        b = b.add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=False,
                          crl_sign=False, encipher_only=False, decipher_only=False),
            critical=True,
        )
        if client_auth:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def _identity(subject, issuer_cert, issuer_key, *, client_auth=False):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _cert(subject, key, issuer_cert, issuer_key, client_auth=client_auth)
    pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return key, cert, pem, key_pem


class _Channel:
    def __init__(self):
        self.c2d = asyncio.Queue()
        self.d2c = asyncio.Queue()

    async def client_send(self, data):
        await self.c2d.put(data)

    async def client_recv(self, timeout):
        return await asyncio.wait_for(self.d2c.get(), timeout)

    async def device_send(self, data):
        await self.d2c.put(data)

    async def device_recv(self):
        return await asyncio.wait_for(self.c2d.get(), 2.0)


def _build():
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = _cert("SecureLabBLE Test CA", ca_key, None, ca_key, ca=True)
    client_id = "1" * 32
    device_id = "2" * 32
    client_key, client_cert, client_pem, client_key_pem = _identity(
        client_id, ca_cert, ca_key, client_auth=True
    )
    device_key, device_cert, device_pem, _ = _identity(device_id, ca_cert, ca_key)
    trusted = {
        client_cert.fingerprint(hashes.SHA256()): client_id,
        device_cert.fingerprint(hashes.SHA256()): device_id,
    }

    def trust_peer(cert, role):
        identity = trusted.get(cert.fingerprint(hashes.SHA256()))
        if identity is None:
            raise RuntimeError("untrusted")
        if role == "user-client" and identity != client_id:
            raise RuntimeError("wrong role")
        if role == "device" and identity != device_id:
            raise RuntimeError("wrong role")
        return identity

    adapter = SecureSessionAdapterImpl(certificate_pem=client_pem, trust_peer=trust_peer)
    auth = SimpleNamespace(active=True, user_id=client_id, totp_verified=True,
                           active_role=SimpleNamespace(value="lab_operator"),
                           private_key_material=bytearray(client_key_pem))
    revoked = set()
    ctx = HandshakeContext(
        device_id=device_id,
        device_type="storage-cabinet",
        certificate_chain=[device_cert],
        private_key=device_key,
        trust_anchor=ca_cert,
        is_certificate_revoked=lambda cert: "PEER_CERT_REVOKED"
        if cert.fingerprint(hashes.SHA256()) in revoked else None,
    )
    return adapter, auth, ctx, client_id, device_id, revoked, client_cert


@pytest.mark.asyncio
async def test_real_device_protocol_factory_handshake_and_records():
    adapter, auth, ctx, client_id, device_id, _, _ = _build()
    channel = _Channel()
    server = create_device_protocol().new_handshake(ctx)

    async def server_task():
        session = None
        while session is None:
            result = server.receive(await channel.device_recv())
            for outgoing in result.outgoing:
                await channel.device_send(outgoing)
            session = result.session
        return session

    task = asyncio.create_task(server_task())
    client_session = await adapter.establish_session(
        auth_session=auth, peer_address="mock://device",
        send_handshake=channel.client_send, recv_handshake=channel.client_recv,
        grant_data={"grant_id": "a" * 32, "actions": ["status"]},
    )
    device_session = await task

    assert device_session.peer.subject_id == client_id
    assert device_session.presented_grants[0]["grant_id"] == "a" * 32
    assert device_session.cipher_suite == client_session.cipher_suite

    request = adapter.protect_record(client_session, b'{"action":"status"}')
    assert device_session.unprotect(request) == b'{"action":"status"}'
    response = device_session.protect(b'{"locked":true}')
    assert adapter.unprotect_record(client_session, response) == b'{"locked":true}'
    close_records = []

    async def send_close(record):
        close_records.append(record)

    await adapter.close_session(client_session, send_close)
    assert len(close_records) == 1
    with pytest.raises(SessionClosedByPeer):
        device_session.unprotect(close_records[0])


@pytest.mark.asyncio
async def test_device_protocol_rejects_revoked_client_certificate():
    adapter, auth, ctx, client_id, device_id, revoked, client_cert = _build()
    revoked.add(client_cert.fingerprint(hashes.SHA256()))
    server = create_device_protocol().new_handshake(ctx)
    channel = _Channel()
    task = asyncio.create_task(adapter.establish_session(
        auth_session=auth, peer_address="mock://device",
        send_handshake=channel.client_send, recv_handshake=channel.client_recv,
        grant_data=None,
    ))
    client_hello = await channel.device_recv()
    with pytest.raises(HandshakeError) as exc:
        server.receive(client_hello)
    assert exc.value.reason_code == "PEER_CERT_REVOKED"
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_device_protocol_rejects_grant_changed_after_client_signature():
    adapter, auth, ctx, *_ = _build()
    channel = _Channel()
    server = create_device_protocol().new_handshake(ctx)
    task = asyncio.create_task(adapter.establish_session(
        auth_session=auth, peer_address="mock://device",
        send_handshake=channel.client_send, recv_handshake=channel.client_recv,
        grant_data={"grant_id": "a" * 32, "actions": ["status"]},
    ))

    client_hello = await channel.device_recv()
    device_hello = server.receive(client_hello)
    for outgoing in device_hello.outgoing:
        await channel.device_send(outgoing)

    client_auth_raw = await channel.device_recv()
    client_auth = decode_handshake(client_auth_raw)
    client_auth["grant_data"]["grant_id"] = "b" * 32
    with pytest.raises(HandshakeError) as exc:
        server.receive(encode_handshake(client_auth))
    assert exc.value.reason_code == "CLIENT_SIGNATURE_INVALID"

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_real_protocol_through_protected_device_and_mock_ble(tmp_path):
    device, _, _ = make_device(tmp_path, "storage-cabinet", protocol=None)
    device.session_protocol = create_device_protocol()
    gatt = DeviceGattServer(device)
    address = "AA:BB:CC:DD:EE:77"
    transport = MockBleTransport(
        devices=[DiscoveredDevice(
            address=address,
            name=advertised_name("storage-cabinet", device.identity.device_id),
            rssi=-50,
            service_uuids=(SERVICE_UUID,),
        )],
        mtu_payload_size=64,
        public_status_by_addr={address: gatt.handle_read(dc.CHAR_PUBLIC_STATUS_UUID)},
        on_write=lambda uuid, data: gatt.handle_write(uuid, data),
    )

    subject_id = "9" * 32
    client_key, client_cert = PKI.issue(subject_id, roles=("lab-operator",))
    client_cert_pem = client_cert.public_bytes(serialization.Encoding.PEM)
    client_key_pem = client_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )

    def trust_peer(cert, role):
        if role == "user-client" and cert.fingerprint(hashes.SHA256()) == client_cert.fingerprint(hashes.SHA256()):
            return subject_id
        if role == "device" and cert.fingerprint(hashes.SHA256()) == device.identity.certificate.fingerprint(hashes.SHA256()):
            return device.identity.device_id
        raise RuntimeError("untrusted peer certificate")

    adapter = SecureSessionAdapterImpl(certificate_pem=client_cert_pem, trust_peer=trust_peer)
    auth = AuthSession(
        session_id="local-session",
        user_id=subject_id,
        username="test-user",
        active_role=Role.LAB_OPERATOR,
        available_roles=(Role.LAB_OPERATOR,),
        totp_verified=True,
        authenticated_at=0.0,
        private_key_material=bytearray(client_key_pem),
    )
    grant = PKI.grant(
        subject_id, "lab-operator", ["status", "unlock", "lock"],
        device_types=["storage-cabinet"],
    )

    client = SecureLabBleClient(transport=transport, session_adapter=adapter)
    discovered = await client.discover(timeout=0.1)
    assert discovered and discovered[0].public_status.device_type == "storage-cabinet"
    session = await client.connect_and_establish_session(address, auth, grant_data=grant)
    assert session.state == "established"
    assert device.active is not None
    assert device.active.session.peer.subject_id == subject_id

    result = await client.send_operation(
        resource="storage-cabinet", action="unlock", grant_id=grant["grant_id"]
    )
    assert result.decision == "allowed"
    assert result.result_data["locked"] is False

    await client.disconnect()
    assert device.active is None
    assert device.metrics.sessions_closed.get("PEER_CLOSED") == 1
