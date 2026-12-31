"""Automated tests for BLE client discovery, fragmentation, and fail-closed sessions."""

from __future__ import annotations

import asyncio
import json
import struct
from typing import Any, Awaitable, Callable

import pytest

from client.ble_client import (
    CHAR_HANDSHAKE_UUID,
    CHAR_PUBLIC_STATUS_UUID,
    CHAR_SECURE_RECORD_UUID,
    FRAG_HEADER_FORMAT,
    SERVICE_UUID,
    BleClientError,
    FragmentationError,
    FragmentReassembler,
    MockBleTransport,
    SecureLabBleClient,
    fragment_message,
)
from client.models import AuthSession, BleSessionInfo, DiscoveredDevice, Role


class _FakeSessionAdapter:
    """Test-only adapter verifying SecureLabBleClient framing and request/response checks."""

    async def establish_session(
        self,
        *,
        auth_session: AuthSession,
        peer_address: str,
        send_handshake: Callable[[bytes], Awaitable[None]],
        recv_handshake: Callable[[float], Awaitable[bytes]],
        grant_data: dict[str, Any] | None,
    ) -> BleSessionInfo:
        await send_handshake(b"CLIENT_HELLO")
        reply = await recv_handshake(2.0)
        assert reply == b"SERVER_HELLO"
        return BleSessionInfo(
            state="established",
            session_id="sess-test-01",
            peer_device_id="11112222333344445555666677778888",
            peer_address=peer_address,
            cipher_suite="ECDH-P256+HKDF-SHA256+AES-128-GCM",
            protocol_version="1.0",
            key_fingerprint="deadbeef",
        )

    def protect_record(self, session: BleSessionInfo, plaintext: bytes) -> bytes:
        return b"REC:" + plaintext

    def unprotect_record(self, session: BleSessionInfo, record: bytes) -> bytes:
        assert record.startswith(b"REC:")
        return record[4:]

    async def close_session(
        self,
        session: BleSessionInfo,
        send_record: Callable[[bytes], Awaitable[None]],
    ) -> None:
        await send_record(b"REC:CLOSE")


def _dummy_auth_session() -> AuthSession:
    return AuthSession(
        session_id="local-1",
        user_id="00112233445566778899aabbccddeeff",
        username="bob_op",
        active_role=Role.LAB_OPERATOR,
        available_roles=(Role.LAB_OPERATOR,),
        totp_verified=False,
        authenticated_at=1000.0,
        active=True,
    )


def test_fragment_and_reassemble_roundtrip() -> None:
    payload = b"SecureLabBLE-" * 40
    frags = fragment_message(payload, msg_id=42, max_chunk_size=20)
    assert len(frags) > 1
    assert all(len(f) <= 20 for f in frags)

    reassembler = FragmentReassembler()
    output = None
    for idx, frag in enumerate(frags):
        res = reassembler.feed(frag)
        if idx < len(frags) - 1:
            assert res is None
        else:
            output = res
    assert output == payload


def test_reassembler_rejects_malformed_and_out_of_order_fragments() -> None:
    r = FragmentReassembler(max_message_size=100)

    # Too short
    with pytest.raises(FragmentationError):
        r.feed(b"\x00\x01")

    # total_frags == 0
    bad_zero = struct.pack(FRAG_HEADER_FORMAT, 1, 0, 0, 2) + b"ab"
    with pytest.raises(FragmentationError):
        r.feed(bad_zero)

    # length mismatch
    bad_len = struct.pack(FRAG_HEADER_FORMAT, 1, 0, 1, 5) + b"ab"
    with pytest.raises(FragmentationError):
        r.feed(bad_len)

    # out-of-order start (index 1 before 0)
    bad_start = struct.pack(FRAG_HEADER_FORMAT, 1, 1, 2, 2) + b"cd"
    with pytest.raises(FragmentationError):
        r.feed(bad_start)

    # duplicate fragment
    f0 = struct.pack(FRAG_HEADER_FORMAT, 7, 0, 2, 3) + b"abc"
    assert r.feed(f0) is None
    with pytest.raises(FragmentationError):
        r.feed(f0)

    # oversized message
    big_frags = fragment_message(b"x" * 120, msg_id=9, max_chunk_size=40, max_message_size=200)
    with pytest.raises(FragmentationError) as exc_info:
        for f in big_frags:
            r.feed(f)
    assert exc_info.value.reason_code == "MESSAGE_TOO_LARGE"


def test_client_fails_closed_without_session_adapter() -> None:
    dev = DiscoveredDevice(
        address="AA:BB:CC:DD:EE:01",
        name="Lab Cabinet 1",
        rssi=-55,
        service_uuids=(SERVICE_UUID,),
    )
    transport = MockBleTransport(devices=[dev])
    client = SecureLabBleClient(transport=transport, session_adapter=None)

    with pytest.raises(BleClientError) as exc_info:
        asyncio.run(client.connect_and_establish_session(dev.address, _dummy_auth_session()))
    assert exc_info.value.reason_code == "SESSION_PROTOCOL_NOT_CONFIGURED"
    assert client.session_info.state == "failed"


def test_client_discover_handshake_and_operation_flow() -> None:
    dev = DiscoveredDevice(
        address="AA:BB:CC:DD:EE:01",
        name="Lab Cabinet 1",
        rssi=-60,
        service_uuids=(SERVICE_UUID,),
    )
    pub_status = json.dumps(
        {"protocol_version": "1.0", "device_type": "storage-cabinet", "truncated_id": "11112222"}
    ).encode("utf-8")

    hs_reasm = FragmentReassembler()
    rec_reasm = FragmentReassembler()

    def on_write(char_uuid: str, data: bytes) -> list[tuple[str, bytes]] | None:
        if char_uuid.lower() == CHAR_HANDSHAKE_UUID.lower():
            msg = hs_reasm.feed(data)
            if msg == b"CLIENT_HELLO":
                return [
                    (CHAR_HANDSHAKE_UUID, f)
                    for f in fragment_message(b"SERVER_HELLO", msg_id=100, max_chunk_size=64)
                ]
        if char_uuid.lower() == CHAR_SECURE_RECORD_UUID.lower():
            msg = rec_reasm.feed(data)
            if msg is not None and msg != b"REC:CLOSE":
                req = json.loads(msg[4:].decode("utf-8"))
                resp = {
                    "request_id": req["request_id"],
                    "decision": "allowed",
                    "reason_code": "POLICY_OK",
                    "result_data": {"cabinet_state": "unlocked"},
                }
                raw_resp = b"REC:" + json.dumps(resp).encode("utf-8")
                return [
                    (CHAR_SECURE_RECORD_UUID, f)
                    for f in fragment_message(raw_resp, msg_id=101, max_chunk_size=64)
                ]
        return None

    transport = MockBleTransport(
        devices=[dev],
        public_status_by_addr={dev.address: pub_status},
        on_write=on_write,
    )
    client = SecureLabBleClient(transport=transport, session_adapter=_FakeSessionAdapter())

    async def _run() -> None:
        found = await client.discover(timeout=0.1)
        assert len(found) == 1
        assert found[0].public_status is not None
        assert found[0].public_status.device_type == "storage-cabinet"

        info = await client.connect_and_establish_session(dev.address, _dummy_auth_session())
        assert info.state == "established"

        resp = await client.send_operation(
            resource="storage-cabinet",
            action="unlock",
            grant_id="grant-001",
        )
        assert resp.decision == "allowed"
        assert resp.reason_code == "POLICY_OK"
        assert resp.result_data == {"cabinet_state": "unlocked"}

        await client.disconnect()
        assert client.session_info.state == "closed"

    asyncio.run(_run())


class _CloseAwareAdapter(_FakeSessionAdapter):
    """Test adapter that mimics common.handshake raising SESSION_CLOSED_BY_PEER on close record."""

    def unprotect_record(self, session: BleSessionInfo, record: bytes) -> bytes:
        if record == b"REC:PEER_CLOSE":
            err = RuntimeError("Peer closed the secure session.")
            err.reason_code = "SESSION_CLOSED_BY_PEER"  # type: ignore[attr-defined]
            raise err
        if record == b"REC:TAMPERED":
            err = RuntimeError("Integrity check failed.")
            err.reason_code = "INTEGRITY_FAILURE"  # type: ignore[attr-defined]
            raise err
        return super().unprotect_record(session, record)


def test_unsolicited_peer_close_record_closes_session_before_next_op() -> None:
    dev = DiscoveredDevice(
        address="AA:BB:CC:DD:EE:01",
        name="Lab Cabinet 1",
        rssi=-60,
        service_uuids=(SERVICE_UUID,),
    )
    hs_reasm = FragmentReassembler()

    def on_write(char_uuid: str, data: bytes) -> list[tuple[str, bytes]] | None:
        if char_uuid.lower() == CHAR_HANDSHAKE_UUID.lower():
            msg = hs_reasm.feed(data)
            if msg == b"CLIENT_HELLO":
                return [
                    (CHAR_HANDSHAKE_UUID, f)
                    for f in fragment_message(b"SERVER_HELLO", msg_id=200, max_chunk_size=64)
                ]
        return None

    transport = MockBleTransport(devices=[dev], on_write=on_write)
    client = SecureLabBleClient(transport=transport, session_adapter=_CloseAwareAdapter())

    async def _run() -> None:
        info = await client.connect_and_establish_session(dev.address, _dummy_auth_session())
        assert info.state == "established"

        # Simulate peer sending an unsolicited close record (e.g., idle timeout / rekey / revocation)
        for frag in fragment_message(b"REC:PEER_CLOSE", msg_id=201, max_chunk_size=64):
            transport.emit_notification(CHAR_SECURE_RECORD_UUID, frag)

        with pytest.raises(BleClientError) as exc_info:
            await client.send_operation(
                resource="storage-cabinet",
                action="status",
                grant_id="grant-001",
            )
        assert exc_info.value.reason_code == "SESSION_CLOSED_BY_PEER"
        assert client.session_info.state == "closed"

    asyncio.run(_run())


def test_unsolicited_tampered_record_fails_session_closed() -> None:
    dev = DiscoveredDevice(
        address="AA:BB:CC:DD:EE:01",
        name="Lab Cabinet 1",
        rssi=-60,
        service_uuids=(SERVICE_UUID,),
    )
    hs_reasm = FragmentReassembler()

    def on_write(char_uuid: str, data: bytes) -> list[tuple[str, bytes]] | None:
        if char_uuid.lower() == CHAR_HANDSHAKE_UUID.lower():
            msg = hs_reasm.feed(data)
            if msg == b"CLIENT_HELLO":
                return [
                    (CHAR_HANDSHAKE_UUID, f)
                    for f in fragment_message(b"SERVER_HELLO", msg_id=210, max_chunk_size=64)
                ]
        return None

    transport = MockBleTransport(devices=[dev], on_write=on_write)
    client = SecureLabBleClient(transport=transport, session_adapter=_CloseAwareAdapter())

    async def _run() -> None:
        await client.connect_and_establish_session(dev.address, _dummy_auth_session())
        for frag in fragment_message(b"REC:TAMPERED", msg_id=211, max_chunk_size=64):
            transport.emit_notification(CHAR_SECURE_RECORD_UUID, frag)

        with pytest.raises(BleClientError) as exc_info:
            await client.send_operation(
                resource="storage-cabinet",
                action="status",
                grant_id="grant-001",
            )
        assert exc_info.value.reason_code == "INTEGRITY_FAILURE"
        assert client.session_info.state == "failed"

    asyncio.run(_run())
