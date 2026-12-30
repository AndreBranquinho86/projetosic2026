"""End-to-end (in memory): Member 3's SecureLabBleClient <-> Member 2's DeviceGattServer.

Uses the client's MockBleTransport, wired to the device GATT layer, so the real client
framing, notification handling, request/response schema and management push are exercised.
The session protocol is the FAKE one from the testkit until common/ exists.
"""

from __future__ import annotations

import asyncio

import pytest

import client.ble_client as cb
from client.ble_client import MockBleTransport, SecureLabBleClient
from client.models import AuthSession, DiscoveredDevice, Role
import device.constants as dc
from device.ble_server import DeviceGattServer, advertised_name
from device.constants import Reason

from _device_testkit import FakeClientAdapter, ThrowawayPKI, default_policy_payload
from test_device_manager import PKI as MANAGER_PKI, make_device

PKI: ThrowawayPKI = MANAGER_PKI
ADDR = "AA:BB:CC:DD:EE:01"


def test_uuids_and_framing_constants_match_client() -> None:
    assert dc.SERVICE_UUID == cb.SERVICE_UUID
    assert dc.CHAR_HANDSHAKE_UUID == cb.CHAR_HANDSHAKE_UUID
    assert dc.CHAR_SECURE_RECORD_UUID == cb.CHAR_SECURE_RECORD_UUID
    assert dc.CHAR_PUBLIC_STATUS_UUID == cb.CHAR_PUBLIC_STATUS_UUID
    assert dc.CHAR_MANAGEMENT_UUID == cb.CHAR_MANAGEMENT_UUID
    assert dc.FRAG_HEADER_FORMAT == cb.FRAG_HEADER_FORMAT
    assert dc.MAX_FRAGMENTS <= cb.DEFAULT_MAX_FRAGMENTS


def _auth(role: Role) -> AuthSession:
    return AuthSession(session_id="l", user_id="0" * 32, username="u", active_role=role,
                       available_roles=(role,), totp_verified=role == Role.TECHNICIAN, authenticated_at=0.0)


def _wire(tmp_path, dtype="storage-cabinet", mtu=20):
    dev, proto, clock = make_device(tmp_path, dtype)
    gatt = DeviceGattServer(dev)

    def on_write(char_uuid: str, data: bytes):
        return gatt.handle_write(char_uuid, data)

    transport = MockBleTransport(
        devices=[DiscoveredDevice(address=ADDR, name=advertised_name(dtype, dev.identity.device_id),
                                  rssi=-60, service_uuids=(cb.SERVICE_UUID,))],
        mtu_payload_size=mtu,
        public_status_by_addr={ADDR: gatt.handle_read(dc.CHAR_PUBLIC_STATUS_UUID)},
        on_write=on_write,
    )
    return dev, gatt, transport


async def _session(transport, subject, grant, role, *, adapter=None):
    adapter = adapter or FakeClientAdapter(subject)
    client = SecureLabBleClient(transport=transport, session_adapter=adapter)
    devices = await client.discover(timeout=0.1)
    assert devices[0].public_status.device_type in {dc.DEVICE_TYPE_CABINET, dc.DEVICE_TYPE_SENSOR, dc.DEVICE_TYPE_CONTROLLER}
    info = await client.connect_and_establish_session(ADDR, _auth(role), grant_data=grant)
    assert info.state == "established"
    return client


def test_discovery_public_status(tmp_path) -> None:
    dev, gatt, transport = _wire(tmp_path)

    async def run():
        client = SecureLabBleClient(transport=transport)
        devs = await client.discover(timeout=0.1)
        st = devs[0].public_status
        assert st.protocol_version == dc.PROTOCOL_VERSION
        assert st.device_type == "storage-cabinet"
        assert st.truncated_id == dev.identity.device_id[:8]
        assert devs[0].name.startswith("SLB1-CAB-")

    asyncio.run(run())


@pytest.mark.parametrize("mtu", [20, 64, 185])
def test_end_to_end_operations_over_fragmented_gatt(tmp_path, mtu) -> None:
    dev, gatt, transport = _wire(tmp_path, mtu=mtu)
    subject = "1" * 32
    grant = PKI.grant(subject, "lab-operator", ["status", "unlock", "lock", "maintenance-mode"],
                      device_types=["storage-cabinet"])

    async def run():
        client = await _session(transport, subject, grant, Role.LAB_OPERATOR)
        r = await client.send_operation(resource="storage-cabinet", action="unlock", grant_id=grant["grant_id"])
        assert r.decision == "allowed" and r.result_data["locked"] is False
        r = await client.send_operation(resource="storage-cabinet", action="maintenance-mode",
                                        grant_id=grant["grant_id"], params={"enable": True})
        assert r.decision == "denied" and r.reason_code == Reason.POLICY_DENY
        r = await client.send_operation(resource="storage-cabinet", action="lock", grant_id=grant["grant_id"])
        assert r.decision == "allowed" and r.result_data["locked"] is True
        await client.disconnect()
        assert client.session_info.state == "closed"

    asyncio.run(run())
    assert dev.active is None and dev.metrics.sessions_closed.get("PEER_CLOSED") == 1
    assert gatt.notify_chunk_size <= mtu
    assert dev.metrics.framing_errors == 0


def test_technician_sensor_flow_end_to_end(tmp_path) -> None:
    dev, gatt, transport = _wire(tmp_path, "environmental-sensor", mtu=64)
    subject = "2" * 32
    grant = PKI.grant(subject, "technician", ["maintenance-mode", "configure-thresholds", "read-history"],
                      device_types=["environmental-sensor"])

    async def run():
        client = await _session(transport, subject, grant, Role.TECHNICIAN)
        gid = grant["grant_id"]
        r = await client.send_operation(resource="environmental-sensor", action="maintenance-mode", grant_id=gid,
                                        params={"enable": True})
        assert r.decision == "allowed"
        r = await client.send_operation(resource="environmental-sensor", action="configure-thresholds", grant_id=gid,
                                        params={"temp_min_c": 10, "temp_max_c": 35})
        assert r.decision == "allowed" and r.result_data["thresholds"]["temp_max_c"] == 35
        r = await client.send_operation(resource="environmental-sensor", action="read-history", grant_id=gid,
                                        params={"limit": 20})
        assert r.decision == "allowed"
        await client.disconnect()

    asyncio.run(run())


def test_management_push_from_client_helper(tmp_path) -> None:
    dev, gatt, transport = _wire(tmp_path)

    async def run():
        client = SecureLabBleClient(transport=transport)
        ack = await client.push_management_bundle(ADDR, PKI.bundle("policy", 2, default_policy_payload()))
        assert ack == {"accepted": True, "reason_code": "BUNDLE_ACCEPTED", "bundle_type": "policy", "version": 2}
        ack = await client.push_management_bundle(ADDR, PKI.bundle("policy", 1, default_policy_payload()))
        assert ack["accepted"] is False and ack["reason_code"] == "BUNDLE_ROLLBACK_REJECTED"

    asyncio.run(run())
    assert dev.state.policy_version == 2


def test_gateway_distributor_push_updates_registry(tmp_path) -> None:
    """Gateway DistributionService -> client BLE push helper -> device Management characteristic."""
    from gateway.distributor import DistributionService
    from gateway.registry import GatewayRegistry

    dev, gatt, transport = _wire(tmp_path)
    registry = GatewayRegistry(tmp_path / "gw" / "registry.json")
    cert_path = tmp_path / "dev.crt"
    from cryptography.hazmat.primitives import serialization

    cert_path.write_bytes(dev.identity.certificate.public_bytes(serialization.Encoding.PEM))
    registry.register_device(device_id=dev.identity.device_id, name="cab", device_type="storage-cabinet",
                             cert_path=str(cert_path), ble_address=ADDR, actor_role="gateway-admin")
    dist = DistributionService(registry, authority_public_key=PKI.authority_cert.public_key(),
                               state_path=tmp_path / "gw" / "dist.json")
    dist.publish_bundle(PKI.bundle("revocation", 1, {"revoked_grant_ids": []}))
    client = SecureLabBleClient(transport=transport)
    results = asyncio.run(dist.distribute_to_devices("revocation", client.push_management_bundle))
    assert results == [{"device_id": dev.identity.device_id, "status": "accepted", "reason": "BUNDLE_ACCEPTED"}]
    assert registry.get_device(dev.identity.device_id).applied_revocation_version == 1
    assert dev.state.revocation_version == 1


def test_replayed_fragments_do_not_reach_application(tmp_path) -> None:
    dev, gatt, transport = _wire(tmp_path, mtu=20)
    subject = "3" * 32
    grant = PKI.grant(subject, "lab-operator", ["unlock", "lock"], device_types=["storage-cabinet"])

    async def run():
        client = await _session(transport, subject, grant, Role.LAB_OPERATOR)
        await client.send_operation(resource="storage-cabinet", action="unlock", grant_id=grant["grant_id"])
        await client.send_operation(resource="storage-cabinet", action="lock", grant_id=grant["grant_id"])
        # Attacker re-injects every fragment of the captured 'unlock' record.
        unlock_frags = [d for u, d in transport.written_log if u == cb.CHAR_SECURE_RECORD_UUID]
        first_msg_id = unlock_frags[0][:2]
        for frag in [f for f in unlock_frags if f[:2] == first_msg_id]:
            gatt.handle_write(cb.CHAR_SECURE_RECORD_UUID, frag)

    asyncio.run(run())
    assert dev.metrics.replays_rejected == 1
    assert dev.resource.locked is True
    assert dev.metrics.requests_allowed == 2


def test_gatt_survives_handler_exception_and_expires_partials(tmp_path, monkeypatch) -> None:
    dev, _, _ = make_device(tmp_path)
    gatt = DeviceGattServer(dev)

    def boom(_msg: bytes):
        raise RuntimeError("bug")

    gatt._handlers[dc.CHAR_MANAGEMENT_UUID] = boom
    frag = cb.fragment_message(b"{}", max_chunk_size=20)[0]
    assert gatt.handle_write(dc.CHAR_MANAGEMENT_UUID, frag) == []  # no exception escapes

    # An abandoned partial message is discarded by the periodic tick.
    first = cb.fragment_message(b"x" * 40, max_chunk_size=20)[0]
    assert gatt.handle_write(dc.CHAR_HANDSHAKE_UUID, first) == []
    reasm = gatt._reassemblers[dc.CHAR_HANDSHAKE_UUID]
    assert reasm.in_progress
    reasm.timeout_s = -1  # force expiry
    gatt.tick()
    assert not reasm.in_progress and dev.metrics.framing_errors == 1
