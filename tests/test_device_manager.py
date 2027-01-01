"""Protected Device core: sessions, replay, revocation, lifecycle and resources (§10, §12)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import uuid

import pytest

from device.constants import (
    CHAR_HANDSHAKE_UUID,
    CHAR_MANAGEMENT_UUID,
    CHAR_SECURE_RECORD_UUID,
    MODE_MAINTENANCE,
    MODE_NORMAL,
    Reason,
)
from device.device_manager import DeviceIdentity, ProtectedDevice, SessionLimits
from device.resources import create_resource
from device.state_manager import DeviceStateManager

from _device_testkit import (
    FakeDeviceProtocol,
    ThrowawayPKI,
    client_record,
    default_policy_payload,
    device_record_body,
    hello,
    new_id,
)

PKI = ThrowawayPKI.create()


class Clock:
    def __init__(self) -> None:
        self.mono = 1000.0
        self.wall = datetime.now(timezone.utc)

    def advance(self, s: float) -> None:
        self.mono += s
        self.wall += timedelta(seconds=s)


def make_device(tmp_path, dtype="storage-cabinet", *, protocol="fake", policy=True, limits=None, clock=None):
    did = new_id()
    key, cert = PKI.issue(did)
    identity = DeviceIdentity(
        device_id=did, name="dev", device_type=dtype, zone="lab-1", certificate=cert, chain=[cert],
        private_key=key, trust_anchor=PKI.ca_cert, authority_cert=PKI.authority_cert,
    )
    clock = clock or Clock()
    state = DeviceStateManager(tmp_path / did, authority_key=PKI.authority_cert.public_key(), clock=lambda: clock.wall)
    if policy:
        assert state.apply_bundle(PKI.bundle("policy", 1, default_policy_payload())).accepted
    proto = FakeDeviceProtocol() if protocol == "fake" else protocol
    dev = ProtectedDevice(identity=identity, state=state, resource=create_resource(dtype), session_protocol=proto,
                          limits=limits, wall_clock=lambda: clock.wall, mono_clock=lambda: clock.mono)
    return dev, proto, clock


class Peer:
    """Drives the device like a client would (fake session)."""

    def __init__(self, dev: ProtectedDevice, role: str, actions: list[str], *, dtype=None, roles=None, serial=None):
        self.dev = dev
        self.subject = new_id()
        self.grant = PKI.grant(self.subject, role, actions, device_types=[dtype or dev.identity.device_type])
        self.seq = 0
        self.serial = serial
        certified = roles if roles is not None else [role]
        out = dev.on_handshake_message(hello(self.subject, [self.grant], certified, serial=serial))
        assert out and out[0][0] == CHAR_HANDSHAKE_UUID

    def raw_request(self, action, params=None, *, request_id=None, ts=None, resource=None, grant_id=None):
        req = {
            "resource": resource or self.dev.identity.device_type,
            "action": action,
            "request_id": request_id or str(uuid.uuid4()),
            "grant_id": grant_id or self.grant["grant_id"],
            "params": params or {},
            "timestamp": (ts or self.dev._wall()).isoformat(),
        }
        return json.dumps(req).encode()

    def send_plain(self, body: bytes):
        self.seq += 1
        rec = client_record(self.seq, body)
        return rec, self.dev.on_record_message(rec)

    def op(self, action, params=None, **kw) -> dict:
        _, out = self.send_plain(self.raw_request(action, params, **kw))
        assert out and out[0][0] == CHAR_SECURE_RECORD_UUID, out
        return json.loads(device_record_body(out[0][1]))


def test_fail_closed_without_session_protocol(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path, protocol=None)
    assert dev.on_handshake_message(hello(new_id(), [])) == []
    assert dev.active is None and dev.metrics.handshakes_failed == 1
    assert dev.on_record_message(client_record(1, b"{}")) == []


def test_lab_operator_allowed_and_denied(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["status", "unlock", "lock", "maintenance-mode"])
    r = p.op("unlock")
    assert r["decision"] == "allowed" and r["result_data"]["locked"] is False
    r = p.op("maintenance-mode", {"enable": True})
    assert r["decision"] == "denied" and r["reason_code"] == Reason.POLICY_DENY
    assert dev.state.mode == MODE_NORMAL
    assert [d["decision"] for d in dev.recent_decisions] == ["allowed", "denied"]


def test_request_replay_and_stale_timestamp(tmp_path) -> None:
    dev, _, clock = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["status"])
    rid = str(uuid.uuid4())
    assert p.op("status", request_id=rid)["decision"] == "allowed"
    # Same request_id inside a fresh, valid record (e.g. replay across sessions) is rejected.
    r = p.op("status", request_id=rid)
    assert r["decision"] == "denied" and r["reason_code"] == Reason.REQUEST_REPLAYED
    r = p.op("status", ts=clock.wall - timedelta(minutes=10))
    assert r["reason_code"] == Reason.REQUEST_STALE


def test_record_replay_dropped_integrity_failure_terminates(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["unlock", "lock"])
    rec, out = p.send_plain(p.raw_request("unlock"))
    assert json.loads(device_record_body(out[0][1]))["decision"] == "allowed"
    assert dev.on_record_message(rec) == []  # exact replay of the encrypted record
    assert dev.metrics.replays_rejected == 1 and dev.active is not None
    p.seq += 1
    bad = bytearray(client_record(p.seq, p.raw_request("lock")))
    bad[-3] ^= 0x01  # tamper with ciphertext
    assert dev.on_record_message(bytes(bad)) == []
    assert dev.metrics.integrity_failures == 1 and dev.active is None


def test_malformed_requests(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["status"])
    for body, reason in (
        (b"\xff\xfe", Reason.MALFORMED_REQUEST),
        (b"[1,2]", Reason.MALFORMED_REQUEST),
        (b"{" * 5000, Reason.REQUEST_TOO_LARGE),
        (json.dumps({"request_id": "x", "action": "status"}).encode(), Reason.MALFORMED_REQUEST),
    ):
        _, out = p.send_plain(body)
        r = json.loads(device_record_body(out[0][1]))
        assert r["decision"] == "denied" and r["reason_code"] == reason
    assert p.op("status", resource="environmental-sensor")["reason_code"] == Reason.RESOURCE_MISMATCH
    assert p.op("status", resource=dev.identity.device_id)["decision"] == "allowed"
    assert p.op("status", grant_id=new_id())["reason_code"] == Reason.GRANT_NOT_PRESENTED


def test_revocation_of_grant_then_identity_mid_session(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["status"])
    assert p.op("status")["decision"] == "allowed"
    out = dev.on_management_message(json.dumps(PKI.bundle("revocation", 1, {"revoked_grant_ids": [p.grant["grant_id"]]})).encode())
    assert json.loads(out[0][1]) == {"accepted": True, "reason_code": "BUNDLE_ACCEPTED", "bundle_type": "revocation", "version": 1}
    assert p.op("status")["reason_code"] == Reason.GRANT_REVOKED
    out = dev.on_management_message(json.dumps(PKI.bundle("revocation", 2, {"revoked_ids": [p.subject]})).encode())
    assert out[0][0] == CHAR_MANAGEMENT_UUID and json.loads(out[0][1])["accepted"]
    assert dev.active is None  # revoked identity loses its session immediately
    assert any(u == CHAR_SECURE_RECORD_UUID for u, _ in out[1:])  # close record sent
    assert dev.metrics.sessions_closed.get(Reason.PEER_REVOKED) == 1
    # Rollback to the older revocation list is refused.
    out = dev.on_management_message(json.dumps(PKI.bundle("revocation", 1, {})).encode())
    assert json.loads(out[0][1])["reason_code"] == Reason.BUNDLE_ROLLBACK_REJECTED


def test_revoked_peer_never_keeps_session(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path)
    subject = new_id()
    dev.state.apply_bundle(PKI.bundle("revocation", 1, {"revoked_ids": [subject]}))
    dev.on_handshake_message(hello(subject, []))
    assert dev.active is None


def test_certificate_revocation_callback(tmp_path) -> None:
    dev, proto, _ = make_device(tmp_path)
    _, user_cert = PKI.issue(new_id())
    assert dev.is_certificate_revoked(user_cert) is None
    dev.state.apply_bundle(PKI.bundle("revocation", 1, {"revoked_cert_serials": [f"{user_cert.serial_number:x}"]}))
    assert dev.is_certificate_revoked(user_cert) == Reason.PEER_CERT_REVOKED
    dev.on_handshake_message(hello(new_id(), []))
    ctx = proto.contexts[-1]
    assert ctx.is_certificate_revoked(user_cert) == Reason.PEER_CERT_REVOKED
    assert ctx.trust_anchor == PKI.ca_cert and ctx.device_id == dev.identity.device_id


def test_technician_maintenance_flow(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path, "environmental-sensor")
    t = Peer(dev, "technician", ["maintenance-mode", "configure-thresholds", "read-current"])
    r = t.op("configure-thresholds", {"temp_max_c": 30})
    assert r["reason_code"] == Reason.POLICY_MODE  # contextual attribute: only in maintenance
    assert t.op("maintenance-mode", {"enable": True})["result_data"] == {"mode": MODE_MAINTENANCE}
    r = t.op("configure-thresholds", {"temp_max_c": 30})
    assert r["decision"] == "allowed" and r["result_data"]["thresholds"]["temp_max_c"] == 30
    r = t.op("configure-thresholds", {"temp_max_c": "hot"})
    assert r["decision"] == "failed" and r["reason_code"] == Reason.INVALID_PARAMS
    assert t.op("maintenance-mode", {"enable": True})["reason_code"] == Reason.INVALID_STATE
    assert t.op("maintenance-mode", {"enable": False})["decision"] == "allowed"
    assert dev.state.resource_state["thresholds"]["temp_max_c"] == 30


def test_maintenance_blocks_operator_and_stops_equipment(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path, "equipment-controller")
    op = Peer(dev, "lab-operator", ["start", "stop", "status"])
    assert op.op("start")["result_data"]["running"] is True
    tech = Peer(dev, "technician", ["maintenance-mode", "status"])  # replaces operator session
    assert dev.metrics.sessions_closed.get("REPLACED") == 1
    assert tech.op("maintenance-mode", {"enable": True})["decision"] == "allowed"
    assert tech.op("status")["result_data"]["running"] is False
    op2 = Peer(dev, "lab-operator", ["start"])
    assert op2.op("start")["reason_code"] == Reason.POLICY_MODE


def test_auditor_read_only(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path, "storage-cabinet")
    a = Peer(dev, "auditor", ["status", "unlock", "lock"])
    assert a.op("status")["decision"] == "allowed"
    assert a.op("unlock")["reason_code"] == Reason.POLICY_DENY
    assert a.op("lock")["reason_code"] == Reason.POLICY_DENY


def test_certificate_without_roles_is_denied(tmp_path) -> None:
    # Roles are mandatory in user certificates (Authority profile): none certified -> deny.
    dev, _, _ = make_device(tmp_path, "storage-cabinet")
    p = Peer(dev, "lab-operator", ["status"], roles=[])
    assert p.op("status")["reason_code"] == Reason.ROLE_NOT_CERTIFIED


def test_no_policy_denies_everything(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path, policy=False)
    p = Peer(dev, "lab-operator", ["status"])
    assert p.op("status")["reason_code"] == Reason.NO_POLICY


def test_idle_timeout_lifetime_and_rekey(tmp_path) -> None:
    limits = SessionLimits(idle_timeout_s=60, max_lifetime_s=300, handshake_timeout_s=10)
    dev, proto, clock = make_device(tmp_path, limits=limits)
    Peer(dev, "lab-operator", ["status"])
    clock.advance(61)
    out = dev.tick()
    assert dev.active is None and out and out[0][0] == CHAR_SECURE_RECORD_UUID
    p = Peer(dev, "lab-operator", ["status"])
    for _ in range(5):
        clock.advance(55)
        assert p.op("status")["decision"] == "allowed"
    clock.advance(55)  # 330 s > max lifetime; no tick() in between
    _, out = p.send_plain(p.raw_request("status"))
    assert out == [] and dev.active is None and dev.metrics.sessions_closed["MAX_LIFETIME"] == 1
    proto.rekey_after = 2
    p = Peer(dev, "lab-operator", ["status"])
    p.op("status")
    _, out = p.send_plain(p.raw_request("status"))
    assert len(out) == 2 and dev.active is None  # response + close record, then re-handshake needed
    assert dev.metrics.sessions_closed["REKEY_REQUIRED"] == 1


def test_peer_close_and_disconnect(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["status"])
    p.seq += 1
    assert dev.on_record_message(client_record(p.seq, b"", b"C")) == []
    assert dev.active is None and dev.metrics.sessions_closed["PEER_CLOSED"] == 1
    Peer(dev, "lab-operator", ["status"])
    dev.on_disconnect()
    assert dev.active is None


def test_two_sessions_have_distinct_key_fingerprints(tmp_path) -> None:
    dev, proto, _ = make_device(tmp_path)
    Peer(dev, "lab-operator", ["status"])
    Peer(dev, "lab-operator", ["status"])
    assert proto.sessions[0].key_fingerprint != proto.sessions[1].key_fingerprint
    assert proto.sessions[0].closed  # replaced session keys wiped


def test_cabinet_auto_relock_and_failsafe_persistence(tmp_path) -> None:
    dev, _, clock = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["unlock", "status"])
    assert p.op("unlock")["decision"] == "allowed"
    assert p.op("unlock")["reason_code"] == Reason.INVALID_STATE
    clock.advance(31)
    dev.tick()
    assert dev.resource.locked is True
    assert dev.state.resource_state["locked"] is True


def test_status_snapshot_has_required_fields(tmp_path) -> None:
    from device.interface import render_status

    dev, _, _ = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["status", "unlock"])
    p.op("status")
    s = dev.status_snapshot()
    for k in ("device_id", "cert_fingerprint", "mode", "policy_version", "revocation_version", "counters", "recent_decisions"):
        assert k in s
    assert s["active_session"]["peer_id"] == p.subject
    assert s["active_session"]["allowed_actions"][p.grant["grant_id"]] == ["status", "unlock"]
    text = render_status(s)
    assert dev.identity.device_id in text and "NORMAL" in text
    assert "signature" not in json.dumps(s)


def test_public_status_is_minimal(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path)
    Peer(dev, "lab-operator", ["status"])
    st = json.loads(dev.public_status())
    assert set(st) == {"protocol_version", "device_type", "truncated_id"}
    assert len(st["truncated_id"]) == 8


@pytest.mark.parametrize("bad", [b"", b"\x00", b"{}", b'{"type":"OTHER"}'])
def test_bad_handshake_messages_fail_closed(tmp_path, bad) -> None:
    dev, _, _ = make_device(tmp_path)
    assert dev.on_handshake_message(bad) == []
    assert dev.active is None and dev.metrics.handshakes_failed == 1


def test_huge_json_integer_does_not_crash_management_or_requests(tmp_path) -> None:
    # Python >= 3.11 raises a plain ValueError (not JSONDecodeError) for > 4300-digit ints.
    dev, _, _ = make_device(tmp_path)
    out = dev.on_management_message(b'{"version": ' + b"9" * 5000 + b"}")
    ack = json.loads(out[0][1])
    assert ack["accepted"] is False and ack["reason_code"] == Reason.BUNDLE_MALFORMED
    p = Peer(dev, "lab-operator", ["status"])
    _, out = p.send_plain(b"[" + b"9" * 4000 + b"]")
    assert json.loads(device_record_body(out[0][1]))["reason_code"] == Reason.MALFORMED_REQUEST


@pytest.mark.parametrize("field", ["action", "grant_id", "request_id", "resource"])
def test_control_characters_in_request_fields_rejected(tmp_path, field) -> None:
    dev, _, _ = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["status"])
    req = json.loads(p.raw_request("status"))
    req[field] = "status\x1b[2J"  # terminal escape sequence aimed at the device UI/logs
    _, out = p.send_plain(json.dumps(req).encode())
    r = json.loads(device_record_body(out[0][1]))
    assert r["decision"] == "denied" and r["reason_code"] == Reason.MALFORMED_REQUEST


def test_protect_failure_terminates_session(tmp_path) -> None:
    dev, _, _ = make_device(tmp_path)
    p = Peer(dev, "lab-operator", ["status"])

    def boom(_body: bytes) -> bytes:
        raise RuntimeError("AEAD failure")

    dev.active.session.protect = boom
    _, out = p.send_plain(p.raw_request("status"))
    assert out == [] and dev.active is None
