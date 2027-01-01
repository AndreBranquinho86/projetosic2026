"""Test-only helpers for the Protected Device: throw-away PKI, signers and a FAKE session.

NOTHING here is secure. The fake session protocol exists only to isolate device logic
(authorization, replay handling, lifecycle, BLE framing) from cryptographic handshake
details. The real Member 4 handshake is tested separately in
`test_member4_device_protocol.py`. It must never be used outside tests.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
import struct
from typing import Any, Awaitable, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from device.session_interface import (
    HandshakeContext,
    HandshakeError,
    HandshakeResult,
    PeerIdentity,
    RecordError,
    SessionClosedByPeer,
)
from device.signed_objects import canonical_json_bytes

UTC = timezone.utc


def now_utc() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def new_id() -> str:
    return secrets.token_hex(16)


# ----------------------------------------------------------------------------- PKI


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(
    subject_cn: str,
    key: ec.EllipticCurvePrivateKey,
    issuer_cert: x509.Certificate | None,
    issuer_key: ec.EllipticCurvePrivateKey,
    *,
    ca: bool = False,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    roles: tuple[str, ...] = (),
) -> x509.Certificate:
    nb = not_before or now_utc() - timedelta(days=1)
    na = not_after or now_utc() + timedelta(days=30)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(list(_name(subject_cn)) + [
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"role:{r}") for r in roles
        ]))
        .issuer_name(issuer_cert.subject if issuer_cert else _name(subject_cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(issuer_key, hashes.SHA256())


@dataclass
class ThrowawayPKI:
    ca_key: ec.EllipticCurvePrivateKey
    ca_cert: x509.Certificate
    authority_key: ec.EllipticCurvePrivateKey
    authority_cert: x509.Certificate

    @classmethod
    def create(cls) -> "ThrowawayPKI":
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_cert = make_cert("SecureLabBLE Test Root CA", ca_key, None, ca_key, ca=True)
        auth_key = ec.generate_private_key(ec.SECP256R1())
        auth_cert = make_cert("policy-authority", auth_key, ca_cert, ca_key)
        return cls(ca_key, ca_cert, auth_key, auth_cert)

    def issue(self, cn: str, **kw: Any) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
        key = ec.generate_private_key(ec.SECP256R1())
        return key, make_cert(cn, key, self.ca_cert, self.ca_key, **kw)

    # -- signing ---------------------------------------------------------------

    def sign_obj(self, unsigned: dict[str, Any], key: ec.EllipticCurvePrivateKey | None = None) -> str:
        k = key or self.authority_key
        return base64.b64encode(k.sign(canonical_json_bytes(unsigned), ec.ECDSA(hashes.SHA256()))).decode()

    def bundle(
        self,
        bundle_type: str,
        version: int,
        payload: dict[str, Any],
        *,
        issued_at: datetime | None = None,
        expires_at: datetime | None = None,
        key: ec.EllipticCurvePrivateKey | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "bundle_type": bundle_type,
            "version": version,
            "issued_at": iso(issued_at or now_utc()),
            "issuer_id": "policy-authority",
            "payload": payload,
        }
        if expires_at is not None:
            body["expires_at"] = iso(expires_at)
        body["signature"] = self.sign_obj(body, key)
        return body

    def grant(
        self,
        subject_id: str,
        role: str,
        actions: list[str],
        *,
        device_types: list[str] | None = None,
        device_ids: list[str] | None = None,
        policy_version: int = 1,
        not_before: datetime | None = None,
        not_after: datetime | None = None,
        context: dict[str, Any] | None = None,
        grant_id: str | None = None,
        key: ec.EllipticCurvePrivateKey | None = None,
    ) -> dict[str, Any]:
        g: dict[str, Any] = {
            "grant_format": 1,
            "grant_id": grant_id or new_id(),
            "subject_id": subject_id,
            "issuer_id": "policy-authority",
            "role": role,
            "device_types": device_types or [],
            "device_ids": device_ids or [],
            "actions": actions,
            "not_before": iso(not_before or now_utc() - timedelta(minutes=5)),
            "not_after": iso(not_after or now_utc() + timedelta(hours=8)),
            "policy_version": policy_version,
        }
        if context is not None:
            g["context"] = context
        g["signature"] = self.sign_obj(g, key)
        return g


def default_policy_payload() -> dict[str, Any]:
    """Reference role matrix used by the tests (mirrors config/policies.example.json)."""
    return {
        "min_grant_policy_version": 1,
        "rules": [
            {"role": "lab-operator", "device_types": ["storage-cabinet"], "actions": ["status", "unlock", "lock"], "modes": ["normal"]},
            {"role": "lab-operator", "device_types": ["environmental-sensor"], "actions": ["read-current", "read-history"], "modes": ["normal", "maintenance"]},
            {"role": "lab-operator", "device_types": ["equipment-controller"], "actions": ["status", "start", "stop"], "modes": ["normal"]},
            {"role": "technician", "device_types": ["*"], "actions": ["maintenance-mode"], "modes": ["normal", "maintenance"]},
            {"role": "technician", "device_types": ["environmental-sensor"], "actions": ["read-current", "read-history"], "modes": ["normal", "maintenance"]},
            {"role": "technician", "device_types": ["environmental-sensor"], "actions": ["configure-thresholds"], "modes": ["maintenance"]},
            {"role": "technician", "device_types": ["storage-cabinet"], "actions": ["status", "lock"], "modes": ["normal", "maintenance"]},
            {"role": "technician", "device_types": ["equipment-controller"], "actions": ["status", "stop"], "modes": ["normal", "maintenance"]},
            {"role": "auditor", "device_types": ["storage-cabinet", "equipment-controller"], "actions": ["status"], "modes": ["normal", "maintenance"]},
            {"role": "auditor", "device_types": ["environmental-sensor"], "actions": ["read-current", "read-history"], "modes": ["normal", "maintenance"]},
        ],
    }


# ----------------------------------------------------------------------------- FAKE session


def _tag(seq: int, direction: bytes, body: bytes) -> bytes:
    return hashlib.sha256(direction + struct.pack("!Q", seq) + body).digest()[:8]


@dataclass
class FakeSession:
    """INSECURE stand-in for the Member 4 session (sequence numbers + checksum only)."""

    session_id: str
    peer: PeerIdentity
    presented_grants: list[dict[str, Any]]
    cipher_suite: str = "FAKE-TEST-ONLY"
    protocol_version: str = "1.0"
    key_fingerprint: str = field(default_factory=lambda: secrets.token_hex(8))
    rekey_after: int = 1_000_000
    send_seq: int = 0
    recv_seq: int = 0
    closed: bool = False

    def unprotect(self, record: bytes) -> bytes:
        if len(record) < 17:
            raise RecordError("short record", "MALFORMED_RECORD")
        kind, seq, tag, body = record[:1], struct.unpack("!Q", record[1:9])[0], record[9:17], record[17:]
        if _tag(seq, b"C2D" + kind, body) != tag:
            raise RecordError("bad tag", "INTEGRITY_FAILURE")
        if seq <= self.recv_seq:
            raise RecordError("replay", "REPLAY_DETECTED")
        self.recv_seq = seq
        if kind == b"C":
            raise SessionClosedByPeer()
        return body

    def protect(self, plaintext: bytes) -> bytes:
        self.send_seq += 1
        return b"D" + struct.pack("!Q", self.send_seq) + _tag(self.send_seq, b"D2CD", plaintext) + plaintext

    def needs_rekey(self) -> bool:
        return self.send_seq >= self.rekey_after

    def counters(self) -> dict[str, int]:
        return {"send_seq": self.send_seq, "recv_seq": self.recv_seq}

    def close(self) -> bytes | None:
        self.closed = True
        self.send_seq += 1
        return b"X" + struct.pack("!Q", self.send_seq) + _tag(self.send_seq, b"D2CX", b"")


class FakeServerHandshake:
    def __init__(self, ctx: HandshakeContext, protocol: "FakeDeviceProtocol") -> None:
        self.ctx = ctx
        self.protocol = protocol

    def receive(self, message: bytes) -> HandshakeResult:
        try:
            hello = json.loads(message.decode())
        except Exception as exc:  # noqa: BLE001
            raise HandshakeError("bad hello") from exc
        if hello.get("type") != "FAKE_HELLO":
            raise HandshakeError("unexpected message")
        peer = PeerIdentity(
            subject_id=hello["subject_id"],
            cert_fingerprint=hello.get("fingerprint", "00" * 32),
            cert_serial=hello.get("serial", "1"),
            roles=tuple(hello.get("roles", [])),
        )
        session = FakeSession(
            session_id=secrets.token_hex(8),
            peer=peer,
            presented_grants=list(hello.get("grants", [])),
            rekey_after=self.protocol.rekey_after,
        )
        self.protocol.sessions.append(session)
        reply = json.dumps({"type": "FAKE_ACCEPT", "session_id": session.session_id,
                            "key_fp": session.key_fingerprint}).encode()
        return HandshakeResult(outgoing=[reply], session=session)


class FakeDeviceProtocol:
    def __init__(self, *, rekey_after: int = 1_000_000) -> None:
        self.sessions: list[FakeSession] = []
        self.contexts: list[HandshakeContext] = []
        self.rekey_after = rekey_after

    def new_handshake(self, ctx: HandshakeContext) -> FakeServerHandshake:
        self.contexts.append(ctx)
        return FakeServerHandshake(ctx, self)


def client_record(seq: int, body: bytes, kind: bytes = b"D") -> bytes:
    """Build a client->device fake record (kind D=data, C=close)."""
    return kind + struct.pack("!Q", seq) + _tag(seq, b"C2D" + kind, body) + body


def device_record_body(record: bytes) -> bytes:
    assert record[:1] == b"D", record[:1]
    return record[17:]


def hello(subject_id: str, grants: list[dict[str, Any]], roles: list[str] | None = None,
          fingerprint: str | None = None, serial: str | None = None) -> bytes:
    return json.dumps({
        "type": "FAKE_HELLO", "subject_id": subject_id, "grants": grants, "roles": roles or [],
        "fingerprint": fingerprint or secrets.token_hex(32), "serial": serial or secrets.token_hex(8),
    }).encode()


class FakeClientAdapter:
    """Client-side counterpart implementing client.ble_client.SecureSessionAdapter (FAKE)."""

    def __init__(self, subject_id: str, roles: list[str] | None = None, serial: str | None = None) -> None:
        self.subject_id = subject_id
        self.roles = roles or []
        self.serial = serial or secrets.token_hex(8)
        self.send_seq = 0
        self.recv_seq = 0

    async def establish_session(self, *, auth_session: Any, peer_address: str,
                                send_handshake: Callable[[bytes], Awaitable[None]],
                                recv_handshake: Callable[[float], Awaitable[bytes]],
                                grant_data: dict[str, Any] | None) -> Any:
        from client.models import BleSessionInfo

        grants = [grant_data] if grant_data else []
        await send_handshake(hello(self.subject_id, grants, self.roles, serial=self.serial))
        reply = json.loads((await recv_handshake(2.0)).decode())
        assert reply["type"] == "FAKE_ACCEPT"
        self.send_seq = self.recv_seq = 0
        return BleSessionInfo(state="established", session_id=reply["session_id"], peer_address=peer_address,
                              cipher_suite="FAKE-TEST-ONLY", protocol_version="1.0", key_fingerprint=reply["key_fp"])

    def protect_record(self, session: Any, plaintext: bytes) -> bytes:
        self.send_seq += 1
        return client_record(self.send_seq, plaintext)

    def unprotect_record(self, session: Any, record: bytes) -> bytes:
        seq = struct.unpack("!Q", record[1:9])[0]
        if _tag(seq, b"D2C" + record[:1], record[17:]) != record[9:17] or seq <= self.recv_seq:
            raise ValueError("bad record")
        self.recv_seq = seq
        return record[17:]

    async def close_session(self, session: Any, send_record: Callable[[bytes], Awaitable[None]]) -> None:
        self.send_seq += 1
        await send_record(client_record(self.send_seq, b"", b"C"))
