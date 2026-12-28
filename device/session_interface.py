"""Device-side contract for the Secure Application Session protocol (§10)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec


class HandshakeError(Exception):
    """Handshake failed; the device discards the handshake state (fail-closed)."""

    def __init__(self, message: str, reason_code: str = "HANDSHAKE_FAILED", alert: bytes | None = None) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        # Optional unauthenticated alert to send back on the Handshake characteristic.
        self.alert = alert


class RecordError(Exception):
    """A protected record was rejected (integrity failure, replay, bad framing...)."""

    def __init__(self, message: str, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class SessionClosedByPeer(Exception):
    """The peer sent an authenticated session-termination record."""


@dataclass(frozen=True)
class PeerIdentity:
    """Identity extracted from the *verified* peer certificate."""

    subject_id: str  # stable 128-bit identifier (lowercase hex)
    cert_fingerprint: str  # SHA-256 hex of the DER certificate
    cert_serial: str  # hex serial number
    roles: tuple[str, ...] = ()  # roles certified in the certificate (if the profile has them)
    profile: str = "user-client"
    display_name: str | None = None


@dataclass
class HandshakeContext:
    """Everything the server-side handshake needs from the device."""

    device_id: str
    device_type: str
    certificate_chain: list[x509.Certificate]  # device cert first
    private_key: ec.EllipticCurvePrivateKey
    trust_anchor: x509.Certificate  # Authority root CA
    is_certificate_revoked: Callable[[x509.Certificate], str | None]  # returns reason or None
    extra: dict[str, Any] = field(default_factory=dict)


class SecureSession(Protocol):
    session_id: str
    peer: PeerIdentity
    cipher_suite: str
    protocol_version: str
    key_fingerprint: str  # non-secret fingerprint of the derived keys, for the demo (§23.5)
    presented_grants: list[dict[str, Any]]

    def unprotect(self, record: bytes) -> bytes: ...
    def protect(self, plaintext: bytes) -> bytes: ...
    def needs_rekey(self) -> bool: ...
    def counters(self) -> dict[str, int]: ...  # e.g. {"send_seq": n, "recv_seq": m}
    def close(self) -> bytes | None: ...  # returns termination record (if any) and wipes keys


@dataclass
class HandshakeResult:
    outgoing: list[bytes] = field(default_factory=list)  # messages for the Handshake characteristic
    session: SecureSession | None = None  # set once keys are confirmed


class ServerHandshake(Protocol):
    def receive(self, message: bytes) -> HandshakeResult: ...


class DeviceSessionProtocol(Protocol):
    def new_handshake(self, ctx: HandshakeContext) -> ServerHandshake: ...
