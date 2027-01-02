"""Client-side mutually authenticated ECDHE handshake adapter.

Trust and authorization are deliberately injected as callbacks. The final project
must wire these to Member 1's certificate/revocation implementation and to the
device's local grant validation; a certificate is never treated as authorization.
"""
from __future__ import annotations

import asyncio
import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .constants import (
    CIPHER_SUITE, HANDSHAKE_TIMEOUT_SECONDS, MSG_CLIENT_AUTH, MSG_CLIENT_FINISHED,
    MSG_CLIENT_HELLO, MSG_DEVICE_FINISHED, MSG_DEVICE_HELLO, NONCE_SIZE,
    PROTOCOL_VERSION,
)
from .crypto import (
    b64d, b64e, canonical_json, certificate_fingerprint, certificate_public_key,
    ecdh_shared_secret, generate_ephemeral_key, load_certificate_pem,
    load_ec_public_key, load_private_key_pem, serialize_public_key, sign, verify,
)
from .key_derivation import derive_session_material, finished_verify_data
from .message_codec import decode_handshake, encode_handshake
from .secure_record import SecureRecordLayer


class HandshakeError(RuntimeError):
    def __init__(self, message: str, reason_code: str = "HANDSHAKE_FAILED"):
        super().__init__(message)
        self.reason_code = reason_code


def client_auth_signature_input(transcript_2: bytes, grant_data: dict[str, Any] | None) -> bytes:
    """Return the exact bytes signed by the client for ClientAuth.

    The grant is included in the signature input so it cannot be replaced or
    modified independently of the authenticated client handshake.
    """
    if not isinstance(transcript_2, bytes):
        raise TypeError("Transcript must be bytes.")
    if grant_data is not None and not isinstance(grant_data, dict):
        raise HandshakeError("Grant data must be a JSON object or null.", "MALFORMED_GRANT")
    return (
        transcript_2
        + b"\x00SecureLabBLE-v1 client-auth grant\x00"
        + canonical_json({"grant_data": grant_data})
    )


@dataclass
class _SessionState:
    info: Any
    record_layer: SecureRecordLayer


class SecureSessionAdapterImpl:
    """Adapter matching client.ble_client.SecureSessionAdapter.

    Args:
      certificate_pem: client X.509 certificate (PEM).
      trust_peer: callback(cert, role) -> identity string; must validate chain,
        validity, EKU/key usage, identity binding and revocation.
      device_id_from_certificate: optional stricter identity extraction callback.
      grant_validator: optional client-side preflight callback. Device MUST still
        validate the signed grant locally before authorizing any operation.
    """
    def __init__(
        self, *, certificate_pem: bytes, trust_peer: Callable[[x509.Certificate, str], str],
        device_id_from_certificate: Callable[[x509.Certificate], str] | None = None,
        certificate_chain_pem: list[bytes] | tuple[bytes, ...] | None = None,
        handshake_timeout: float = HANDSHAKE_TIMEOUT_SECONDS,
    ) -> None:
        self.certificate_pem = bytes(certificate_pem)
        self.certificate_chain_pem = tuple(bytes(item) for item in (certificate_chain_pem or ()))
        if len(self.certificate_chain_pem) > 4:
            raise ValueError("Client certificate chain is limited to four intermediates.")
        self.trust_peer = trust_peer
        self.device_id_from_certificate = device_id_from_certificate
        self.handshake_timeout = handshake_timeout
        self._sessions: dict[str, _SessionState] = {}

    async def establish_session(
        self, *, auth_session, peer_address: str,
        send_handshake: Callable[[bytes], Awaitable[None]],
        recv_handshake: Callable[[float], Awaitable[bytes]],
        grant_data: dict[str, Any] | None,
    ):
        from client.models import BleSessionInfo

        if not getattr(auth_session, "active", False):
            raise HandshakeError("Local authentication session is inactive.", "AUTH_SESSION_INACTIVE")
        if not getattr(auth_session, "totp_verified", False) and getattr(
            getattr(auth_session, "active_role", None), "value", None
        ) == "technician":
            raise HandshakeError("Technician TOTP verification is required.", "TOTP_REQUIRED")
        private_material = getattr(auth_session, "private_key_material", None)
        if not isinstance(private_material, (bytes, bytearray)):
            raise HandshakeError("Client private key is unavailable.", "CLIENT_KEY_UNAVAILABLE")
        try:
            signing_key = load_private_key_pem(private_material)
            client_cert = x509.load_pem_x509_certificate(self.certificate_pem)
            if certificate_public_key(client_cert).public_numbers() != signing_key.public_key().public_numbers():
                raise HandshakeError("Client certificate and private key do not match.", "CLIENT_KEY_MISMATCH")
            client_id = self.trust_peer(client_cert, "user-client")
            authenticated_user_id = getattr(auth_session, "user_id", None)
            if (not isinstance(authenticated_user_id, str) or
                    not secrets.compare_digest(client_id.lower(), authenticated_user_id.lower())):
                raise HandshakeError(
                    "Local authenticated user does not match the client certificate identity.",
                    "CLIENT_IDENTITY_MISMATCH",
                )
            ephemeral = generate_ephemeral_key()
            client_nonce = secrets.token_bytes(NONCE_SIZE)
            hello = {
                "type": MSG_CLIENT_HELLO, "version": PROTOCOL_VERSION,
                "versions": [PROTOCOL_VERSION], "suite": CIPHER_SUITE,
                "client_nonce": b64e(client_nonce),
                "client_ephemeral": serialize_public_key(ephemeral.public_key()),
                "client_certificate": b64e(self.certificate_pem),
                "client_certificate_chain": [b64e(item) for item in self.certificate_chain_pem],
                "client_id": client_id,
            }
            hello_raw = encode_handshake(hello)
            await asyncio.wait_for(send_handshake(hello_raw), timeout=self.handshake_timeout)
            device_raw = await asyncio.wait_for(
                recv_handshake(self.handshake_timeout), timeout=self.handshake_timeout + 0.5
            )
            device_hello = decode_handshake(device_raw)
            required = {
                "type": MSG_DEVICE_HELLO, "version": PROTOCOL_VERSION,
                "suite": CIPHER_SUITE,
            }
            for field, expected in required.items():
                if device_hello.get(field) != expected:
                    raise HandshakeError(f"Device selected unsupported {field}.", "NEGOTIATION_FAILED")
            device_nonce = b64d(device_hello["device_nonce"], max_bytes=NONCE_SIZE)
            if len(device_nonce) != NONCE_SIZE:
                raise HandshakeError("Invalid device nonce.", "MALFORMED_HANDSHAKE")
            device_cert = load_certificate_pem(device_hello["device_certificate"])
            device_id = self.trust_peer(device_cert, "device")
            if self.device_id_from_certificate and device_id != self.device_id_from_certificate(device_cert):
                raise HandshakeError("Device identity mismatch.", "PEER_IDENTITY_MISMATCH")
            device_ephemeral = load_ec_public_key(device_hello["device_ephemeral"])
            session_id = b64d(device_hello["session_id"], max_bytes=16)
            if len(session_id) != 16:
                raise HandshakeError("Invalid session identifier.", "MALFORMED_HANDSHAKE")
            unsigned_device = dict(device_hello)
            device_signature = unsigned_device.pop("signature", None)
            if not device_signature:
                raise HandshakeError("Device handshake signature missing.", "SIGNATURE_MISSING")
            transcript_1 = hello_raw + encode_handshake(unsigned_device)
            verify(certificate_public_key(device_cert), device_signature, transcript_1)
            transcript_2 = transcript_1 + canonical_json({"device_signature": device_signature})
            if grant_data is not None and not isinstance(grant_data, dict):
                raise HandshakeError("Grant data must be a JSON object or null.", "MALFORMED_GRANT")
            auth_signature = sign(
                signing_key, client_auth_signature_input(transcript_2, grant_data)
            )
            client_auth = {
                "type": MSG_CLIENT_AUTH, "client_signature": auth_signature,
                "grant_data": grant_data,
            }
            client_auth_raw = encode_handshake(client_auth)
            await asyncio.wait_for(send_handshake(client_auth_raw), timeout=self.handshake_timeout)
            transcript_3 = transcript_2 + client_auth_raw
            shared = ecdh_shared_secret(ephemeral, device_ephemeral)
            transcript_hash = hashlib.sha256(transcript_3).digest()
            keys = derive_session_material(
                shared, client_id=client_id, device_id=device_id,
                client_nonce=client_nonce, device_nonce=device_nonce,
                transcript_hash=transcript_hash,
            )
            finished_raw = await asyncio.wait_for(
                recv_handshake(self.handshake_timeout), timeout=self.handshake_timeout + 0.5
            )
            finished = decode_handshake(finished_raw)
            if finished.get("type") != MSG_DEVICE_FINISHED:
                raise HandshakeError("Expected device key confirmation.", "KEY_CONFIRMATION_FAILED")
            expected = finished_verify_data(keys["exporter"], "device", transcript_hash)
            if not secrets.compare_digest(str(finished.get("verify_data", "")), expected):
                raise HandshakeError("Device key confirmation failed.", "KEY_CONFIRMATION_FAILED")
            client_verify = finished_verify_data(keys["exporter"], "client", transcript_hash)
            await asyncio.wait_for(send_handshake(encode_handshake({
                "type": MSG_CLIENT_FINISHED, "verify_data": client_verify,
            })), timeout=self.handshake_timeout)
            info = BleSessionInfo(
                state="established", session_id=session_id.hex(), peer_device_id=device_id,
                peer_address=peer_address, cipher_suite=CIPHER_SUITE,
                protocol_version=PROTOCOL_VERSION,
                key_fingerprint=hashlib.sha256(keys["client_to_device"] + keys["device_to_client"]).hexdigest()[:16],
                established_at=datetime.now(timezone.utc).isoformat(),
            )
            layer = SecureRecordLayer(
                session_id=session_id, send_key=keys["client_to_device"],
                receive_key=keys["device_to_client"],
            )
            self._sessions[info.session_id] = _SessionState(info, layer)
            return info
        except HandshakeError:
            raise
        except asyncio.TimeoutError as exc:
            raise HandshakeError("Handshake timed out.", "HANDSHAKE_TIMEOUT") from exc
        except Exception as exc:
            raise HandshakeError(f"Handshake failed: {exc}") from exc

    def _state(self, session):
        sid = getattr(session, "session_id", None)
        state = self._sessions.get(sid)
        if state is None or session.state != "established":
            raise HandshakeError("Unknown or inactive secure session.", "SESSION_NOT_FOUND")
        return state

    def _invalidate_session(self, session, state: _SessionState) -> None:
        state.record_layer.close()
        self._sessions.pop(session.session_id, None)
        session.state = "closed"

    def protect_record(self, session, plaintext: bytes) -> bytes:
        state = self._state(session)
        try:
            return state.record_layer.protect(plaintext)
        except Exception:
            self._invalidate_session(session, state)
            raise

    def unprotect_record(self, session, record: bytes) -> bytes:
        state = self._state(session)
        try:
            plaintext = state.record_layer.unprotect(record)
        except Exception:
            self._invalidate_session(session, state)
            raise
        # An authenticated peer-close record invalidates the session immediately.
        if len(record) >= 2 and record[1] == 2:
            self._invalidate_session(session, state)
            raise HandshakeError("Peer closed the secure session.", "SESSION_CLOSED_BY_PEER")
        return plaintext

    async def close_session(self, session, send_record) -> None:
        state = self._sessions.get(getattr(session, "session_id", None))
        if state is None:
            session.state = "closed"
            return
        try:
            close_record = state.record_layer.protect(b"", message_type=2)
            await send_record(close_record)
        finally:
            state.record_layer.close()
            self._sessions.pop(session.session_id, None)
            session.state = "closed"


# ---------------------------------------------------------------------------
# Device-side protocol adapter (Member 2's device/session_interface.py)
# ---------------------------------------------------------------------------

def _device_error(message: str, reason_code: str = "HANDSHAKE_FAILED"):
    # Import lazily to avoid coupling the client-only module path to device startup.
    from device.session_interface import HandshakeError as DeviceHandshakeError
    return DeviceHandshakeError(message, reason_code)


def _extract_subject_id(cert: x509.Certificate) -> str:
    """Extract the single 128-bit identity defined by authority.pki.

    SecureLabBLE certificates bind the identity in CN and SAN URI/DNS values.
    All valid identity-bearing values must resolve to the same identifier.
    """
    import re

    values = [
        str(attribute.value).lower()
        for attribute in cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    ]
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        values.extend(
            value.lower()
            for value in san.get_values_for_type(x509.UniformResourceIdentifier)
        )
        values.extend(
            value.lower() for value in san.get_values_for_type(x509.DNSName)
        )
    except x509.ExtensionNotFound:
        pass

    identities = {
        value.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        for value in values
        if re.fullmatch(r"[0-9a-f]{32}", value.rsplit("/", 1)[-1].rsplit(":", 1)[-1])
    }
    if len(identities) != 1:
        raise _device_error(
            "Client certificate must contain exactly one consistent 128-bit identity.",
            "PEER_IDENTITY_INVALID",
        )
    return next(iter(identities))


def _extract_roles(cert: x509.Certificate) -> tuple[str, ...]:
    """Extract and strictly validate the Authority's OU=role:<role> attributes."""
    from device.constants import KNOWN_ROLES

    ous = cert.subject.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATIONAL_UNIT_NAME)
    roles = [str(attribute.value)[5:] for attribute in ous if str(attribute.value).startswith("role:")]
    if len(roles) != len(ous) or not roles or any(role not in KNOWN_ROLES for role in roles):
        raise _device_error(
            "Client certificate has missing, malformed or unrecognized role attributes.",
            "CERT_PROFILE_INVALID",
        )
    return tuple(dict.fromkeys(roles))


def _verify_client_chain(
    cert_chain: list[x509.Certificate],
    trust_anchor: x509.Certificate,
) -> None:
    """Validate the client chain against the exact Authority-issued X.509 profile."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from datetime import datetime, timezone

    if not cert_chain:
        raise _device_error("Client certificate chain is empty.", "CERTIFICATE_INVALID")

    now = datetime.now(timezone.utc)
    root = trust_anchor
    try:
        root_bc = root.extensions.get_extension_for_class(x509.BasicConstraints).value
        root_ku = root.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise _device_error(
            "Trust anchor lacks required CA constraints or key usage.", "CERTIFICATE_INVALID"
        ) from exc
    root_pub = root.public_key()
    if (
        not root_bc.ca
        or not root_ku.key_cert_sign
        or root.subject != root.issuer
        or not isinstance(root_pub, _ec.EllipticCurvePublicKey)
        or not isinstance(root_pub.curve, _ec.SECP256R1)
    ):
        raise _device_error("Configured trust anchor is not a valid P-256 root CA.", "CERTIFICATE_INVALID")
    if not (root.not_valid_before_utc <= now <= root.not_valid_after_utc):
        raise _device_error("Trust anchor is outside its validity period.", "CERTIFICATE_EXPIRED")
    try:
        root_pub.verify(root.signature, root.tbs_certificate_bytes, _ec.ECDSA(root.signature_hash_algorithm))
    except InvalidSignature as exc:
        raise _device_error("Trust anchor self-signature is invalid.", "CERTIFICATE_INVALID") from exc

    # The current Authority profile issues leaves directly from a path-length-zero root.
    # Keep chain support explicit, but reject a path that violates that root constraint.
    if root_bc.path_length is not None and len(cert_chain) - 1 > root_bc.path_length:
        raise _device_error("Client certificate chain exceeds root path-length constraint.", "CERT_CHAIN_INVALID")

    for index, cert in enumerate(cert_chain):
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise _device_error("Client certificate is outside its validity period.", "CERTIFICATE_EXPIRED")
        pub = cert.public_key()
        if not isinstance(pub, _ec.EllipticCurvePublicKey) or not isinstance(pub.curve, _ec.SECP256R1):
            raise _device_error("Client certificate must use ECDSA P-256.", "INVALID_KEY_TYPE")
        issuer = cert_chain[index + 1] if index + 1 < len(cert_chain) else root
        if cert.issuer != issuer.subject:
            raise _device_error("Client certificate issuer mismatch.", "CERT_CHAIN_INVALID")
        issuer_pub = issuer.public_key()
        if not isinstance(issuer_pub, _ec.EllipticCurvePublicKey) or not isinstance(issuer_pub.curve, _ec.SECP256R1):
            raise _device_error("Unsupported certificate issuer key.", "CERT_CHAIN_INVALID")
        try:
            issuer_pub.verify(
                cert.signature, cert.tbs_certificate_bytes, _ec.ECDSA(cert.signature_hash_algorithm)
            )
        except InvalidSignature as exc:
            raise _device_error("Client certificate signature is invalid.", "CERT_CHAIN_INVALID") from exc

        if index < len(cert_chain) - 1:
            try:
                bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
                ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            except x509.ExtensionNotFound as exc:
                raise _device_error("Intermediate certificate lacks CA constraints or key usage.", "CERT_CHAIN_INVALID") from exc
            if not bc.ca or not ku.key_cert_sign:
                raise _device_error("Intermediate certificate is not authorized to issue certificates.", "CERT_CHAIN_INVALID")

    leaf = cert_chain[0]
    try:
        bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise _device_error("Client certificate lacks a required X.509 extension.", "CERT_PROFILE_INVALID") from exc
    if bc.ca or not ku.digital_signature:
        raise _device_error("Client certificate has invalid CA constraints or key usage.", "CERT_PROFILE_INVALID")
    if set(eku) != {ExtendedKeyUsageOID.CLIENT_AUTH}:
        raise _device_error("Client certificate must have exactly the clientAuth EKU.", "CERT_PROFILE_INVALID")

    # These checks mirror authority.pki.validate_certificate(profile='user-client').
    _extract_subject_id(leaf)
    _extract_roles(leaf)


class _DeviceSecureSession:
    def __init__(self, *, session_id: bytes, peer, grants: list[dict[str, Any]],
                 send_key: bytes, receive_key: bytes, key_fingerprint: str):
        from .secure_record import SecureRecordLayer
        self.session_id = session_id.hex()
        self.peer = peer
        self.cipher_suite = CIPHER_SUITE
        self.protocol_version = PROTOCOL_VERSION
        self.key_fingerprint = key_fingerprint
        self.presented_grants = grants
        self._layer = SecureRecordLayer(
            session_id=session_id, send_key=send_key, receive_key=receive_key
        )
        self._send_count = 0
        self._receive_count = 0
        self._closed = False

    def protect(self, plaintext: bytes) -> bytes:
        if self._closed:
            raise _device_error("Secure session is closed.", "SESSION_CLOSED")
        record = self._layer.protect(plaintext)
        self._send_count += 1
        return record

    def unprotect(self, record: bytes) -> bytes:
        if self._closed:
            raise _device_error("Secure session is closed.", "SESSION_CLOSED")
        is_close = len(record) >= 2 and record[1] == 2
        from .secure_record import RecordError as CommonRecordError
        try:
            plaintext = self._layer.unprotect(record)
        except CommonRecordError as exc:
            reason = "REPLAY_DETECTED" if "sequence" in str(exc).lower() or "replay" in str(exc).lower() else "INTEGRITY_FAILURE"
            from device.session_interface import RecordError as DeviceRecordError
            raise DeviceRecordError(str(exc), reason) from exc
        self._receive_count += 1
        if is_close:
            self._closed = True
            from device.session_interface import SessionClosedByPeer
            raise SessionClosedByPeer()
        return plaintext

    def needs_rekey(self) -> bool:
        from .constants import MAX_RECORDS_PER_KEY
        return max(self._send_count, self._receive_count) >= MAX_RECORDS_PER_KEY - 1

    def counters(self) -> dict[str, int]:
        return {"send_seq": self._send_count, "recv_seq": self._receive_count}

    def close(self) -> bytes | None:
        if self._closed:
            return None
        try:
            record = self._layer.protect(b"", message_type=2)
        except Exception:
            record = None
        self._layer.close()
        self._closed = True
        return record


class _DeviceServerHandshake:
    def __init__(self, ctx):
        self.ctx = ctx
        self.stage = "client_hello"
        self.transcript_1 = b""
        self.transcript_2 = b""
        self.client_hello = None
        self.client_cert = None
        self.client_identity = None
        self.client_ephemeral = None
        self.client_nonce = None
        self.device_ephemeral = None
        self.device_nonce = None
        self.session_id = None
        self.grant_data = None
        self.keys = None
        self.transcript_hash = None

    def receive(self, message: bytes):
        from device.session_interface import HandshakeError as DeviceHandshakeError
        from device.session_interface import HandshakeResult, PeerIdentity
        from .message_codec import decode_handshake, encode_handshake
        from .crypto import b64d, b64e, certificate_fingerprint, certificate_public_key
        from .key_derivation import derive_session_material, finished_verify_data
        import hashlib

        try:
            msg = decode_handshake(message)
            if self.stage == "client_hello":
                if msg.get("type") != MSG_CLIENT_HELLO:
                    raise _device_error("Expected ClientHello.", "UNEXPECTED_MESSAGE")
                if msg.get("version") != PROTOCOL_VERSION or msg.get("suite") != CIPHER_SUITE:
                    raise _device_error("Unsupported protocol version or cipher suite.",
                                        "NEGOTIATION_FAILED")
                versions = msg.get("versions")
                if not isinstance(versions, list) or PROTOCOL_VERSION not in versions:
                    raise _device_error("No mutually supported protocol version.",
                                        "NEGOTIATION_FAILED")
                client_cert = load_certificate_pem(msg.get("client_certificate", ""))
                # Client certificate chain is optional for now; direct-root issuance is supported.
                chain_raw = msg.get("client_certificate_chain", [])
                if not isinstance(chain_raw, list) or len(chain_raw) > 4:
                    raise _device_error("Malformed client certificate chain.", "CERT_CHAIN_INVALID")
                chain = [client_cert]
                for item in chain_raw:
                    chain.append(load_certificate_pem(item))
                _verify_client_chain(chain, self.ctx.trust_anchor)
                for cert in chain:
                    revoked = self.ctx.is_certificate_revoked(cert)
                    if revoked:
                        raise _device_error("Client certificate is revoked.", str(revoked))
                client_id = _extract_subject_id(client_cert)
                if msg.get("client_id") != client_id:
                    raise _device_error("Client identity does not match certificate.",
                                        "PEER_IDENTITY_MISMATCH")
                roles = _extract_roles(client_cert)
                self.client_identity = PeerIdentity(
                    subject_id=client_id,
                    cert_fingerprint=certificate_fingerprint(client_cert),
                    cert_serial=f"{client_cert.serial_number:x}",
                    roles=roles,
                    profile="user-client",
                    display_name=client_cert.subject.rfc4514_string(),
                )
                self.client_cert = client_cert
                self.client_ephemeral = load_ec_public_key(msg.get("client_ephemeral", ""))
                self.client_nonce = b64d(msg.get("client_nonce", ""), max_bytes=NONCE_SIZE)
                if len(self.client_nonce) != NONCE_SIZE:
                    raise _device_error("Invalid client nonce.", "MALFORMED_HANDSHAKE")
                self.client_hello = msg
                self.transcript_1 = message
                self.device_ephemeral = generate_ephemeral_key()
                self.device_nonce = secrets.token_bytes(NONCE_SIZE)
                self.session_id = secrets.token_bytes(16)
                device_cert = self.ctx.certificate_chain[0]
                from cryptography.hazmat.primitives import serialization
                device_cert_pem = device_cert.public_bytes(serialization.Encoding.PEM)
                unsigned_device_hello = {
                    "type": MSG_DEVICE_HELLO,
                    "version": PROTOCOL_VERSION,
                    "suite": CIPHER_SUITE,
                    "device_nonce": b64e(self.device_nonce),
                    "device_ephemeral": serialize_public_key(self.device_ephemeral.public_key()),
                    "device_certificate": b64e(device_cert_pem),
                    "session_id": b64e(self.session_id),
                }
                self.transcript_1 += encode_handshake(unsigned_device_hello)
                device_signature = sign(self.ctx.private_key, self.transcript_1)
                outgoing = encode_handshake({**unsigned_device_hello, "signature": device_signature})
                self.transcript_2 = self.transcript_1 + canonical_json({"device_signature": device_signature})
                self.stage = "client_auth"
                return HandshakeResult(outgoing=[outgoing])

            if self.stage == "client_auth":
                if msg.get("type") != MSG_CLIENT_AUTH:
                    raise _device_error("Expected ClientAuth.", "UNEXPECTED_MESSAGE")
                grant = msg.get("grant_data")
                if grant is not None and not isinstance(grant, dict):
                    raise _device_error("Grant data must be an object or null.", "MALFORMED_GRANT")
                try:
                    verify(
                        certificate_public_key(self.client_cert),
                        msg.get("client_signature", ""),
                        client_auth_signature_input(self.transcript_2, grant),
                    )
                except Exception as exc:
                    raise _device_error("Client handshake signature is invalid.",
                                        "CLIENT_SIGNATURE_INVALID") from exc
                self.grant_data = grant
                self.transcript_3 = self.transcript_2 + message
                self.transcript_hash = hashlib.sha256(self.transcript_3).digest()
                shared = ecdh_shared_secret(self.device_ephemeral, self.client_ephemeral)
                self.keys = derive_session_material(
                    shared,
                    client_id=self.client_identity.subject_id,
                    device_id=self.ctx.device_id,
                    client_nonce=self.client_nonce,
                    device_nonce=self.device_nonce,
                    transcript_hash=self.transcript_hash,
                )
                device_verify = finished_verify_data(
                    self.keys["exporter"], "device", self.transcript_hash
                )
                self.stage = "client_finished"
                return HandshakeResult(outgoing=[encode_handshake({
                    "type": MSG_DEVICE_FINISHED, "verify_data": device_verify,
                })])

            if self.stage == "client_finished":
                if msg.get("type") != MSG_CLIENT_FINISHED:
                    raise _device_error("Expected ClientFinished.", "UNEXPECTED_MESSAGE")
                expected = finished_verify_data(
                    self.keys["exporter"], "client", self.transcript_hash
                )
                if not secrets.compare_digest(str(msg.get("verify_data", "")), expected):
                    raise _device_error("Client key confirmation failed.", "KEY_CONFIRMATION_FAILED")
                session = _DeviceSecureSession(
                    session_id=self.session_id,
                    peer=self.client_identity,
                    grants=[self.grant_data] if self.grant_data is not None else [],
                    send_key=self.keys["device_to_client"],
                    receive_key=self.keys["client_to_device"],
                    key_fingerprint=hashlib.sha256(
                        self.keys["client_to_device"] + self.keys["device_to_client"]
                    ).hexdigest()[:16],
                )
                self.stage = "established"
                # Drop references to ephemeral private key and derived key material.
                self.device_ephemeral = None
                self.keys = None
                return HandshakeResult(session=session)

            raise _device_error("Handshake is already complete.", "UNEXPECTED_MESSAGE")
        except DeviceHandshakeError:
            raise
        except Exception as exc:
            # Keep malformed/untrusted handshake input fail-closed and expose a stable reason.
            raise _device_error("Handshake message rejected.", "HANDSHAKE_FAILED") from exc


class DeviceSessionProtocolImpl:
    """Factory product implementing Member 2's sans-IO DeviceSessionProtocol."""
    def new_handshake(self, ctx):
        return _DeviceServerHandshake(ctx)


def create_device_protocol():
    """Factory loaded by device.main from 'common.handshake:create_device_protocol'."""
    return DeviceSessionProtocolImpl()
