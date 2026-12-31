"""Unit tests for Member 4's cryptographic protocol primitives."""
import os
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common.key_derivation import derive_session_material, finished_verify_data
from common.replay_protection import ReplayWindow, ReplayError
from common.secure_record import SecureRecordLayer, RecordError
from common.message_codec import encode_handshake, decode_handshake, MessageCodecError
from common.handshake import client_auth_signature_input, HandshakeError
from common.crypto import sign, verify
from cryptography.hazmat.primitives.asymmetric import ec


def layers():
    sid = os.urandom(16)
    c2d, d2c = os.urandom(16), os.urandom(16)
    client = SecureRecordLayer(session_id=sid, send_key=c2d, receive_key=d2c)
    device = SecureRecordLayer(session_id=sid, send_key=d2c, receive_key=c2d)
    return client, device


def test_record_roundtrip_and_sequence():
    client, device = layers()
    record = client.protect(b'{"action":"status"}')
    assert device.unprotect(record) == b'{"action":"status"}'
    response = device.protect(b'{"decision":"allowed"}')
    assert client.unprotect(response) == b'{"decision":"allowed"}'


def test_replay_is_rejected():
    client, device = layers()
    record = client.protect(b"once")
    assert device.unprotect(record) == b"once"
    with pytest.raises(RecordError):
        device.unprotect(record)


def test_tampering_is_rejected_without_consuming_sequence():
    client, device = layers()
    record = bytearray(client.protect(b"safe"))
    record[-1] ^= 1
    with pytest.raises(RecordError):
        device.unprotect(bytes(record))
    valid_client, _ = client, device
    # The original packet is no longer available from this modified copy; a fresh session
    # is used to prove an unauthenticated packet cannot advance receiver sequence.
    client2, device2 = layers()
    valid = client2.protect(b"valid")
    altered = bytearray(valid); altered[-1] ^= 1
    with pytest.raises(RecordError):
        device2.unprotect(bytes(altered))
    assert device2.unprotect(valid) == b"valid"


def test_session_binding_and_lengths():
    client, device = layers()
    record = client.protect(b"hello")
    other = SecureRecordLayer(session_id=os.urandom(16),
                              send_key=os.urandom(16), receive_key=os.urandom(16))
    with pytest.raises(RecordError):
        other.unprotect(record)
    with pytest.raises(RecordError):
        device.unprotect(record[:-1])


def test_sequence_window_strict_order():
    window = ReplayWindow()
    window.check_and_advance(0)
    with pytest.raises(ReplayError):
        window.check_and_advance(0)
    with pytest.raises(ReplayError):
        window.check_and_advance(2)


def test_handshake_codec_rejects_duplicate_and_unknown_fields():
    message = {
        "type": "client_hello", "version": "1.0", "versions": ["1.0"],
        "suite": "suite", "client_nonce": "n", "client_ephemeral": "e",
        "client_certificate": "c", "client_certificate_chain": [], "client_id": "id",
    }
    assert decode_handshake(encode_handshake(message)) == message
    with pytest.raises(MessageCodecError):
        decode_handshake(b"[]")
    with pytest.raises(MessageCodecError):
        decode_handshake(encode_handshake({**message, "unexpected": True}))
    with pytest.raises(MessageCodecError):
        decode_handshake(b'{"type":"client_finished","type":"device_finished","verify_data":"x"}')


def test_finished_confirmation_uses_role_separated_transcript_hmac():
    exporter = b"e" * 32
    transcript = b"t" * 32
    client = finished_verify_data(exporter, "client", transcript)
    device = finished_verify_data(exporter, "device", transcript)
    assert client != device
    assert client != finished_verify_data(exporter, "client", b"x" * 32)


def test_hkdf_binds_context():
    common = dict(
        client_id="client-1", device_id="device-1",
        client_nonce=b"a" * 32, device_nonce=b"b" * 32,
        transcript_hash=b"c" * 32,
    )
    a = derive_session_material(b"x" * 32, **common)
    b = derive_session_material(b"x" * 32, **{**common, "device_id": "device-2"})
    assert len(a["client_to_device"]) == 16
    assert len(a["device_to_client"]) == 16
    assert len(a["exporter"]) == 32
    assert a["client_to_device"] != b["client_to_device"]
    assert a["client_to_device"] != a["device_to_client"]


def test_client_auth_signature_binds_grant_data():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    transcript = b"handshake transcript"
    grant = {"grant_id": "grant-1", "permissions": ["cabinet.status"]}
    signature = sign(signing_key, client_auth_signature_input(transcript, grant))

    verify(
        signing_key.public_key(),
        signature,
        client_auth_signature_input(transcript, grant),
    )
    with pytest.raises(Exception):
        verify(
            signing_key.public_key(),
            signature,
            client_auth_signature_input(
                transcript,
                {"grant_id": "grant-2", "permissions": ["cabinet.status"]},
            ),
        )


def test_client_auth_rejects_non_object_grant():
    with pytest.raises(HandshakeError):
        client_auth_signature_input(b"transcript", ["not", "an", "object"])


def test_out_of_order_record_is_rejected():
    client, device = layers()
    first = client.protect(b"first")
    second = client.protect(b"second")
    with pytest.raises(RecordError):
        device.unprotect(second)
    assert device.unprotect(first) == b"first"
    assert device.unprotect(second) == b"second"


def test_close_record_closes_receiver():
    client, device = layers()
    close_record = client.protect(b"", message_type=2)
    assert device.unprotect(close_record) == b""
    with pytest.raises(RecordError):
        device.unprotect(client.protect(b"after close"))


def test_record_nonce_is_sequence_based_and_directional():
    client, device = layers()
    first = client.protect(b"one")
    second = client.protect(b"two")
    # Header: version(1), type(1), session id(16), sequence(8), cipher length(4).
    assert int.from_bytes(first[18:26], "big") == 0
    assert int.from_bytes(second[18:26], "big") == 1
    assert device.unprotect(first) == b"one"
    assert device.unprotect(second) == b"two"


def test_receive_record_limit_is_enforced_independently(monkeypatch):
    import common.secure_record as secure_record_module

    client, device = layers()
    first = client.protect(b"first")
    second = client.protect(b"second")
    monkeypatch.setattr(secure_record_module, "MAX_RECORDS_PER_KEY", 1)
    assert device.unprotect(first) == b"first"
    with pytest.raises(RecordError, match="record limit"):
        device.unprotect(second)
