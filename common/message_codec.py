"""Bounded JSON codec for handshake messages and application payloads."""
from __future__ import annotations
import json
from typing import Any

from .constants import MAX_HANDSHAKE_MESSAGE, MAX_RECORD_PLAINTEXT
from .crypto import canonical_json


class MessageCodecError(ValueError):
    pass


_HANDSHAKE_FIELDS = {
    "client_hello": {
        "type", "version", "versions", "suite", "client_nonce",
        "client_ephemeral", "client_certificate", "client_certificate_chain", "client_id",
    },
    "device_hello": {
        "type", "version", "suite", "device_nonce", "device_ephemeral",
        "device_certificate", "session_id", "signature",
    },
    "client_auth": {"type", "client_signature", "grant_data"},
    "device_finished": {"type", "verify_data"},
    "client_finished": {"type", "verify_data"},
}


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MessageCodecError(f"Duplicate JSON field: {key!r}.")
        result[key] = value
    return result


def encode_handshake(message: dict[str, Any]) -> bytes:
    if not isinstance(message, dict):
        raise MessageCodecError("Handshake message must be an object.")
    raw = canonical_json(message)
    if len(raw) > MAX_HANDSHAKE_MESSAGE:
        raise MessageCodecError("Handshake message exceeds maximum size.")
    return raw


def decode_handshake(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_HANDSHAKE_MESSAGE:
        raise MessageCodecError("Invalid handshake message size.")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MessageCodecError("Malformed handshake JSON.") from exc
    if not isinstance(value, dict):
        raise MessageCodecError("Handshake message must be a JSON object.")
    msg_type = value.get("type")
    expected = _HANDSHAKE_FIELDS.get(msg_type) if isinstance(msg_type, str) else None
    if expected is None or set(value) != expected:
        raise MessageCodecError("Handshake message has an unknown type or an invalid field set.")
    return value


def encode_application(value: dict[str, Any]) -> bytes:
    raw = canonical_json(value)
    if len(raw) > MAX_RECORD_PLAINTEXT:
        raise MessageCodecError("Application message exceeds maximum size.")
    return raw


def decode_application(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_RECORD_PLAINTEXT:
        raise MessageCodecError("Invalid application message size.")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MessageCodecError("Malformed application JSON.") from exc
    if not isinstance(value, dict):
        raise MessageCodecError("Application message must be a JSON object.")
    return value
