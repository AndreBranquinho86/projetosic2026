"""Authenticated application records using AES-128-GCM."""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from threading import RLock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .constants import (
    AES_KEY_SIZE, CIPHER_SUITE, GCM_NONCE_SIZE, IDLE_TIMEOUT_SECONDS,
    MAX_RECORDS_PER_KEY, MAX_RECORD_PLAINTEXT, MAX_SEQUENCE_NUMBER,
    PROTOCOL_VERSION, SESSION_ID_SIZE,
)
from .replay_protection import ReplayError, ReplayWindow, SequenceCounter

# version(1), type(1), session id(16), sequence(8), ciphertext length(4)
_HEADER = struct.Struct("!BB16sQI")
_VERSION_BYTE = 1
_TYPE_APPLICATION = 1
_TYPE_CLOSE = 2


class RecordError(ValueError):
    """Malformed, unauthenticated, replayed or invalid secure record."""


@dataclass
class _DirectionState:
    key: bytes
    send_counter: SequenceCounter = field(default_factory=SequenceCounter)
    receive_window: ReplayWindow = field(default_factory=ReplayWindow)
    records_sent: int = 0
    records_received: int = 0
    lock: RLock = field(default_factory=RLock)


class SecureRecordLayer:
    """One endpoint's view of a session. Instantiate once per session and endpoint."""
    def __init__(
        self, *, session_id: bytes, send_key: bytes, receive_key: bytes,
        idle_timeout: float = IDLE_TIMEOUT_SECONDS,
    ) -> None:
        if len(session_id) != SESSION_ID_SIZE:
            raise ValueError("Session identifier must be 16 bytes.")
        if len(send_key) != AES_KEY_SIZE or len(receive_key) != AES_KEY_SIZE:
            raise ValueError("AES-128-GCM keys must be 16 bytes.")
        if send_key == receive_key:
            raise ValueError("Send and receive keys must be direction-specific.")
        self.session_id = bytes(session_id)
        self._send = _DirectionState(bytes(send_key))
        self._receive = _DirectionState(bytes(receive_key))
        self._created_at = time.monotonic()
        self._last_activity = self._created_at
        self._idle_timeout = idle_timeout
        self._closed = False

    def _ensure_active(self) -> None:
        if self._closed:
            raise RecordError("Session is closed.")
        if time.monotonic() - self._last_activity > self._idle_timeout:
            self.close()
            raise RecordError("Session idle timeout.")
        if (self._send.records_sent >= MAX_RECORDS_PER_KEY or
                self._receive.records_received >= MAX_RECORDS_PER_KEY):
            self.close()
            raise RecordError("Per-direction record limit reached; establish a new session.")

    def protect(self, plaintext: bytes, *, message_type: int = _TYPE_APPLICATION) -> bytes:
        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes.")
        if len(plaintext) > MAX_RECORD_PLAINTEXT:
            raise RecordError("Plaintext exceeds maximum record size.")
        if message_type not in (_TYPE_APPLICATION, _TYPE_CLOSE):
            raise RecordError("Unsupported record type.")
        with self._send.lock:
            self._ensure_active()
            seq = self._send.send_counter.take()
            nonce = b"\x00" * 4 + seq.to_bytes(8, "big")
            # Sequence is included in AAD and nonce. Direction-specific keys prevent collision.
            header = _HEADER.pack(
                _VERSION_BYTE, message_type, self.session_id, seq, len(plaintext) + 16
            )
            ciphertext = AESGCM(self._send.key).encrypt(nonce, plaintext, header)
            self._send.records_sent += 1
            self._last_activity = time.monotonic()
            return header + ciphertext

    def unprotect(self, record: bytes) -> bytes:
        if not isinstance(record, bytes) or len(record) < _HEADER.size + 16:
            raise RecordError("Record is truncated.")
        if len(record) > _HEADER.size + MAX_RECORD_PLAINTEXT + 16:
            raise RecordError("Record exceeds maximum size.")
        try:
            version, msg_type, session_id, seq, cipher_len = _HEADER.unpack(record[:_HEADER.size])
        except struct.error as exc:
            raise RecordError("Malformed record header.") from exc
        ciphertext = record[_HEADER.size:]
        if version != _VERSION_BYTE or msg_type not in (_TYPE_APPLICATION, _TYPE_CLOSE):
            raise RecordError("Unsupported record version or type.")
        if session_id != self.session_id:
            raise RecordError("Record belongs to a different session.")
        if cipher_len != len(ciphertext):
            raise RecordError("Ciphertext length mismatch.")
        with self._receive.lock:
            self._ensure_active()
            # Authenticate before advancing the replay window, so unauthenticated packets
            # cannot consume sequence numbers.
            nonce = b"\x00" * 4 + seq.to_bytes(8, "big")
            try:
                plaintext = AESGCM(self._receive.key).decrypt(
                    nonce, ciphertext, record[:_HEADER.size]
                )
            except (InvalidTag, ValueError) as exc:
                raise RecordError("Record authentication failed.") from exc
            try:
                self._receive.receive_window.check_and_advance(seq)
            except ReplayError as exc:
                raise RecordError(str(exc)) from exc
            self._receive.records_received += 1
            self._last_activity = time.monotonic()
            if msg_type == _TYPE_CLOSE:
                self.close()
            return plaintext

    def close(self) -> None:
        self._closed = True
        self._send.key = b""
        self._receive.key = b""
