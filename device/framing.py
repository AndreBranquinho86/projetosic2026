"""BLE GATT fragmentation and bounded reassembly for the Protected Device (§9.1).

Wire format (identical to `client/ble_client.py`):

    +---------+----------+-------------+-------------+-----------------+
    | msg_id  | frag_idx | total_frags | payload_len | payload bytes   |
    | uint16  | uint16   | uint16      | uint16      | payload_len     |
    +---------+----------+-------------+-------------+-----------------+
    (network byte order, 8-byte header)

Reassembly is strict and fail-closed: fragments must arrive in order 0..total-1, belong to
the same msg_id, declare a payload length equal to the bytes actually received, and the
total size is bounded. Any violation discards the partial message.

NOTE: this logic is a natural candidate for `common/` (Member 4). It is kept here,
wire-compatible with the client, until the shared codec exists.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import secrets
import struct
import time
from typing import Callable

from .constants import (
    FRAG_HEADER_FORMAT,
    MAX_FRAGMENTS,
    REASSEMBLY_TIMEOUT_S,
)

FRAG_HEADER_SIZE = struct.calcsize(FRAG_HEADER_FORMAT)


class FramingError(Exception):
    """Raised on malformed, out-of-order, oversized or timed-out fragments."""

    def __init__(self, message: str, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def fragment(
    payload: bytes,
    *,
    chunk_size: int,
    max_message_size: int,
    max_fragments: int = MAX_FRAGMENTS,
    msg_id: int | None = None,
) -> list[bytes]:
    """Split `payload` into fragments of at most `chunk_size` bytes (header included)."""
    if not isinstance(payload, (bytes, bytearray)) or not payload:
        raise FramingError("Payload must be non-empty bytes.", "MALFORMED_LENGTH")
    if len(payload) > max_message_size:
        raise FramingError("Message exceeds maximum size.", "MESSAGE_TOO_LARGE")
    if chunk_size <= FRAG_HEADER_SIZE:
        raise FramingError("Chunk size must exceed header size.", "MALFORMED_LENGTH")

    data = bytes(payload)
    per_frag = chunk_size - FRAG_HEADER_SIZE                # data by fragment
    total = (len(data) + per_frag - 1) // per_frag          # division rounded up
    if total > max_fragments or total > 0xFFFF:
        raise FramingError("Message requires too many fragments.", "TOO_MANY_FRAGMENTS")
    mid = secrets.randbelow(0xFFFF) + 1 if msg_id is None else msg_id
    if not 0 <= mid <= 0xFFFF:
        raise FramingError("msg_id must fit in uint16.", "MALFORMED_FRAGMENT")

    out: list[bytes] = []
    for idx in range(total):
        chunk = data[idx * per_frag : (idx + 1) * per_frag]
        out.append(struct.pack(FRAG_HEADER_FORMAT, mid, idx, total, len(chunk)) + chunk)
    return out


@dataclass
class _Partial:
    msg_id: int                 # message that they belong
    total: int                  # total fragments expected
    started_at: float           # first fragement arrived
    next_idx: int = 0           # nect fragment expected
    buf: bytearray = field(default_factory=bytearray)   # fragments already received


class Reassembler:
    """Strict, bounded, fail-closed reassembler for one characteristic of one connection."""

    def __init__(
        self,
        *,
        max_message_size: int,
        max_fragments: int = MAX_FRAGMENTS,
        timeout_s: float = REASSEMBLY_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_message_size = max_message_size
        self.max_fragments = max_fragments
        self.timeout_s = timeout_s
        self._clock = clock
        self._partial: _Partial | None = None
        self.largest_fragment_seen = 0

    def reset(self) -> None:
        if self._partial is not None:
            # best-effort (cant guarantee there arent any more copieskkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkiiiiiiikkkkkkkkkkkkkkkkkkkkkkkkkk,) wipe of partially received data
            self._partial.buf[:] = b"\x00" * len(self._partial.buf)
        self._partial = None

    @property
    def in_progress(self) -> bool:
        return self._partial is not None

    def _fail(self, message: str, reason: str) -> FramingError:
        self.reset()
        return FramingError(message, reason)

    def expire_stale(self) -> bool:
        if self._partial is not None and self._clock() - self._partial.started_at > self.timeout_s:     # drops a message that was abandoned, began but never
            self.reset()
            return True
        return False

    def feed(self, frag: bytes) -> bytes | None:
        # returns the full message once complete, else None
        now = self._clock()
        # a stale partial message is discarded, but the current fragment is still processed
        # normally: if it starts a new message (idx 0) it must not be lost with the old one.
        self.expire_stale()
        if not isinstance(frag, (bytes, bytearray)) or len(frag) < FRAG_HEADER_SIZE:
            raise self._fail("Fragment shorter than header.", "MALFORMED_LENGTH")

        msg_id, idx, total, plen = struct.unpack(FRAG_HEADER_FORMAT, bytes(frag[:FRAG_HEADER_SIZE]))
        body = bytes(frag[FRAG_HEADER_SIZE:])
        if total == 0 or total > self.max_fragments:
            raise self._fail("Invalid fragment count.", "MALFORMED_FRAGMENT")
        if idx >= total:
            raise self._fail("Fragment index out of bounds.", "MALFORMED_FRAGMENT")
        if plen == 0 or plen != len(body):
            raise self._fail("Fragment length mismatch.", "MALFORMED_LENGTH")
        if self._partial is None:
            if idx != 0:
                raise self._fail("First fragment must have index 0.", "FRAGMENT_ORDER_INVALID")
            self._partial = _Partial(msg_id=msg_id, total=total, started_at=now)
        elif msg_id != self._partial.msg_id or total != self._partial.total:
            # fragment of a different message while one is in progress (interleaving or a
            # restarted message): drop everything and fail closed; the sender must retransmit
            raise self._fail("Interleaved fragment metadata.", "FRAGMENT_ORDER_INVALID")
        elif idx != self._partial.next_idx:
            raise self._fail("Duplicate or out-of-order fragment.", "FRAGMENT_ORDER_INVALID")

        if len(self._partial.buf) + len(body) > self.max_message_size:
            raise self._fail("Message exceeds maximum size.", "MESSAGE_TOO_LARGE")

        self.largest_fragment_seen = max(self.largest_fragment_seen, len(frag))     # registers the size
        self._partial.buf.extend(body)      # appends the data
        self._partial.next_idx += 1     # waits for the next one
        if self._partial.next_idx == self._partial.total:       # if its the last one returns the message, else none
            complete = bytes(self._partial.buf)
            self.reset()
            return complete
        return None
