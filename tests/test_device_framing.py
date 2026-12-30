"""Fragmentation / malformed-length handling on the device (§9.1, §20), incl. client interop."""

from __future__ import annotations

import struct

import pytest

from client.ble_client import FragmentReassembler as ClientReassembler
from client.ble_client import fragment_message as client_fragment
from device.constants import FRAG_HEADER_FORMAT
from device.framing import FRAG_HEADER_SIZE, FramingError, Reassembler, fragment


def _r(**kw):
    return Reassembler(max_message_size=kw.pop("max_message_size", 4096), **kw)


@pytest.mark.parametrize("size", [1, 11, 12, 13, 500, 4096])
@pytest.mark.parametrize("chunk", [20, 64, 244])
def test_roundtrip(size: int, chunk: int) -> None:
    if (size + chunk - FRAG_HEADER_SIZE - 1) // (chunk - FRAG_HEADER_SIZE) > 256:
        with pytest.raises(FramingError) as ei:
            fragment(b"a" * size, chunk_size=chunk, max_message_size=4096)
        assert ei.value.reason_code == "TOO_MANY_FRAGMENTS"  # 256 x 12 B = 3072 B cap at MTU 23
        return
    data = bytes(range(256)) * (size // 256 + 1)
    data = data[:size]
    frags = fragment(data, chunk_size=chunk, max_message_size=4096)
    assert all(len(f) <= chunk for f in frags)
    r = _r()
    out = [r.feed(f) for f in frags]
    assert out[-1] == data and all(o is None for o in out[:-1])


def test_interop_client_to_device_and_back() -> None:
    msg = b"x" * 777
    r = _r()
    res = None
    for f in client_fragment(msg, max_chunk_size=20):
        res = r.feed(f)
    assert res == msg
    cr = ClientReassembler()
    res = None
    for f in fragment(msg, chunk_size=20, max_message_size=4096):
        res = cr.feed(f)
    assert res == msg


def _frag(mid: int, idx: int, total: int, body: bytes, plen: int | None = None) -> bytes:
    return struct.pack(FRAG_HEADER_FORMAT, mid, idx, total, len(body) if plen is None else plen) + body


@pytest.mark.parametrize(
    "frag,reason",
    [
        (b"\x00\x01\x00", "MALFORMED_LENGTH"),  # shorter than header
        (_frag(1, 0, 0, b"a"), "MALFORMED_FRAGMENT"),  # zero total
        (_frag(1, 3, 2, b"a"), "MALFORMED_FRAGMENT"),  # idx >= total
        (_frag(1, 0, 1, b"abc", plen=5), "MALFORMED_LENGTH"),  # declared length lies
        (_frag(1, 0, 1, b"", plen=0), "MALFORMED_LENGTH"),  # empty fragment
        (_frag(1, 1, 2, b"a"), "FRAGMENT_ORDER_INVALID"),  # does not start at 0
        (_frag(1, 0, 999, b"a"), "MALFORMED_FRAGMENT"),  # too many fragments
    ],
)
def test_malformed_single_fragment(frag: bytes, reason: str) -> None:
    with pytest.raises(FramingError) as ei:
        _r().feed(frag)
    assert ei.value.reason_code == reason


def test_duplicate_fragment_rejected_and_state_reset() -> None:
    r = _r()
    r.feed(_frag(7, 0, 3, b"aa"))
    with pytest.raises(FramingError) as ei:
        r.feed(_frag(7, 0, 3, b"aa"))
    assert ei.value.reason_code == "FRAGMENT_ORDER_INVALID"
    assert not r.in_progress
    # A clean message afterwards is accepted.
    assert r.feed(_frag(8, 0, 1, b"ok")) == b"ok"


def test_interleaved_messages_rejected() -> None:
    r = _r()
    r.feed(_frag(1, 0, 2, b"aa"))
    with pytest.raises(FramingError):
        r.feed(_frag(2, 1, 2, b"bb"))


def test_out_of_order_rejected() -> None:
    r = _r()
    r.feed(_frag(1, 0, 3, b"aa"))
    with pytest.raises(FramingError):
        r.feed(_frag(1, 2, 3, b"cc"))


def test_oversized_message_rejected() -> None:
    r = _r(max_message_size=10)
    r.feed(_frag(1, 0, 3, b"123456"))
    with pytest.raises(FramingError) as ei:
        r.feed(_frag(1, 1, 3, b"789012"))
    assert ei.value.reason_code == "MESSAGE_TOO_LARGE"


def test_reassembly_timeout() -> None:
    t = [0.0]
    r = _r(timeout_s=5, clock=lambda: t[0])
    r.feed(_frag(1, 0, 2, b"aa"))
    t[0] = 6.0
    # The stale partial is discarded, so a late continuation fragment is rejected.
    with pytest.raises(FramingError) as ei:
        r.feed(_frag(1, 1, 2, b"bb"))
    assert ei.value.reason_code == "FRAGMENT_ORDER_INVALID"
    assert not r.in_progress


def test_new_message_after_stale_partial_is_not_lost() -> None:
    t = [0.0]
    r = _r(timeout_s=5, clock=lambda: t[0])
    r.feed(_frag(1, 0, 2, b"aa"))  # abandoned message
    t[0] = 6.0
    assert r.feed(_frag(2, 0, 1, b"new")) == b"new"


def test_expire_stale_wipes_abandoned_partial() -> None:
    t = [0.0]
    r = _r(timeout_s=5, clock=lambda: t[0])
    r.feed(_frag(1, 0, 2, b"aa"))
    assert r.expire_stale() is False
    t[0] = 6.0
    assert r.expire_stale() is True
    assert not r.in_progress


def test_fragment_refuses_bad_inputs() -> None:
    with pytest.raises(FramingError):
        fragment(b"", chunk_size=20, max_message_size=100)
    with pytest.raises(FramingError):
        fragment(b"a" * 101, chunk_size=20, max_message_size=100)
    with pytest.raises(FramingError):
        fragment(b"a", chunk_size=FRAG_HEADER_SIZE, max_message_size=100)
