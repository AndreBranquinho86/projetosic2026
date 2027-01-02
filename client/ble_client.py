"""BLE GATT Client, bounded fragmentation/reassembly, and session adapter for SecureLabBLE.

Implements §9.1, §12, and §18.1 client-side BLE transport:
- Discovery filtered by custom service UUID (never relies on RSSI for authentication).
- Four mandatory GATT characteristics: Handshake, Secure Record, Public Status, Management.
- Length-bounded fragmentation and strict sequential reassembly (fail-closed).
- Clean `SecureSessionAdapter` Protocol for plugging in Member 4's `common/` secure protocol.
- Real BLE via `bleak` plus an explicit in-memory `MockBleTransport` for automated unit tests only.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import json
import secrets
import struct
import time
from typing import Any, Awaitable, Callable, Protocol
import uuid

from .models import (
    AuthSession,
    BleSessionInfo,
    DiscoveredDevice,
    OperationRequest,
    OperationResponse,
    PublicDeviceStatus,
)


# Custom SecureLabBLE GATT UUIDs (align with Member 2 `device/` and Member 4 `common/`).
SERVICE_UUID = "9b1f0001-4a7e-4c92-b5f1-202600000000"
CHAR_HANDSHAKE_UUID = "9b1f0002-4a7e-4c92-b5f1-202600000000"
CHAR_SECURE_RECORD_UUID = "9b1f0003-4a7e-4c92-b5f1-202600000000"
CHAR_PUBLIC_STATUS_UUID = "9b1f0004-4a7e-4c92-b5f1-202600000000"
CHAR_MANAGEMENT_UUID = "9b1f0005-4a7e-4c92-b5f1-202600000000"

# Fragment header: msg_id (uint16), frag_idx (uint16), total_frags (uint16), payload_len (uint16)
FRAG_HEADER_FORMAT = "!HHHH"
FRAG_HEADER_SIZE = struct.calcsize(FRAG_HEADER_FORMAT)

DEFAULT_BLE_MTU_PAYLOAD = 20  # Safe ATT default payload size (ATT_MTU 23 - 3 byte header)
DEFAULT_MAX_MESSAGE_SIZE = 16 * 1024  # 16 KiB upper bound per application message
DEFAULT_MAX_FRAGMENTS = 256
DEFAULT_REASSEMBLY_TIMEOUT = 10.0


class BleClientError(Exception):
    """Raised when BLE transport, framing, or session handling fails."""

    def __init__(self, message: str, reason_code: str = "BLE_ERROR") -> None:
        super().__init__(message)
        self.reason_code = reason_code


class FragmentationError(BleClientError):
    """Raised on malformed, out-of-order, duplicated, or oversized BLE fragments."""

    def __init__(self, message: str, reason_code: str = "MALFORMED_FRAGMENT") -> None:
        super().__init__(message, reason_code=reason_code)


def fragment_message(
    payload: bytes,
    *,
    msg_id: int | None = None,
    max_chunk_size: int = DEFAULT_BLE_MTU_PAYLOAD,
    max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
    max_fragments: int = DEFAULT_MAX_FRAGMENTS,
) -> list[bytes]:
    """Split a message into length-bounded BLE GATT fragments (§9.1)."""
    if not isinstance(payload, (bytes, bytearray)):
        raise FragmentationError("Payload must be bytes.", "MALFORMED_FRAGMENT")
    data = bytes(payload)
    if not data:
        raise FragmentationError("Cannot fragment an empty message.", "MALFORMED_LENGTH")
    if len(data) > max_message_size:
        raise FragmentationError(
            f"Message exceeds maximum allowed size ({max_message_size} bytes).",
            "MESSAGE_TOO_LARGE",
        )
    if max_chunk_size <= FRAG_HEADER_SIZE:
        raise FragmentationError(
            f"max_chunk_size ({max_chunk_size}) must exceed header size ({FRAG_HEADER_SIZE}).",
            "MALFORMED_LENGTH",
        )

    per_frag = max_chunk_size - FRAG_HEADER_SIZE
    total = (len(data) + per_frag - 1) // per_frag
    if total > max_fragments:
        raise FragmentationError(
            f"Message requires {total} fragments, exceeding limit ({max_fragments}).",
            "TOO_MANY_FRAGMENTS",
        )

    resolved_msg_id = (
        secrets.randbelow(0xFFFF) + 1 if msg_id is None else int(msg_id)
    )
    if not (0 <= resolved_msg_id <= 0xFFFF):
        raise FragmentationError("msg_id must fit in uint16.", "MALFORMED_FRAGMENT")

    fragments: list[bytes] = []
    for idx in range(total):
        start = idx * per_frag
        chunk = data[start : start + per_frag]
        header = struct.pack(FRAG_HEADER_FORMAT, resolved_msg_id, idx, total, len(chunk))
        fragments.append(header + chunk)
    return fragments


@dataclass
class _ReassemblyState:
    msg_id: int
    total_frags: int
    started_at: float
    expected_idx: int = 0
    buffer: bytearray = field(default_factory=bytearray)


class FragmentReassembler:
    """Strict, bounded, fail-closed BLE fragment reassembler (§9.1)."""

    def __init__(
        self,
        *,
        max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
        max_fragments: int = DEFAULT_MAX_FRAGMENTS,
        timeout_seconds: float = DEFAULT_REASSEMBLY_TIMEOUT,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        self.max_message_size = max_message_size
        self.max_fragments = max_fragments
        self.timeout_seconds = timeout_seconds
        self._time = time.monotonic if time_fn is None else time_fn
        self._state: _ReassemblyState | None = None

    def reset(self) -> None:
        self._state = None

    def feed(self, fragment: bytes) -> bytes | None:
        """Process one incoming fragment. Returns complete message bytes when done, else None."""
        now = float(self._time())
        if self._state is not None and (now - self._state.started_at) > self.timeout_seconds:
            self.reset()
            raise FragmentationError("Fragment reassembly timed out.", "FRAGMENT_TIMEOUT")

        if not isinstance(fragment, (bytes, bytearray)) or len(fragment) < FRAG_HEADER_SIZE:
            self.reset()
            raise FragmentationError("Fragment shorter than header size.", "MALFORMED_LENGTH")

        msg_id, frag_idx, total_frags, payload_len = struct.unpack(
            FRAG_HEADER_FORMAT, fragment[:FRAG_HEADER_SIZE]
        )
        body = bytes(fragment[FRAG_HEADER_SIZE:])

        if total_frags == 0 or total_frags > self.max_fragments:
            self.reset()
            raise FragmentationError("Invalid total fragment count.", "MALFORMED_FRAGMENT")
        if frag_idx >= total_frags:
            self.reset()
            raise FragmentationError("Fragment index out of bounds.", "MALFORMED_FRAGMENT")
        if payload_len == 0 or payload_len != len(body):
            self.reset()
            raise FragmentationError("Fragment payload length mismatch.", "MALFORMED_LENGTH")

        if self._state is None:
            if frag_idx != 0:
                raise FragmentationError(
                    "Unexpected fragment: first fragment must have index 0.",
                    "FRAGMENT_ORDER_INVALID",
                )
            self._state = _ReassemblyState(
                msg_id=msg_id,
                total_frags=total_frags,
                started_at=now,
            )
        else:
            if msg_id != self._state.msg_id or total_frags != self._state.total_frags:
                self.reset()
                raise FragmentationError(
                    "Interleaved or inconsistent fragment metadata.",
                    "FRAGMENT_ORDER_INVALID",
                )
            if frag_idx != self._state.expected_idx:
                self.reset()
                raise FragmentationError(
                    "Duplicate or out-of-order fragment.",
                    "FRAGMENT_ORDER_INVALID",
                )

        if len(self._state.buffer) + len(body) > self.max_message_size:
            self.reset()
            raise FragmentationError(
                f"Reassembled message exceeds maximum size ({self.max_message_size} bytes).",
                "MESSAGE_TOO_LARGE",
            )

        self._state.buffer.extend(body)
        self._state.expected_idx += 1

        if self._state.expected_idx == self._state.total_frags:
            complete = bytes(self._state.buffer)
            self.reset()
            return complete
        return None


class SecureSessionAdapter(Protocol):
    """Contract between Member 3's BLE client and Member 4's `common/` secure protocol."""

    async def establish_session(
        self,
        *,
        auth_session: AuthSession,
        peer_address: str,
        send_handshake: Callable[[bytes], Awaitable[None]],
        recv_handshake: Callable[[float], Awaitable[bytes]],
        grant_data: dict[str, Any] | None,
    ) -> BleSessionInfo:
        """Perform mutual certificate authentication, ephemeral ECDH, HKDF, and key confirmation."""
        ...

    def protect_record(self, session: BleSessionInfo, plaintext: bytes) -> bytes:
        """Encrypt and authenticate an outgoing application command record."""
        ...

    def unprotect_record(self, session: BleSessionInfo, record: bytes) -> bytes:
        """Decrypt, verify integrity, and enforce replay protection on an incoming record."""
        ...

    async def close_session(
        self,
        session: BleSessionInfo,
        send_record: Callable[[bytes], Awaitable[None]],
    ) -> None:
        """Send a clean session-termination record and wipe session keys."""
        ...


class BleTransport(Protocol):
    """Abstract BLE GATT transport (implemented by BleakTransport or MockBleTransport)."""

    async def scan(self, service_uuid: str, timeout: float) -> list[DiscoveredDevice]: ...
    async def connect(self, address: str) -> None: ...
    async def disconnect(self) -> None: ...
    async def get_mtu_payload_size(self) -> int: ...
    async def read_char(self, char_uuid: str) -> bytes: ...
    async def write_char(self, char_uuid: str, data: bytes, *, response: bool = True) -> None: ...
    async def start_notify(self, char_uuid: str, callback: Callable[[bytes], None]) -> None: ...
    async def stop_notify(self, char_uuid: str) -> None: ...


def parse_public_status(raw_bytes: bytes) -> PublicDeviceStatus:
    """Safely parse the Public Status GATT characteristic (non-sensitive JSON)."""
    if not raw_bytes:
        return PublicDeviceStatus()
    if len(raw_bytes) > 1024:
        raise BleClientError("Public status payload exceeds maximum length.", "MALFORMED_LENGTH")
    try:
        decoded = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BleClientError("Malformed public status payload.", "MALFORMED_PAYLOAD") from exc
    if not isinstance(decoded, dict):
        raise BleClientError("Public status payload must be a JSON object.", "MALFORMED_PAYLOAD")
    quarantined = decoded.get("quarantined")
    if quarantined is not None:
        quarantined = bool(quarantined)
    return PublicDeviceStatus(
        protocol_version=str(decoded.get("protocol_version", "unknown")),
        device_type=str(decoded.get("device_type", "unknown")),
        truncated_id=str(decoded.get("truncated_id", "unknown")),
        quarantined=quarantined,
        raw=decoded,
    )


class BleakTransport:
    """Real cross-platform BLE GATT central transport backed by `bleak`."""

    def __init__(self) -> None:
        self._client: Any = None

    async def scan(self, service_uuid: str, timeout: float) -> list[DiscoveredDevice]:
        from bleak import BleakScanner

        target_uuid = service_uuid.lower()
        found = await BleakScanner.discover(timeout=timeout, return_adv=True)
        devices: list[DiscoveredDevice] = []
        for address, (ble_dev, adv_data) in found.items():
            adv_uuids = tuple(u.lower() for u in (adv_data.service_uuids or []))
            if target_uuid not in adv_uuids:
                continue
            devices.append(
                DiscoveredDevice(
                    address=str(address),
                    name=ble_dev.name or adv_data.local_name or "Unnamed SecureLabBLE Device",
                    rssi=getattr(adv_data, "rssi", None),
                    service_uuids=adv_uuids,
                )
            )
        return devices

    async def connect(self, address: str) -> None:
        from bleak import BleakClient

        self._client = BleakClient(address)
        await self._client.connect()

    async def disconnect(self) -> None:
        if self._client is not None:
            try:
                await self._client.disconnect()
            finally:
                self._client = None

    async def get_mtu_payload_size(self) -> int:
        if self._client is None:
            return DEFAULT_BLE_MTU_PAYLOAD
        mtu = getattr(self._client, "mtu_size", None)
        if isinstance(mtu, int) and mtu > 3 + FRAG_HEADER_SIZE:
            # Cap at 512 bytes (max ATT attribute value length accepted by BlueZ).
            return min(mtu - 3, 512)
        return DEFAULT_BLE_MTU_PAYLOAD

    async def read_char(self, char_uuid: str) -> bytes:
        self._require_connected()
        return bytes(await self._client.read_gatt_char(char_uuid))

    async def write_char(self, char_uuid: str, data: bytes, *, response: bool = True) -> None:
        self._require_connected()
        await self._client.write_gatt_char(char_uuid, data, response=response)

    async def start_notify(self, char_uuid: str, callback: Callable[[bytes], None]) -> None:
        self._require_connected()

        def _handler(_sender: Any, data: bytearray) -> None:
            callback(bytes(data))

        await self._client.start_notify(char_uuid, _handler)

    async def stop_notify(self, char_uuid: str) -> None:
        if self._client is not None:
            await self._client.stop_notify(char_uuid)

    def _require_connected(self) -> None:
        if self._client is None or not getattr(self._client, "is_connected", False):
            raise BleClientError("Not connected to a BLE device.", "BLE_NOT_CONNECTED")


class MockBleTransport:
    """In-memory mock BLE transport strictly for automated tests without BLE hardware."""

    def __init__(
        self,
        *,
        devices: list[DiscoveredDevice] | None = None,
        mtu_payload_size: int = 64,
        public_status_by_addr: dict[str, bytes] | None = None,
        on_write: Callable[[str, bytes], list[tuple[str, bytes]] | None] | None = None,
    ) -> None:
        self._devices = list(devices or [])
        self._mtu_payload_size = mtu_payload_size
        self._public_status = dict(public_status_by_addr or {})
        self._on_write = on_write
        self._connected_addr: str | None = None
        self._notify_callbacks: dict[str, Callable[[bytes], None]] = {}
        self.written_log: list[tuple[str, bytes]] = []

    async def scan(self, service_uuid: str, timeout: float) -> list[DiscoveredDevice]:
        target = service_uuid.lower()
        return [d for d in self._devices if target in [u.lower() for u in d.service_uuids]]

    async def connect(self, address: str) -> None:
        if not any(d.address == address for d in self._devices):
            raise BleClientError(f"Mock device '{address}' not found.", "BLE_DEVICE_NOT_FOUND")
        self._connected_addr = address

    async def disconnect(self) -> None:
        self._connected_addr = None
        self._notify_callbacks.clear()

    async def get_mtu_payload_size(self) -> int:
        return self._mtu_payload_size

    async def read_char(self, char_uuid: str) -> bytes:
        if self._connected_addr is None:
            raise BleClientError("Not connected.", "BLE_NOT_CONNECTED")
        if char_uuid.lower() == CHAR_PUBLIC_STATUS_UUID.lower():
            return self._public_status.get(self._connected_addr, b"{}")
        return b""

    async def write_char(self, char_uuid: str, data: bytes, *, response: bool = True) -> None:
        if self._connected_addr is None:
            raise BleClientError("Not connected.", "BLE_NOT_CONNECTED")
        self.written_log.append((char_uuid, bytes(data)))
        if self._on_write is not None:
            notifications = self._on_write(char_uuid, bytes(data))
            if notifications:
                for notify_uuid, notify_bytes in notifications:
                    cb = self._notify_callbacks.get(notify_uuid.lower())
                    if cb is not None:
                        cb(notify_bytes)

    async def start_notify(self, char_uuid: str, callback: Callable[[bytes], None]) -> None:
        self._notify_callbacks[char_uuid.lower()] = callback

    async def stop_notify(self, char_uuid: str) -> None:
        self._notify_callbacks.pop(char_uuid.lower(), None)

    def emit_notification(self, char_uuid: str, data: bytes) -> None:
        cb = self._notify_callbacks.get(char_uuid.lower())
        if cb is not None:
            cb(data)


class SecureLabBleClient:
    """High-level SecureLabBLE client coordinating discovery, framing, sessions, and operations."""

    def __init__(
        self,
        *,
        transport: BleTransport | None = None,
        session_adapter: SecureSessionAdapter | None = None,
        service_uuid: str = SERVICE_UUID,
        handshake_uuid: str = CHAR_HANDSHAKE_UUID,
        secure_record_uuid: str = CHAR_SECURE_RECORD_UUID,
        public_status_uuid: str = CHAR_PUBLIC_STATUS_UUID,
        management_uuid: str = CHAR_MANAGEMENT_UUID,
        max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
    ) -> None:
        self.transport: BleTransport = transport if transport is not None else BleakTransport()
        self.session_adapter = session_adapter
        self.service_uuid = service_uuid
        self.handshake_uuid = handshake_uuid
        self.secure_record_uuid = secure_record_uuid
        self.public_status_uuid = public_status_uuid
        self.management_uuid = management_uuid
        self.max_message_size = max_message_size

        self.session_info = BleSessionInfo(state="disconnected")
        self.discovered_devices: list[DiscoveredDevice] = []
        self._connected_address: str | None = None
        self._handshake_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._record_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._mgmt_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._hs_reassembler = FragmentReassembler(max_message_size=max_message_size)
        self._rec_reassembler = FragmentReassembler(max_message_size=max_message_size)
        self._mgmt_reassembler = FragmentReassembler(max_message_size=max_message_size)

    def _make_notify_handler(
        self,
        reassembler: FragmentReassembler,
        target_queue: asyncio.Queue[bytes],
    ) -> Callable[[bytes], None]:
        def _handler(chunk: bytes) -> None:
            try:
                complete = reassembler.feed(chunk)
            except FragmentationError:
                return
            if complete is not None:
                target_queue.put_nowait(complete)

        return _handler

    async def discover(self, timeout: float = 5.0, *, fetch_public_status: bool = True) -> list[DiscoveredDevice]:
        """Discover SecureLabBLE devices advertising the custom service UUID."""
        devices = await self.transport.scan(self.service_uuid, timeout=timeout)
        if fetch_public_status:
            for dev in devices:
                try:
                    await self.transport.connect(dev.address)
                    raw = await self.transport.read_char(self.public_status_uuid)
                    dev.public_status = parse_public_status(raw)
                except Exception:
                    dev.public_status = PublicDeviceStatus()
                finally:
                    try:
                        await self.transport.disconnect()
                    except Exception:
                        pass
        self.discovered_devices = devices
        return devices

    async def connect_and_establish_session(
        self,
        address: str,
        auth_session: AuthSession,
        *,
        grant_data: dict[str, Any] | None = None,
    ) -> BleSessionInfo:
        """Connect to a protected device and establish a mutually authenticated secure session."""
        auth_session.ensure_active()
        if self.session_adapter is None:
            # Fail-closed: never fall back to plaintext or hard-coded keys.
            self.session_info = BleSessionInfo(state="failed", peer_address=address)
            raise BleClientError(
                "Secure session protocol adapter is not configured. Cannot establish an insecure session.",
                "SESSION_PROTOCOL_NOT_CONFIGURED",
            )

        self.session_info = BleSessionInfo(state="handshaking", peer_address=address)
        await self.transport.connect(address)
        self._connected_address = address
        self._hs_reassembler.reset()
        self._rec_reassembler.reset()
        self._clear_queue(self._handshake_queue)
        self._clear_queue(self._record_queue)
        await self.transport.start_notify(
            self.handshake_uuid,
            self._make_notify_handler(self._hs_reassembler, self._handshake_queue),
        )
        await self.transport.start_notify(
            self.secure_record_uuid,
            self._make_notify_handler(self._rec_reassembler, self._record_queue),
        )

        async def _send_hs(payload: bytes) -> None:
            await self._send_fragmented(self.handshake_uuid, payload)

        async def _recv_hs(timeout: float = 10.0) -> bytes:
            try:
                return await asyncio.wait_for(self._handshake_queue.get(), timeout=timeout)
            except asyncio.TimeoutError as exc:
                raise BleClientError("Handshake response timed out.", "HANDSHAKE_TIMEOUT") from exc

        try:
            info = await self.session_adapter.establish_session(
                auth_session=auth_session,
                peer_address=address,
                send_handshake=_send_hs,
                recv_handshake=_recv_hs,
                grant_data=grant_data,
            )
        except Exception:
            self.session_info = BleSessionInfo(state="failed", peer_address=address)
            await self.disconnect()
            raise

        self.session_info = info
        return info

    async def send_operation(
        self,
        *,
        resource: str,
        action: str,
        grant_id: str,
        params: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> OperationResponse:
        """Send an encrypted, authenticated protected-operation request (§12)."""
        if self.session_adapter is None or self.session_info.state != "established":
            raise BleClientError(
                "No established secure session.",
                "SESSION_NOT_ESTABLISHED",
            )

        # Drain unsolicited records (e.g., peer-initiated close on idle timeout,
        # rekey threshold, or revocation) before sending a new operation.
        await self._drain_pending_records()

        req = OperationRequest(
            resource=resource,
            action=action,
            request_id=str(uuid.uuid4()),
            grant_id=grant_id,
            params=dict(params or {}),
        )
        plaintext = json.dumps(req.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            protected = self.session_adapter.protect_record(self.session_info, plaintext)
        except Exception as exc:
            reason = getattr(exc, "reason_code", "RECORD_PROTECT_FAILED")
            await self._fail_and_disconnect(state="failed")
            raise BleClientError(f"Failed to protect request record: {exc}", reason) from exc

        await self._send_fragmented(self.secure_record_uuid, protected)

        try:
            raw_record = await asyncio.wait_for(self._record_queue.get(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise BleClientError("Timed out waiting for operation response.", "OPERATION_TIMEOUT") from exc

        try:
            decrypted = self.session_adapter.unprotect_record(self.session_info, raw_record)
        except Exception as exc:
            reason = getattr(exc, "reason_code", "RECORD_UNPROTECT_FAILED")
            next_state = "closed" if reason == "SESSION_CLOSED_BY_PEER" else "failed"
            await self._fail_and_disconnect(state=next_state)
            raise BleClientError(str(exc), reason) from exc

        try:
            parsed = json.loads(decrypted.decode("utf-8"))
            response = OperationResponse.from_dict(parsed)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise BleClientError(f"Malformed operation response: {exc}", "MALFORMED_RESPONSE") from exc

        if response.request_id != req.request_id:
            raise BleClientError(
                "Operation response request_id mismatch (possible replay/desync).",
                "RESPONSE_ID_MISMATCH",
            )
        return response

    async def push_management_bundle(
        self,
        address: str,
        envelope: dict[str, Any],
        *,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Push a signed policy or revocation bundle via the Management GATT characteristic (§9.1)."""
        payload = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        already_connected = self._connected_address == address
        if not already_connected:
            await self.transport.connect(address)
            self._connected_address = address

        self._mgmt_reassembler.reset()
        self._clear_queue(self._mgmt_queue)
        await self.transport.start_notify(
            self.management_uuid,
            self._make_notify_handler(self._mgmt_reassembler, self._mgmt_queue),
        )
        try:
            await self._send_fragmented(self.management_uuid, payload)
            try:
                raw_ack = await asyncio.wait_for(self._mgmt_queue.get(), timeout=timeout)
            except asyncio.TimeoutError as exc:
                raise BleClientError("Management update timed out.", "MGMT_TIMEOUT") from exc
            try:
                ack = json.loads(raw_ack.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BleClientError("Malformed management response.", "MALFORMED_RESPONSE") from exc
            if not isinstance(ack, dict):
                raise BleClientError("Management response must be a JSON object.", "MALFORMED_RESPONSE")
            return ack
        finally:
            try:
                await self.transport.stop_notify(self.management_uuid)
            except Exception:
                pass
            if not already_connected:
                await self.transport.disconnect()
                self._connected_address = None

    async def disconnect(self) -> None:
        """Cleanly terminate the secure application session and disconnect BLE."""
        if (
            self.session_adapter is not None
            and self.session_info.state == "established"
        ):
            try:
                await self.session_adapter.close_session(
                    self.session_info,
                    lambda data: self._send_fragmented(self.secure_record_uuid, data),
                )
            except Exception:
                pass
        if self._connected_address is not None:
            for char_uuid in (self.handshake_uuid, self.secure_record_uuid):
                try:
                    await self.transport.stop_notify(char_uuid)
                except Exception:
                    pass
            try:
                await self.transport.disconnect()
            finally:
                self._connected_address = None
        if self.session_info.state in {"established", "handshaking"}:
            self.session_info = BleSessionInfo(state="closed")

    async def _send_fragmented(self, char_uuid: str, payload: bytes) -> None:
        mtu_payload = await self.transport.get_mtu_payload_size()
        fragments = fragment_message(
            payload,
            max_chunk_size=mtu_payload,
            max_message_size=self.max_message_size,
        )
        for frag in fragments:
            await self.transport.write_char(char_uuid, frag, response=True)

    @staticmethod
    def _clear_queue(queue: asyncio.Queue[bytes]) -> None:
        while not queue.empty():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                break

    async def _drain_pending_records(self) -> None:
        if self.session_adapter is None:
            return
        while not self._record_queue.empty():
            try:
                stale_record = self._record_queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            try:
                # Validate queued record so authenticated peer-close or tampering
                # immediately closes/invalidates the session (fail-closed).
                self.session_adapter.unprotect_record(self.session_info, stale_record)
            except Exception as exc:
                reason = getattr(exc, "reason_code", "RECORD_UNPROTECT_FAILED")
                next_state = "closed" if reason == "SESSION_CLOSED_BY_PEER" else "failed"
                await self._fail_and_disconnect(state=next_state)
                raise BleClientError(str(exc), reason) from exc

    async def _fail_and_disconnect(self, *, state: str) -> None:
        self.session_info.state = state
        self._clear_queue(self._handshake_queue)
        self._clear_queue(self._record_queue)
        if self._connected_address is not None:
            for char_uuid in (self.handshake_uuid, self.secure_record_uuid):
                try:
                    await self.transport.stop_notify(char_uuid)
                except Exception:
                    pass
            try:
                await self.transport.disconnect()
            except Exception:
                pass
            finally:
                self._connected_address = None
        self.session_info = BleSessionInfo(state=state, peer_address=self.session_info.peer_address)
