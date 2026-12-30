"""BLE GATT peripheral for the Protected Device (§9.1).

`DeviceGattServer` is transport-agnostic: it reassembles incoming fragments per
characteristic, dispatches complete messages to `ProtectedDevice`, and fragments the
replies for notification. `BlessPeripheral` binds it to a real BlueZ adapter using
`bless` (D-Bus GATT server + LE advertising). Tests use `DeviceGattServer` directly.

GATT service (UUIDs shared with client/ble_client.py):
    Handshake      write, notify   pre-session handshake messages
    Secure Record  write, notify   AEAD-protected application records
    Public Status  read            minimal non-sensitive JSON
    Management     write, notify   authority-signed policy / revocation bundles

Design notes / limitations (documented in docs/member2_interfaces.md):
  * One BLE central at a time. `bless` does not expose which central wrote a value,
    so per-peer state is not possible at the GATT layer; the *security* identity of the
    peer always comes from the certificate verified in the handshake, never from BLE.
  * `bless` hides the negotiated ATT MTU. Outgoing notification fragments are sized to
    the largest fragment the central has written in this connection (the client sizes
    its writes to ATT_MTU-3, which is also valid for notifications), min 20 bytes.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Callable

from .constants import (
    CHAR_HANDSHAKE_UUID,
    CHAR_MANAGEMENT_UUID,
    CHAR_PUBLIC_STATUS_UUID,
    CHAR_SECURE_RECORD_UUID,
    MAX_HANDSHAKE_MESSAGE,
    MAX_MANAGEMENT_MESSAGE,
    MAX_NOTIFY_CHUNK,
    MAX_RECORD_MESSAGE,
    MIN_ATT_PAYLOAD,
    PROTOCOL_VERSION,
    SERVICE_UUID,
)
from .device_manager import Outgoing, ProtectedDevice
from .framing import FramingError, Reassembler, fragment

log = logging.getLogger("securelabble.device.ble")

_WRITE_LIMITS = {
    CHAR_HANDSHAKE_UUID: MAX_HANDSHAKE_MESSAGE,
    CHAR_SECURE_RECORD_UUID: MAX_RECORD_MESSAGE,
    CHAR_MANAGEMENT_UUID: MAX_MANAGEMENT_MESSAGE,
}
_SHORT_TYPE = {"storage-cabinet": "CAB", "environmental-sensor": "ENV", "equipment-controller": "EQC"}


def advertised_name(device_type: str, device_id: str) -> str:
    """e.g. 'SLB1-CAB-1a2b3c4d': protocol version, type and truncated id only (§9.1)."""
    major = PROTOCOL_VERSION.split(".")[0]
    return f"SLB{major}-{_SHORT_TYPE.get(device_type, 'DEV')}-{device_id[:8]}"


class DeviceGattServer:
    def __init__(self, device: ProtectedDevice, *, max_notify_chunk: int = MAX_NOTIFY_CHUNK) -> None:
        self.device = device
        self.max_notify_chunk = max(MIN_ATT_PAYLOAD, max_notify_chunk)
        self._reassemblers = {
            uuid: Reassembler(max_message_size=limit) for uuid, limit in _WRITE_LIMITS.items()
        }
        self._handlers: dict[str, Callable[[bytes], Outgoing]] = {
            CHAR_HANDSHAKE_UUID: device.on_handshake_message,
            CHAR_SECURE_RECORD_UUID: device.on_record_message,
            CHAR_MANAGEMENT_UUID: device.on_management_message,
        }
        self._max_seen = 0

    # Characteristic UUIDs arrive in different casings depending on the backend
    @staticmethod
    def _norm(uuid: str) -> str:
        return str(uuid).lower()

    @property
    def notify_chunk_size(self) -> int:
        return min(self.max_notify_chunk, max(MIN_ATT_PAYLOAD, self._max_seen))

    def handle_read(self, char_uuid: str) -> bytes:
        if self._norm(char_uuid) == CHAR_PUBLIC_STATUS_UUID:
            return self.device.public_status()
        return b""  # write/notify-only characteristics never leak data on read

    def handle_write(self, char_uuid: str, data: bytes) -> list[tuple[str, bytes]]:
        """Process one GATT write; return notification fragments to emit, in order."""
        uuid = self._norm(char_uuid)
        reasm = self._reassemblers.get(uuid)
        if reasm is None:
            return []
        try:
            complete = reasm.feed(bytes(data))
        except FramingError as exc:
            self.device.metrics.framing_errors += 1
            log.warning("Fragment rejected on %s: %s", uuid[:8], exc.reason_code)
            return []
        self._max_seen = max(self._max_seen, reasm.largest_fragment_seen)
        if complete is None:
            return []
        try:
            outgoing = self._handlers[uuid](complete)
        except Exception:  # noqa: BLE001 - a handler bug must never crash the GATT callback
            log.exception("Unhandled error processing message on %s", uuid[:8])
            return []
        return self.fragment_outgoing(outgoing)

    def fragment_outgoing(self, outgoing: Outgoing) -> list[tuple[str, bytes]]:
        frags: list[tuple[str, bytes]] = []
        for uuid, payload in outgoing:
            limit = _WRITE_LIMITS.get(uuid, MAX_HANDSHAKE_MESSAGE)
            try:
                for f in fragment(payload, chunk_size=self.notify_chunk_size, max_message_size=limit):
                    frags.append((uuid, f))
            except FramingError as exc:
                log.error("Cannot fragment outgoing message on %s: %s", uuid[:8], exc.reason_code)
        return frags

    def tick(self) -> list[tuple[str, bytes]]:
        for uuid, r in self._reassemblers.items():
            if r.expire_stale():
                self.device.metrics.framing_errors += 1
                log.warning("Incomplete message on %s timed out; discarded.", uuid[:8])
        return self.fragment_outgoing(self.device.tick())

    def on_disconnect(self) -> None:
        for r in self._reassemblers.values():
            r.reset()
            r.largest_fragment_seen = 0
        self._max_seen = 0
        self.device.on_disconnect()


class BlessPeripheral:
    """Runs a `DeviceGattServer` on a real BlueZ adapter (Linux) via `bless`"""

    def __init__(
        self,
        gatt: DeviceGattServer,
        *,
        adapter: str | None = None,
        require_ble_encryption: bool = False,
        notify_pacing_s: float = 0.004,
        tick_interval_s: float = 1.0,
        connection_poll_s: float = 2.0,
        on_tick: Callable[[], None] | None = None,
    ) -> None:
        self.gatt = gatt
        self.adapter = adapter
        self.require_ble_encryption = require_ble_encryption
        self.notify_pacing_s = notify_pacing_s
        self.tick_interval_s = tick_interval_s
        self.connection_poll_s = connection_poll_s
        self.on_tick = on_tick
        self._queue: asyncio.Queue[tuple[str, bytes]] = asyncio.Queue()
        self._server: Any = None

    def _enqueue(self, frags: list[tuple[str, bytes]]) -> None:
        for item in frags:
            self._queue.put_nowait(item)

    # bless callbacks run on the asyncio loop thread (dbus-next), so no locking needed
    def _on_read(self, characteristic: Any, **_: Any) -> bytearray:
        return bytearray(self.gatt.handle_read(str(characteristic.uuid)))

    def _on_write(self, characteristic: Any, value: Any, **_: Any) -> None:
        self._enqueue(self.gatt.handle_write(str(characteristic.uuid), bytes(value)))

    async def _notify_pump(self) -> None:
        while True:
            uuid, frag = await self._queue.get()
            char = self._server.get_characteristic(uuid)
            if char is None:
                continue
            char.value = bytearray(frag)
            self._server.update_value(SERVICE_UUID, uuid)
            await asyncio.sleep(self.notify_pacing_s)

    async def _housekeeping(self) -> None:
        connected = False
        last_poll = 0.0
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(self.tick_interval_s)
            self._enqueue(self.gatt.tick())
            if loop.time() - last_poll >= self.connection_poll_s:
                last_poll = loop.time()
                try:
                    now_connected = bool(await self._server.is_connected())
                except Exception:  # noqa: BLE001
                    now_connected = connected
                if connected and not now_connected:
                    log.info("BLE central disconnected.")
                    self.gatt.on_disconnect()
                    while not self._queue.empty():
                        self._queue.get_nowait()
                elif now_connected and not connected:
                    log.info("BLE central connected.")
                connected = now_connected
            if self.on_tick is not None:
                self.on_tick()

    async def run(self, stop_event: asyncio.Event | None = None) -> None:
        from bless import (  # imported lazily: tests and non-BLE hosts do not need bless
            BlessServer,
            GATTAttributePermissions,
            GATTCharacteristicProperties,
        )

        dev = self.gatt.device.identity
        name = advertised_name(dev.device_type, dev.device_id)
        kwargs = {"adapter": self.adapter} if self.adapter else {}
        server = BlessServer(name=name, loop=asyncio.get_running_loop(), **kwargs)
        server.read_request_func = self._on_read
        server.write_request_func = self._on_write
        self._server = server

        P, A = GATTCharacteristicProperties, GATTAttributePermissions
        rperm = A.read_encryption_required if self.require_ble_encryption else A.readable
        wperm = A.write_encryption_required if self.require_ble_encryption else A.writeable

        await server.add_new_service(SERVICE_UUID)
        for uuid in (CHAR_HANDSHAKE_UUID, CHAR_SECURE_RECORD_UUID, CHAR_MANAGEMENT_UUID):
            await server.add_new_characteristic(SERVICE_UUID, uuid, P.write | P.notify, None, rperm | wperm)
        # Public status must stay readable without pairing so clients can discover it.
        await server.add_new_characteristic(SERVICE_UUID, CHAR_PUBLIC_STATUS_UUID, P.read, None, A.readable)

        await server.start()
        log.info("Advertising '%s' with service %s on %s", name, SERVICE_UUID, self.adapter or "default adapter")
        tasks = [asyncio.create_task(self._notify_pump()), asyncio.create_task(self._housekeeping())]
        try:
            if stop_event is None:
                await asyncio.Event().wait()
            else:
                await stop_event.wait()
        finally:
            for t in tasks:
                t.cancel()
            try:
                await server.stop()
            except Exception:  # noqa: BLE001
                pass
