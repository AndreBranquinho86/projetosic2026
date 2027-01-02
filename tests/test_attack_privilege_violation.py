"""The privilege-violation attack script must keep reporting every attempt as blocked."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys

import pytest

from _lab_env import SETUP_FILE, LabBleakTransport
from client.ble_client import MockBleTransport, SERVICE_UUID
from client.models import DiscoveredDevice
from device.ble_server import DeviceGattServer
from device.constants import CHAR_PUBLIC_STATUS_UUID
from device.main import build_device, load_config

SCRIPT = Path(__file__).resolve().parent.parent / "attacks" / "privilege_violation" / "run_attack.py"


def _load():
    spec = importlib.util.spec_from_file_location("attack_privilege_violation", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # needed for @dataclass in a file-loaded module
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("mtu", [20, 185])
def test_privilege_violation_attack_is_blocked(tmp_path, capsys, mtu) -> None:
    attack = _load()
    out = tmp_path / "evidence.txt"
    assert attack.main(["--mtu", str(mtu), "--out", str(out)]) == 0
    text = out.read_text()
    assert "ATTACK BLOCKED" in text and "NOT BLOCKED" not in text
    assert "7/7 privilege-escalation attempts blocked" in text
    assert "ATTACK BLOCKED" in capsys.readouterr().out


def _remote_device(setup: Path):
    """What machine A does with the copied device/ directory, with the radio kept in memory"""
    info = json.loads((setup / "attacker" / SETUP_FILE).read_text())
    cfg, spec = load_config(setup / "device" / "devices.json", info["device_name"])
    device = build_device(cfg, spec)
    gatt = DeviceGattServer(device)
    addr = "AA:BB:CC:00:00:42"
    transport = MockBleTransport(
        devices=[DiscoveredDevice(address=addr, name=info["advertised_name"], rssi=-40,
                                  service_uuids=(SERVICE_UUID,))],
        mtu_payload_size=20,
        public_status_by_addr={addr: gatt.handle_read(CHAR_PUBLIC_STATUS_UUID)},
        on_write=lambda uuid, data: gatt.handle_write(uuid, data),
    )
    return device, transport


def test_two_machine_setup_and_remote_attack(tmp_path, capsys) -> None:
    attack = _load()
    setup = tmp_path / "lab"
    assert attack.main(["--setup", str(setup)]) == 0
    assert "Lab-Device" in capsys.readouterr().out
    # device half has no authority key, and every key file is owner only
    device_files = {p.name for p in (setup / "device").rglob("*") if p.is_file()}
    assert "device.key" in device_files and not {"ca.key", "policy-authority.key"} & device_files
    if os.name == "posix":  # windows does not keep posix permission bits
        for key in (setup / "device" / "pki" / "device.key", setup / "attacker" / "ca.key",
                    setup / "attacker" / "policy-authority.key"):
            assert stat.S_IMODE(os.stat(key).st_mode) == 0o600
    with pytest.raises(FileExistsError):
        attack.main(["--setup", str(setup)])

    device, transport = _remote_device(setup)
    steps, lab = asyncio.run(attack.run_remote(setup, transport=transport, reconnect_delay_s=0))
    text, success = attack.report(steps, lab)
    assert success, text
    assert "7/7 privilege-escalation attempts blocked" in text
    assert "normal (confirmed by C2)" in text
    # the technician left the device as it was found
    assert lab.restored == "allowed OK" and device.state.mode == "normal"
    assert device.metrics.requests_denied == 7 and device.metrics.requests_allowed == 3


def test_remote_attack_is_inconclusive_if_mode_cannot_be_confirmed(tmp_path, capsys) -> None:
    # across machines the mode is only proven by c2, a device already in maintenance must not pass
    attack = _load()
    setup = tmp_path / "lab"
    attack.main(["--setup", str(setup)])
    device, transport = _remote_device(setup)
    device.state.set_mode("maintenance")
    steps, lab = asyncio.run(attack.run_remote(setup, transport=transport, reconnect_delay_s=0))
    text, success = attack.report(steps, lab)
    assert not success and "ATTACK SUCCEEDED OR TEST INCONCLUSIVE" in text
    assert "unconfirmed" in text


class _FakeBleakClient:
    """Stands in for bleak's BleakClient: one BLE link to the device's GATT server"""

    def __init__(self, gatt: DeviceGattServer, mtu_size: int) -> None:
        self.gatt, self.mtu_size, self.is_connected = gatt, mtu_size, True
        self.writes: list[int] = []
        self._callbacks = {}

    async def write_gatt_char(self, uuid, data, response=True):
        self.writes.append(len(data))
        for char, chunk in self.gatt.handle_write(uuid, bytes(data)):
            if char in self._callbacks:
                self._callbacks[char](None, bytearray(chunk))

    async def start_notify(self, uuid, callback):
        self._callbacks[uuid] = callback

    async def stop_notify(self, uuid):
        self._callbacks.pop(uuid, None)

    async def read_gatt_char(self, uuid):
        return self.gatt.handle_read(uuid)

    async def disconnect(self):
        if self.is_connected:
            self.is_connected = False
            self.gatt.on_disconnect()


class _FakeRadio(LabBleakTransport):
    """The lab's real transport code, with bleak replaced by the fake client above"""

    def __init__(self, gatt, name, *, mtu_size, max_fragment, keep_link):
        super().__init__(max_fragment, keep_link)
        self.gatt, self.name, self.mtu_size = gatt, name, mtu_size
        self.clients: list[_FakeBleakClient] = []

    async def scan(self, service_uuid, timeout):
        return [DiscoveredDevice(address="AA:BB:CC:00:00:43", name=self.name, rssi=-40,
                                 service_uuids=(SERVICE_UUID,))]

    async def _open_link(self, address):
        self._client = _FakeBleakClient(self.gatt, self.mtu_size)
        self.clients.append(self._client)


def _fake_radio(setup: Path, **kw):
    info = json.loads((setup / "attacker" / SETUP_FILE).read_text())
    cfg, spec = load_config(setup / "device" / "devices.json", info["device_name"])
    device = build_device(cfg, spec)
    return device, _FakeRadio(DeviceGattServer(device), info["advertised_name"], **kw)


def test_remote_attack_runs_every_session_over_one_ble_link(tmp_path) -> None:
    attack = _load()
    setup = tmp_path / "lab"
    attack.main(["--setup", str(setup)])
    # windows reports an mtu of 527: writes must still fit the 512 byte attribute limit
    device, radio = _fake_radio(setup, mtu_size=527, max_fragment=512, keep_link=True)
    steps, lab = asyncio.run(attack.run_remote(setup, transport=radio, reconnect_delay_s=0, keep_link=True))
    text, success = attack.report(steps, lab)
    assert success, text
    assert radio.links_opened == 1 and "on 1 BLE link(s)" in text
    assert device.metrics.handshakes_ok == 10 and lab.restored == "allowed OK"
    assert max(radio.clients[0].writes) <= 512
    assert not radio.clients[0].is_connected  # the link is closed at the end


def test_remote_attack_reopens_the_link_when_it_drops(tmp_path) -> None:
    attack = _load()
    setup = tmp_path / "lab"
    attack.main(["--setup", str(setup)])
    device, radio = _fake_radio(setup, mtu_size=247, max_fragment=20, keep_link=True)
    original = radio.connect

    async def connect_then_drop(address):
        await original(address)
        if radio.links_opened == 1 and device.metrics.handshakes_ok == 3:
            await radio.clients[-1].disconnect()  # radio lost between sessions

    radio.connect = connect_then_drop
    steps, lab = asyncio.run(attack.run_remote(setup, transport=radio, reconnect_delay_s=0))
    text, success = attack.report(steps, lab)
    assert success, text
    assert radio.links_opened >= 2 and lab.link_retries >= 1
    assert max(w for c in radio.clients for w in c.writes) <= 20


def test_remote_attack_opens_a_new_link_per_session_by_default(tmp_path) -> None:
    attack = _load()
    setup = tmp_path / "lab"
    attack.main(["--setup", str(setup)])
    device, radio = _fake_radio(setup, mtu_size=247, max_fragment=20, keep_link=False)
    steps, lab = asyncio.run(attack.run_remote(setup, transport=radio, reconnect_delay_s=0))
    text, success = attack.report(steps, lab)
    assert success, text
    assert radio.links_opened == 10 and all(not c.is_connected for c in radio.clients)


def test_a_failed_link_forgets_the_scanned_device(tmp_path) -> None:
    attack = _load()
    setup = tmp_path / "lab"
    attack.main(["--setup", str(setup)])
    device, radio = _fake_radio(setup, mtu_size=247, max_fragment=180, keep_link=False)
    radio._seen["AA:BB:CC:00:00:43"] = object()  # a stale device object from the scan
    opened = radio._open_link
    calls = []

    async def open_link(address):
        calls.append(radio._seen.get(address))
        if len(calls) == 1:
            raise OSError("device object no longer exists")
        await opened(address)

    radio._open_link = open_link
    steps, lab = asyncio.run(attack.run_remote(setup, transport=radio, reconnect_delay_s=0))
    text, success = attack.report(steps, lab)
    assert success, text
    assert calls[0] is not None and calls[1] is None  # retried without the stale object
    assert lab.link_retries == 1
