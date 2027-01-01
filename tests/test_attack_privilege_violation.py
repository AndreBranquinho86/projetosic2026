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

from _lab_env import SETUP_FILE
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
