"""SecureLabBLE lab for attack scripts and measurements (in memory or across two machines).

Everything here is real code from the project; by default only the radio is simulated:
  * a fresh throw-away PKI (root CA + policy authority) generated on every run with `authority/`;
  * a Protected Device provisioned from files through `device.main` (certificate chain,
    0600 private key, signed initial policy) with the real `common/` session protocol;
  * users with real X.509 certificates, real `SecureSessionAdapterImpl` and the real
    `SecureLabBleClient` from `client/`;
  * the client's `MockBleTransport` wired to the device's `DeviceGattServer`, so every
    message is fragmented and reassembled exactly as over BLE GATT.

`RemoteLab` makes the radio real too: the device runs on another machine with
`python -m device.main run` and the clients reach it over BLE (see `create_two_machine_setup`).

Nothing is written outside the directory given to `Lab` and no key is ever reused.
Certificates, grants and the policy are produced with Member 1's `authority/` code, and the
client's trust callback uses its certificate validation (profile, identity, dates, roles).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import asyncio
import secrets
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from authority.pki import certificate_identity, create_ca, issue_certificate, validate_certificate
from authority.signed_objects import sign_authorization_grant, sign_policy
from client.ble_client import BleakTransport, BleClientError, MockBleTransport, SERVICE_UUID, SecureLabBleClient
from client.models import AuthSession, DiscoveredDevice, Role
from common.handshake import SecureSessionAdapterImpl
from device.ble_server import DeviceGattServer, advertised_name
from device.constants import CHAR_PUBLIC_STATUS_UUID
from device.device_manager import ProtectedDevice
from device.main import build_device, load_config
from device.signed_objects import canonical_json_bytes

REPO = Path(__file__).resolve().parent.parent
SESSION_PROTOCOL = "common.handshake:create_device_protocol"
UTC = timezone.utc


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def new_id() -> str:
    return secrets.token_hex(16)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


class LabAuthority:
    """Throw-away root CA and policy authority built with Member 1's `authority/` code."""

    def __init__(self) -> None:
        self.ca_key, self.ca_cert = create_ca("SecureLabBLE Lab Root CA", validity_days=30)
        self.authority_key, self.authority_cert = issue_certificate(
            self.ca_cert, self.ca_key, "policy-authority", "policy-authority", validity_days=30
        )

    @classmethod
    def load(cls, directory: Path) -> "LabAuthority":
        """Authority written by `create_two_machine_setup` (lab-only, unencrypted keys)."""
        self = cls.__new__(cls)
        d = Path(directory)
        self.ca_cert = x509.load_pem_x509_certificate((d / "ca.crt").read_bytes())
        self.authority_cert = x509.load_pem_x509_certificate((d / "policy-authority.crt").read_bytes())
        self.ca_key = serialization.load_pem_private_key((d / "ca.key").read_bytes(), password=None)
        self.authority_key = serialization.load_pem_private_key((d / "policy-authority.key").read_bytes(), password=None)
        return self

    def issue(self, identity: str, profile: str, *, roles: tuple[str, ...] = ()):
        return issue_certificate(self.ca_cert, self.ca_key, identity, profile, roles=roles, validity_days=30)

    def policy(self, version: int, payload: dict[str, Any]) -> dict[str, Any]:
        return sign_policy(self.authority_key, version=version, payload=payload)

    def grant(self, subject_cert: x509.Certificate, role: str, actions: list[str], *,
              device_types: list[str]) -> dict[str, Any]:
        """Official issuance path: refuses roles the certificate does not carry."""
        return sign_authorization_grant(
            self.authority_key, subject_certificate=subject_cert, trust_anchor=self.ca_cert,
            role=role, actions=actions, device_types=device_types,
        )

    def raw_grant(self, subject_id: str, role: str, actions: list[str], *, device_types: list[str]) -> dict[str, Any]:
        """Grant signed with the Authority key *outside* the official tool (misuse/bug).

        Only used by attack scenarios that show the device does not rely on the Authority's
        own issuance checks.
        """
        g = {
            "grant_format": 1, "grant_id": new_id(), "subject_id": subject_id,
            "issuer_id": "policy-authority", "role": role, "device_types": device_types,
            "device_ids": [], "actions": actions,
            "not_before": _iso(_now() - timedelta(minutes=5)),
            "not_after": _iso(_now() + timedelta(hours=8)), "policy_version": 1,
        }
        sig = self.authority_key.sign(canonical_json_bytes(g), ec.ECDSA(hashes.SHA256()))
        g["signature"] = base64.b64encode(sig).decode()
        return g

    def trust_peer(self, cert: x509.Certificate, role: str) -> str:
        """Client-side trust callback using the Authority's certificate validation."""
        validate_certificate(cert, self.ca_cert, "user-client" if role == "user-client" else "device")
        return certificate_identity(cert)


@dataclass
class LabUser:
    name: str
    role: str
    subject_id: str
    key_pem: bytes
    cert_pem: bytes
    totp_verified: bool
    cert: x509.Certificate

    def auth_session(self) -> AuthSession:
        role = Role(self.role)
        return AuthSession(
            session_id=new_id(), user_id=self.subject_id, username=self.name,
            active_role=role, available_roles=(role,), totp_verified=self.totp_verified,
            authenticated_at=time.time(), private_key_material=bytearray(self.key_pem),
        )


ATT_MAX_VALUE = 512  # largest attribute value a GATT write may carry (Bluetooth Core, ATT)


class LabBleakTransport(BleakTransport):
    """`client.ble_client.BleakTransport` with a cap on the fragment size.

    The client sizes fragments as MTU - 3. Windows reports MTUs up to 527, so fragments would
    exceed 512 bytes and BlueZ rejects the write with "Invalid Attribute Value Length".
    A smaller cap keeps every write inside one ATT packet when the reported MTU is not the one
    the link really uses.

    Each link is opened with the device object found by the scan, so no new scan runs before
    every connection (Windows stops finding the device after a few quick reconnections).
    With keep_link the BLE connection stays open when the client disconnects, so the next
    secure session (a full new handshake) runs over the same link. close_link() ends it.
    """

    def __init__(self, max_fragment: int = ATT_MAX_VALUE, keep_link: bool = False) -> None:
        super().__init__()
        self.max_fragment = min(max_fragment, ATT_MAX_VALUE)
        self.keep_link = keep_link
        self.links_opened = 0
        self._link_address: str | None = None
        self._seen: dict[str, Any] = {}  # address -> bleak BLEDevice from the last scan

    async def scan(self, service_uuid: str, timeout: float) -> list[DiscoveredDevice]:
        from bleak import BleakScanner

        found = await BleakScanner.discover(timeout=timeout, return_adv=True)
        return self._matching(found, service_uuid)

    def _matching(self, found: dict[str, Any], service_uuid: str) -> list[DiscoveredDevice]:
        out = []
        for addr, (dev, adv) in found.items():
            uuids = tuple(u.lower() for u in adv.service_uuids or [])
            if service_uuid.lower() in uuids:
                self._seen[str(addr)] = dev
                out.append(DiscoveredDevice(address=str(addr), name=dev.name or adv.local_name or "",
                                            rssi=adv.rssi, service_uuids=uuids))
        return out

    def _link_up(self) -> bool:
        return self._client is not None and bool(getattr(self._client, "is_connected", False))

    async def connect(self, address: str) -> None:
        if self.keep_link and self._link_address == address and self._link_up():
            return
        if self._client is not None:  # a link that dropped: release it before opening a new one
            await self.close_link()
        try:
            await self._open_link(address)
        except Exception:
            # the device object from the scan may be stale (bluez drops unseen devices):
            # the next attempt looks the device up again by address
            self._seen.pop(address, None)
            self._client = None
            raise
        self._link_address = address
        self.links_opened += 1

    async def _open_link(self, address: str) -> None:
        from bleak import BleakClient

        self._client = BleakClient(self._seen.get(address, address))
        await self._client.connect()

    async def disconnect(self) -> None:
        if self.keep_link and self._link_up():
            return
        await self.close_link()

    async def close_link(self) -> None:
        self._link_address = None
        try:
            await super().disconnect()
        finally:
            self._client = None

    async def get_mtu_payload_size(self) -> int:
        return min(await super().get_mtu_payload_size(), self.max_fragment)


class AdapterBleakTransport(LabBleakTransport):
    """`LabBleakTransport` pinned to one local adapter.

    The client's transport always uses the system's default adapter; on a machine with two
    adapters the lab needs the client on the one the device is *not* advertising from.
    """

    def __init__(self, adapter: str, max_fragment: int = ATT_MAX_VALUE, keep_link: bool = False) -> None:
        super().__init__(max_fragment, keep_link)
        self.adapter = adapter

    async def scan(self, service_uuid: str, timeout: float) -> list[DiscoveredDevice]:
        from bleak import BleakScanner

        found = await BleakScanner.discover(timeout=timeout, return_adv=True, bluez={"adapter": self.adapter})
        return self._matching(found, service_uuid)

    async def _open_link(self, address: str) -> None:
        from bleak import BleakClient, BleakScanner

        # use the device seen on this adapter: an address string alone would be resolved
        # on the default adapter
        device = self._seen.get(address) or await BleakScanner.find_device_by_address(
            address, timeout=10.0, bluez={"adapter": self.adapter})
        if device is None:
            raise BleClientError(f"Device {address} not found on {self.adapter}.", "BLE_DEVICE_NOT_FOUND")
        self._client = BleakClient(device, bluez={"adapter": self.adapter})
        await self._client.connect()


def write_device_package(root: Path, authority: LabAuthority, device_type: str, device_id: str, *,
                         name: str = "Lab-Device", adapter: str | None = None) -> Path:
    """Provisioning files for one device (certificate, 0600 key, signed policy, devices.json).

    Paths inside devices.json are relative, so the directory can be copied to another machine
    and started with `python -m device.main run --config <dir>/devices.json --device <name>`.
    """
    pki = root / "pki"
    pki.mkdir(parents=True, exist_ok=True)
    key, cert = authority.issue(device_id, "device")
    (pki / "ca.crt").write_bytes(_pem(authority.ca_cert))
    (pki / "policy-authority.crt").write_bytes(_pem(authority.authority_cert))
    (pki / "device.crt").write_bytes(_pem(cert))
    key_path = pki / "device.key"
    key_path.write_bytes(_key_pem(key))
    os.chmod(key_path, 0o600)
    rules = json.loads((REPO / "config" / "policies.example.json").read_text())
    rules.pop("_comment", None)
    (pki / "policy_v1.json").write_text(json.dumps(authority.policy(1, rules)))
    spec: dict[str, Any] = {
        "device_id": device_id, "name": name, "device_type": device_type,
        "zone": "lab-1", "cert": "pki/device.crt", "key": "pki/device.key",
        "ca_cert": "pki/ca.crt", "policy_authority_cert": "pki/policy-authority.crt",
        "initial_policy": "pki/policy_v1.json", "state_dir": "state",
    }
    if adapter:
        spec["adapter"] = adapter
    cfg_path = root / "devices.json"
    cfg_path.write_text(json.dumps({"session_protocol": SESSION_PROTOCOL, "devices": [spec]}, indent=2))
    return cfg_path


class _LabUsers:
    """User, grant and client helpers shared by the in-memory and the two-machine lab."""

    authority: LabAuthority
    device_type: str
    device_id: str
    transport: Any
    address: str
    mtu_payload: int | None
    device: ProtectedDevice | None

    def user(self, name: str, role: str, *, totp_verified: bool = True) -> LabUser:
        subject_id = new_id()
        key, cert = self.authority.issue(subject_id, "user-client", roles=(role,))
        return LabUser(name, role, subject_id, _key_pem(key), _pem(cert), totp_verified, cert)

    def grant(self, user: LabUser, actions: list[str]) -> dict[str, Any]:
        return self.authority.grant(user.cert, user.role, actions, device_types=[self.device_type])

    def raw_grant(self, user: LabUser, actions: list[str], *, role: str) -> dict[str, Any]:
        return self.authority.raw_grant(user.subject_id, role, actions, device_types=[self.device_type])

    def client(self, user: LabUser) -> SecureLabBleClient:
        adapter = SecureSessionAdapterImpl(certificate_pem=user.cert_pem, trust_peer=self.authority.trust_peer)
        return SecureLabBleClient(transport=self.transport, session_adapter=adapter)

    async def start(self) -> None:
        return None

    async def connect(self, user: LabUser, grant: dict[str, Any]) -> SecureLabBleClient:
        client = self.client(user)
        await client.connect_and_establish_session(self.address, user.auth_session(), grant_data=grant)
        return client


class Lab(_LabUsers):
    """One device provisioned in this process, reached through the simulated radio."""

    ADDRESS = "AA:BB:CC:00:00:01"

    def __init__(self, root: Path, *, device_type: str = "storage-cabinet", mtu_payload: int = 20) -> None:
        self.root = Path(root)
        self.authority = LabAuthority()
        self.device_type = device_type
        self.device_id = new_id()
        cfg_path = write_device_package(self.root, self.authority, device_type, self.device_id)
        dev_cfg, spec = load_config(cfg_path, self.device_id)
        self.device = build_device(dev_cfg, spec)
        self.device._on_event = None  # keep script output readable; events still go to logging
        self.gatt = DeviceGattServer(self.device)
        self.address = self.ADDRESS
        self.mtu_payload = mtu_payload
        self.transport = MockBleTransport(
            devices=[DiscoveredDevice(
                address=self.ADDRESS, name=advertised_name(device_type, self.device_id),
                rssi=-50, service_uuids=(SERVICE_UUID,),
            )],
            mtu_payload_size=mtu_payload,
            public_status_by_addr={self.ADDRESS: self.gatt.handle_read(CHAR_PUBLIC_STATUS_UUID)},
            on_write=lambda uuid, data: self.gatt.handle_write(uuid, data),
        )


# two machines: machine A runs the device (python -m device.main run), machine B runs the
# clients and reaches it over BLE
#   <dir>/device/    copied to machine A: device certificate, 0600 key, signed policy, devices.json
#   <dir>/attacker/  stays on machine B: throw-away CA and policy authority keys, device identity
# the authority keys are lab only, new on every setup, never committed or reused

SETUP_FILE = "lab.json"


def create_two_machine_setup(out: Path, *, device_type: str = "storage-cabinet",
                             device_adapter: str | None = None) -> dict[str, Any]:
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError(f"{out} already exists and is not empty")
    authority = LabAuthority()
    device_id = new_id()
    name = "Lab-Device"
    cfg_path = write_device_package(out / "device", authority, device_type, device_id,
                                    name=name, adapter=device_adapter)
    attacker = out / "attacker"
    attacker.mkdir(parents=True)
    for fname, key in (("ca.key", authority.ca_key), ("policy-authority.key", authority.authority_key)):
        path = attacker / fname
        path.write_bytes(_key_pem(key))
        os.chmod(path, 0o600)
    (attacker / "ca.crt").write_bytes(_pem(authority.ca_cert))
    (attacker / "policy-authority.crt").write_bytes(_pem(authority.authority_cert))
    info = {"device_id": device_id, "device_type": device_type, "device_name": name,
            "advertised_name": advertised_name(device_type, device_id), "config": str(cfg_path)}
    (attacker / SETUP_FILE).write_text(json.dumps(info, indent=2))
    return info


class RemoteLab(_LabUsers):
    """The device runs on another machine and is reached over real BLE from this one."""

    def __init__(self, setup_dir: Path, *, client_adapter: str | None = None, transport: Any = None,
                 reconnect_delay_s: float = 1.0, max_fragment: int = ATT_MAX_VALUE,
                 keep_link: bool = False) -> None:
        attacker = Path(setup_dir) / "attacker"
        info = json.loads((attacker / SETUP_FILE).read_text())
        self.authority = LabAuthority.load(attacker)
        self.device_type = info["device_type"]
        self.device_id = info["device_id"]
        self.advertised_name = info["advertised_name"]
        self.client_adapter = client_adapter
        self.device = None  # not in this process: evidence is on machine A's status panel
        self.address = ""
        self.mtu_payload = None  # negotiated by the BLE stack on each connection
        self.reconnect_delay_s = reconnect_delay_s
        self.restore_with: tuple[LabUser, dict[str, Any]] | None = None  # technician used to undo C2
        self.restored = "not attempted"
        self.connect_attempts = 3
        self.link_retries = 0  # handshakes repeated because the BLE link failed
        if transport is not None:  # tests only: an in-memory stand-in for the radio
            self.transport = transport
        else:
            self.transport = (AdapterBleakTransport(client_adapter, max_fragment, keep_link) if client_adapter
                              else LabBleakTransport(max_fragment, keep_link))

    async def start(self, *, scan_timeout: float = 5.0, attempts: int = 6) -> None:
        """Scan until the device from this setup is advertising."""
        for _ in range(attempts):
            found = [d for d in await self.transport.scan(SERVICE_UUID, scan_timeout)
                     if d.name == self.advertised_name]
            if found:
                self.address = found[0].address
                return
        raise RuntimeError(
            f"device '{self.advertised_name}' not found over BLE: is `python -m device.main run` "
            "running on the other machine with this setup's device/ directory?"
        )

    async def connect(self, user: LabUser, grant: dict[str, Any]) -> SecureLabBleClient:
        """Connect and run the handshake, retrying when the radio link fails.

        A retry only happens when no session exists yet, so no request has reached the device
        and no authorization decision can be repeated or hidden. Retries are counted in the report.
        """
        for attempt in range(1, self.connect_attempts + 1):
            if not getattr(self.transport, "keep_link", False) or attempt > 1:
                await asyncio.sleep(self.reconnect_delay_s)  # let the previous BLE link fully close
            try:
                client = await super().connect(user, grant)
            except Exception:
                if attempt == self.connect_attempts:
                    raise
                self.link_retries += 1
                continue
            self.mtu_payload = await self.transport.get_mtu_payload_size()
            return client
        raise AssertionError("unreachable")

    async def close(self) -> None:
        """End the BLE link kept open between sessions."""
        if hasattr(self.transport, "close_link"):
            await self.transport.close_link()
