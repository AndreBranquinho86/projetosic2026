"""Protected Device entry point.

    python -m device.main check  --config config/devices.json --device <id|name>
    python -m device.main run    --config config/devices.json --device <id|name> [-v]
    python -m device.main status --config config/devices.json --device <id|name> [--watch]

`check` validates provisioning (certificates, key permissions, signed policy) without BLE.
`run` starts the BLE GATT peripheral (Linux + BlueZ, via bless).
`status` renders the §18.2 panel from the status file a running device keeps updated.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass, field
import importlib
import json
import logging
import os
from pathlib import Path
import signal
import stat
import sys
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .ble_server import BlessPeripheral, DeviceGattServer
from .device_manager import DeviceIdentity, ProtectedDevice, SessionLimits
from .interface import render_status
from .resources import RESOURCE_CLASSES, create_resource
from .session_interface import DeviceSessionProtocol
from .signed_objects import (
    SignedObjectError,
    is_hex128,
    load_certificate,
    p256_public_key,
    verify_issued_by,
)
from .state_manager import DeviceStateManager, StateError, atomic_write_private_json

log = logging.getLogger("securelabble.device")
STATUS_FILE = "status.json"
KEY_PASSPHRASE_ENV = "SLB_DEVICE_KEY_PASSPHRASE"


class ProvisioningError(Exception):
    pass


@dataclass
class DeviceConfig:
    device_id: str
    name: str
    device_type: str
    cert: Path
    key: Path
    ca_cert: Path
    policy_authority_cert: Path
    state_dir: Path
    zone: str | None = None
    intermediate_certs: list[Path] = field(default_factory=list)
    initial_policy: Path | None = None
    initial_revocation: Path | None = None
    adapter: str | None = None
    require_ble_encryption: bool = False
    limits: SessionLimits = field(default_factory=SessionLimits)

    @classmethod
    def from_dict(cls, d: dict[str, Any], base: Path) -> "DeviceConfig":
        def p(key: str, required: bool = True) -> Path | None:
            v = d.get(key)
            if v in (None, ""):
                if required:
                    raise ProvisioningError(f"Missing config field '{key}'.")
                return None
            path = Path(os.path.expanduser(str(v)))
            return path if path.is_absolute() else (base / path)

        did = str(d.get("device_id", "")).lower()
        if not is_hex128(did):
            raise ProvisioningError("device_id must be a 128-bit hex identifier (32 hex chars).")
        dtype = d.get("device_type")
        if dtype not in RESOURCE_CLASSES:
            raise ProvisioningError(f"Unknown device_type {dtype!r}; expected one of {sorted(RESOURCE_CLASSES)}.")
        s = d.get("session") or {}
        try:
            limits = SessionLimits(
                idle_timeout_s=float(s.get("idle_timeout_s", SessionLimits.idle_timeout_s)),
                max_lifetime_s=float(s.get("max_lifetime_s", SessionLimits.max_lifetime_s)),
                handshake_timeout_s=float(s.get("handshake_timeout_s", SessionLimits.handshake_timeout_s)),
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise ProvisioningError(f"Invalid 'session' limits: {exc}") from exc
        if not all(0 < v < float("inf") for v in (
            limits.idle_timeout_s, limits.max_lifetime_s, limits.handshake_timeout_s
        )):
            raise ProvisioningError("Session limits must be positive, finite numbers of seconds.")
        zone = d.get("zone")
        if zone is not None and not isinstance(zone, str):
            raise ProvisioningError("'zone' must be a string.")
        return cls(
            device_id=did,
            name=str(d.get("name") or did[:8]),
            device_type=dtype,
            cert=p("cert"),  # type: ignore[arg-type]
            key=p("key"),  # type: ignore[arg-type]
            ca_cert=p("ca_cert"),  # type: ignore[arg-type]
            policy_authority_cert=p("policy_authority_cert"),  # type: ignore[arg-type]
            state_dir=p("state_dir"),  # type: ignore[arg-type]
            zone=zone,
            intermediate_certs=[
                Path(os.path.expanduser(x)) if Path(os.path.expanduser(x)).is_absolute() else base / x
                for x in d.get("intermediate_certs", [])
            ],
            initial_policy=p("initial_policy", required=False),
            initial_revocation=p("initial_revocation", required=False),
            adapter=d.get("adapter"),
            require_ble_encryption=bool(d.get("require_ble_encryption", False)),
            limits=limits,
        )


def _read_json(path: Path, what: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:  # ValueError covers JSONDecodeError
        raise ProvisioningError(f"Cannot read {what} '{path}': {exc}") from exc


def load_config(path: str | Path, selector: str) -> tuple[DeviceConfig, str | None]:
    cfg_path = Path(path)
    data = _read_json(cfg_path, "config")
    devices = data.get("devices") if isinstance(data, dict) else None
    if not isinstance(devices, list) or not all(isinstance(d, dict) for d in devices):
        raise ProvisioningError("Config must contain a 'devices' list of objects.")
    sel = selector.lower()
    for d in devices:
        if str(d.get("device_id", "")).lower() == sel or str(d.get("name", "")).lower() == sel:
            return DeviceConfig.from_dict(d, cfg_path.parent), data.get("session_protocol")
    raise ProvisioningError(f"Device '{selector}' not found in {cfg_path}.")


# ----------------------------------------------------------------------------- identity


def _check_private_file(path: Path) -> None:
    try:
        st = path.stat()
    except OSError as exc:
        raise ProvisioningError(f"Cannot access private key '{path}': {exc}") from exc
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ProvisioningError(
            f"Private key '{path}' is accessible by group/others (mode {oct(st.st_mode & 0o777)}). "
            f"Run: chmod 600 '{path}'"
        )


def _cert_mentions_id(cert: x509.Certificate, device_id: str) -> bool:
    values = [str(a.value).lower() for a in cert.subject]
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        values += [str(v).lower() for v in san.get_values_for_type(x509.UniformResourceIdentifier)]
        values += [str(v).lower() for v in san.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass
    return any(device_id in v for v in values)


def load_identity(cfg: DeviceConfig) -> DeviceIdentity:
    try:
        ca = load_certificate(cfg.ca_cert)
        cert = load_certificate(cfg.cert)
        intermediates = [load_certificate(p) for p in cfg.intermediate_certs]
        authority = load_certificate(cfg.policy_authority_cert)
    except SignedObjectError as exc:
        raise ProvisioningError(f"{exc} [{exc.reason_code}]") from exc

    # Device chain: device -> [intermediates...] -> root CA.
    chain = [cert, *intermediates]
    try:
        for child, parent in zip(chain, chain[1:] + [ca]):
            verify_issued_by(child, parent)
        _verify_any(authority, [ca, *intermediates])
        p256_public_key(authority)
    except SignedObjectError as exc:
        raise ProvisioningError(f"Certificate validation failed: {exc} [{exc.reason_code}]") from exc
    if not _cert_mentions_id(cert, cfg.device_id):
        raise ProvisioningError("Device certificate is not bound to the configured device_id.")

    _check_private_file(cfg.key)
    passphrase = os.environ.get(KEY_PASSPHRASE_ENV)
    try:
        key = serialization.load_pem_private_key(
            cfg.key.read_bytes(), password=passphrase.encode() if passphrase else None
        )
    except (TypeError, ValueError) as exc:
        raise ProvisioningError(f"Cannot load device private key: {exc}") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ProvisioningError("Device key must be ECDSA P-256.")
    pub = serialization.PublicFormat.SubjectPublicKeyInfo
    enc = serialization.Encoding.DER
    if key.public_key().public_bytes(enc, pub) != cert.public_key().public_bytes(enc, pub):
        raise ProvisioningError("Device private key does not match the device certificate.")

    return DeviceIdentity(
        device_id=cfg.device_id,
        name=cfg.name,
        device_type=cfg.device_type,
        zone=cfg.zone,
        certificate=cert,
        chain=chain,
        private_key=key,
        trust_anchor=ca,
        authority_cert=authority,
    )


def _verify_any(cert: x509.Certificate, issuers: list[x509.Certificate]) -> None:
    last: SignedObjectError | None = None
    for issuer in issuers:
        try:
            verify_issued_by(cert, issuer)
            return
        except SignedObjectError as exc:
            last = exc
    assert last is not None
    raise last


def load_session_protocol(spec: str | None) -> DeviceSessionProtocol | None:
    """`spec` = "package.module:factory". Missing spec -> None (handshakes fail closed)."""
    if not spec:
        return None
    module_name, _, attr = spec.partition(":")
    if not attr:
        raise ProvisioningError("session_protocol must look like 'module.path:factory'.")
    try:
        factory = getattr(importlib.import_module(module_name), attr)
    except (ImportError, AttributeError) as exc:
        raise ProvisioningError(f"Cannot load session protocol '{spec}': {exc}") from exc
    return factory()


def build_device(cfg: DeviceConfig, session_spec: str | None) -> ProtectedDevice:
    identity = load_identity(cfg)
    state = DeviceStateManager(cfg.state_dir, authority_key=p256_public_key(identity.authority_cert))
    try:
        state.load()
    except StateError as exc:
        raise ProvisioningError(
            f"Device state rejected ({exc.reason_code}): {exc}. "
            f"Refusing to start (fail-closed); re-provision {cfg.state_dir}."
        ) from exc
    for path in (cfg.initial_policy, cfg.initial_revocation):
        if path is None:
            continue
        res = state.apply_bundle(_read_json(Path(path), "provisioned bundle"))
        if res.accepted:
            log.info("Installed provisioned %s bundle v%s", res.bundle_type, res.version)
        elif res.reason_code != "BUNDLE_ROLLBACK_REJECTED":
            raise ProvisioningError(f"Provisioned bundle {path} rejected: {res.reason_code}")
    if state.policy is None:
        log.warning("No signed policy installed: every operation will be denied (NO_POLICY).")

    resource = create_resource(cfg.device_type)
    return ProtectedDevice(
        identity=identity,
        state=state,
        resource=resource,
        session_protocol=load_session_protocol(session_spec),
        limits=cfg.limits,
        on_event=lambda m: print(f"[{time.strftime('%H:%M:%S')}] {m}", flush=True),
    )


# ----------------------------------------------------------------------------- commands


def _write_status(device: ProtectedDevice, path: Path) -> None:
    try:
        atomic_write_private_json(path, device.status_snapshot())
    except OSError as exc:
        log.debug("Cannot write status file: %s", exc)


def cmd_check(cfg: DeviceConfig, spec: str | None) -> int:
    device = build_device(cfg, spec)
    print(render_status(device.status_snapshot()))
    print("Provisioning OK.")
    return 0


def cmd_run(cfg: DeviceConfig, spec: str | None, panel_interval: float) -> int:
    device = build_device(cfg, spec)
    if device.session_protocol is None:
        print("WARNING: no session_protocol configured — every handshake will be refused (fail-closed).")
    gatt = DeviceGattServer(device)
    status_path = cfg.state_dir / STATUS_FILE
    last_panel = [0.0]

    def on_tick() -> None:
        _write_status(device, status_path)
        if panel_interval > 0 and time.monotonic() - last_panel[0] >= panel_interval:
            last_panel[0] = time.monotonic()
            print(render_status(device.status_snapshot()), flush=True)

    peripheral = BlessPeripheral(
        gatt,
        adapter=cfg.adapter,
        require_ble_encryption=cfg.require_ble_encryption,
        on_tick=on_tick,
    )

    async def _main() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        await peripheral.run(stop)

    try:
        asyncio.run(_main())
    finally:
        device.on_disconnect()
        device.state.save()
        _write_status(device, status_path)
    return 0


def cmd_status(cfg: DeviceConfig, watch: bool) -> int:
    path = cfg.state_dir / STATUS_FILE
    while True:
        if not path.exists():
            print(f"No status file at {path}; is the device running?")
            return 1
        snap = _read_json(path, "status file")
        if watch:
            print("\033[2J\033[H", end="")
        print(render_status(snap))
        if not watch:
            return 0
        time.sleep(2)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m device.main", description="SecureLabBLE Protected Device")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("check", "run", "status"):
        sp = sub.add_parser(name)
        sp.add_argument("--config", required=True, help="devices JSON (see config/devices.example.json)")
        sp.add_argument("--device", required=True, help="device_id or name in the config")
        if name == "run":
            sp.add_argument("--panel-interval", type=float, default=30.0, help="seconds between status panels (0=off)")
        if name == "status":
            sp.add_argument("--watch", action="store_true")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        cfg, spec = load_config(args.config, args.device)
        if args.command == "check":
            return cmd_check(cfg, spec)
        if args.command == "run":
            return cmd_run(cfg, spec, args.panel_interval)
        return cmd_status(cfg, args.watch)
    except ProvisioningError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
