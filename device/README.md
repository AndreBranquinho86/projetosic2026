# Protected Device

## Purpose

BLE GATT peripheral that emulates protected laboratory resources and **enforces authorization locally**:
the device is both the Policy Enforcement Point and the final Policy Decision Point (§11.2).

## Modules

- `constants.py`: GATT UUIDs (shared with `client/`), limits, roles, high-risk actions, stable reason codes.
- `framing.py`: bounded, fail-closed fragmentation and reassembly (wire-compatible with `client/ble_client.py`).
- `ble_server.py`: `DeviceGattServer` (transport-agnostic GATT logic) and `BlessPeripheral` (BlueZ via `bless`).
- `session_interface.py`: sans-IO contract for the secure session protocol from `common/` (Member 4).
- `device_manager.py`: `ProtectedDevice` core: session lifecycle (idle timeout, lifetime, rekey, revocation),
  request validation (size, schema, freshness, request-id replay cache), authorization, execution, management, metrics.
- `access_control.py`: RBAC + signed grant + signed policy + context (mode, time window, zone). Default deny.
- `signed_objects.py`: local verification of signed policy/revocation bundles and authorization grants; certificate checks.
- `state_manager.py`: persistent state (`0600`, atomic writes), anti-rollback that survives restarts, re-verification on load.
- `resources/`: `StorageCabinet` (status/unlock/lock, auto-relock), `EnvironmentalSensor`
  (read-current/read-history/configure-thresholds), `EquipmentController` (status/start/stop).
  `maintenance-mode` is a device-level action on every type.
- `interface.py` / `main.py`: §18.2 status panel and CLI.

## Usage

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# Validate provisioning (certificates, key permissions, signed policy) without BLE
.venv/bin/python -m device.main check --config ~/.securelabble/devices.json --device Cabinet-A

# Start the BLE peripheral (Linux + BlueZ)
.venv/bin/python -m device.main run --config ~/.securelabble/devices.json --device Cabinet-A

# §18.2 panel from another terminal
.venv/bin/python -m device.main status --config ~/.securelabble/devices.json --device Cabinet-A --watch
```

See `config/devices.example.json` and `config/policies.example.json`.

## Security notes

- Without a configured `session_protocol` (from `common/`), every handshake is refused (fail-closed).
- Without a valid signed policy, every operation is denied (`NO_POLICY`).
- Revoked identities lose their session immediately; revoked grants are denied on the next request.
- Integrity failures terminate the session; replayed records and request ids are rejected and counted.
- Unlocked cabinets and running equipment are never restored after a restart (fail-safe).

## Responsible member

João Silva(member 2): Protected Device & GATT Server. Integration contracts: [`docs/member2_interfaces.md`](../docs/member2_interfaces.md).

## Development status

Integrated with the rest of the system and tested end to end in memory: certificates, grants and the
signed policy from `authority/` (`python -m authority.cli provision-device` generates a ready-to-use
`devices.json` for this device), the real handshake and AES-GCM records from `common/`, and the real
`client/` and `gateway/` code. Advertising verified on a BlueZ adapter. The full session over the air is
part of the final demonstration.

Controlled attack owned by this component: `attacks/privilege_violation/`. Measurements: `docs/member2_measurements.md`.
