# Security Gateway

## Purpose

The Security Gateway manages the registry of known protected devices and users, tracks credential statuses, verifies signed policy and revocation bundles with anti-rollback protection, and provides minimal distribution over HTTP/JSON and BLE Management push (§5, §7.4, §18.3).

## Modules

- `models.py` — Device/user registry models, `SignedBundle` envelope, canonical JSON serializer, and 128-bit ID validator.
- `verifier.py` — Fail-closed ECDSA P-256 + SHA-256 verification, X.509 certificate inspection (optional CA chain check), expiry validation, and strict anti-rollback (`version > current_version`).
- `registry.py` — Persistent JSON registry with least-privilege admin role checks and automatic revocation propagation.
- `distributor.py` — Signed bundle publication, version history, BLE Management push helper, and minimal read-only stdlib HTTP server (`127.0.0.1:8765` by default).
- `cli.py` — Gateway CLI displaying registered devices, credential statuses, and current policy/revocation versions (§18.3).

## Quick Usage

```bash
# Register a protected device
python -m gateway.cli register-device \
  --id 11112222333344445555666677778888 \
  --name "Storage Cabinet 1" \
  --type storage-cabinet \
  --cert /path/to/cabinet.crt \
  --ca-cert /path/to/ca.crt \
  --ble-address AA:BB:CC:DD:EE:01

# Publish a signed policy or revocation bundle (anti-rollback enforced)
python -m gateway.cli --authority-key /path/to/authority.crt publish /path/to/policy_v1.json --type policy
python -m gateway.cli --authority-key /path/to/authority.crt publish /path/to/revocation_v1.json --type revocation

# Inspect gateway status (§18.3)
python -m gateway.cli status

# Start minimal read-only HTTP distribution server
python -m gateway.cli serve --host 127.0.0.1 --port 8765
```

Endpoints exposed by `serve`:
- `GET /health`
- `GET /status`
- `GET /policy/latest`
- `GET /revocation/latest`
- `GET /devices`

## Security Requirements

- The Gateway does **not** replace local authorization enforcement on protected devices (§11.2).
- Protected devices remain able to enforce previously issued policies while temporarily offline (§3).
- Signed bundles must verify against the Authority's ECDSA P-256 public key and strictly increase version numbers (rollbacks rejected).
- Registry mutations and bundle publishing are restricted to authorized admin roles (`gateway-admin`, `incident-responder`), enforcing separation of duties (§11.3).

## Responsible Member

Member 3 — User Client & Security Gateway

## Development Status

Implemented (ready for integration with `authority/` signing tools and `device/` Management characteristic).
