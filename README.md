# SecureLabBLE

**Secure Proximity Access to Laboratory Valuables**

Final project for **Security in Informatics and Communications (SIC)** — 2026/2027.

## 1. Project Overview

SecureLabBLE is a secure proximity-access platform for BLE-enabled laboratory devices (`storage-cabinet`, `environmental-sensor`, and `equipment-controller`). It treats BLE strictly as an untrusted local transport and enforces:

- Offline X.509 PKI provisioning with 128-bit non-MAC identifiers (`authority/`)
- Local user authentication (salted Scrypt password hashing, mandatory TOTP for `technician`, encrypted keys at rest, backoff/lockout, logout zeroization) (`client/`)
- Mutually authenticated ephemeral-key sessions (`ECDHE-P256`, `ECDSA-P256-SHA256`, `HKDF-SHA256`, HMAC-SHA-256 Finished confirmation) (`common/`)
- Authenticated encryption (`AES-128-GCM`), directional sequence numbers, replay protection, and bounded BLE GATT fragmentation (`common/`, `client/`, `device/`)
- Local RBAC + context authorization (PEP/PDP) using signed grants and signed policies (`device/`)
- Signed, versioned policy and revocation distribution with persistent anti-rollback (`gateway/`, `device/`)

All mandatory requirements are prioritized; optional extensions (audit chaining, firewall rate limiting, NIDS, quarantine, incident response) are not implemented.

## 2. Repository Structure

| Path | Description |
|---|---|
| `authority/` | Offline Security Authority: Root CA, X.509 certificates, grants, signed policy/revocation bundles, provisioning |
| `gateway/` | Security Gateway: device/user registry (RBAC), signed bundle verification, anti-rollback, HTTP sync & BLE Management push |
| `device/` | Protected BLE Device (`bless`/BlueZ): GATT server, local PEP/PDP, persistent anti-rollback state, 3 emulated resources |
| `client/` | User Client (`bleak`): local auth, Scrypt + TOTP, encrypted key store, BLE client, interactive CLI (§18.1) |
| `common/` | Shared protocol: ECDHE-P256 handshake, HKDF-SHA-256, AES-128-GCM record layer, replay window |
| `attacks/` | Controlled attack scripts and evidence (§17) |
| `tests/` | Automated unit, security, and integration tests (`pytest`) |
| `config/` | Non-secret example configurations (`devices.example.json`, `policies.example.json`, `users.example.json`) |
| `docs/` | Architecture, threat model, protocol, PKI/policy, security analysis, test report, contributions, limitations |

## 3. Documentation (§22)

- [Architecture](docs/architecture.md)
- [Threat Model & Relay/RSSI Analysis](docs/threat_model.md)
- [Protocol Specification](docs/protocol.md)
- [PKI and Policy Specification](docs/pki_and_policy.md)
- [Security Analysis](docs/security_analysis.md)
- [Test & Measurement Report](docs/test_report.md) ([raw device measurements](docs/member2_measurements.md))
- [Team Contributions](docs/contributions.md)
- [Known Limitations](docs/limitations.md)
- Component integration contracts: [Member 2](docs/member2_interfaces.md) · [Member 3](docs/member3_interfaces.md) · [Member 4](docs/member4_interfaces.md) · [Member 4 Security Review](docs/member4_security_review.md)

## 4. Dependencies and Setup

**Hardware / OS assumptions:**
- Python 3.10+ (Linux with **BlueZ** recommended for real BLE peripheral + central roles; `client/` and `gateway/` also run on Windows for development/testing).
- Final physical demonstration (§5, §19): at least **three BLE-capable hosts or adapters** and at least **one real BLE GATT connection** (clocks synchronized within ±5 minutes).

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### External Libraries and Licenses (§19, §26)

| Library | License | Purpose |
|---|---|---|
| `cryptography` (`>=42`) | Apache-2.0 OR BSD-3-Clause | X.509, ECDSA P-256, ECDH P-256, HKDF-SHA-256, AES-128/256-GCM, Scrypt |
| `bleak` | MIT | Cross-platform BLE GATT central client |
| `bless` | MIT | BLE GATT peripheral server (BlueZ/Linux) |
| `pyotp` | MIT | RFC 6238 TOTP second-factor authentication |
| `pytest`, `pytest-asyncio` | MIT | Automated test suite |

## 5. Running the Automated Tests

```bash
python -m pytest -v
```

*(Note: on Windows, 4 tests in `test_device_provisioning.py` and `test_device_state.py` fail only because Windows does not enforce POSIX `0600` file-mode bits; run on Linux/BlueZ for full verification.)*

## 6. Reproducible Final Demonstration (§23)

Keep all generated keys, certificates, and stores **outside** the Git repository (e.g., `~/.securelabble/`).

1. **Provision a fresh device and two users (`lab-operator` and `technician`)** using `authority/cli.py`:
   - Follow the exact provisioning commands in [`authority/README.md`](authority/README.md) to create the CA, `policy-authority`, `policy_v1.json`, `Cabinet-A` (`devices.json`), `alice` (`lab-operator` + grant for `status`/`unlock`/`lock`), and `rui` (`technician` + grant for `maintenance-mode`).
   - Register the users locally in `client/cli.py` (`user-create`, `user-attach`) and register the device/users + publish `policy_v1.json` in `gateway/cli.py`.
2. **Start the Protected Device (Linux/BlueZ host)** and optional status panel (§18.2):
   ```bash
   SLB_DEVICE_KEY_PASSPHRASE="<passphrase>" python -m device.main run --config ~/.securelabble/pki/devices/cabinet-a/devices.json --device Cabinet-A --panel-interval 5
   ```
3. **Lab Operator login & allowed low-risk operation** (in Client host):
   ```bash
   python -m client.cli interactive --ca-cert ~/.securelabble/pki/ca.crt --authority-cert ~/.securelabble/pki/policy-authority/certificate.crt
   ```
   Run: `login alice` → `scan` → `select 0` → `connect` → `op storage-cabinet unlock <grant_id>`. Expect `ALLOWED`.
4. **Denied operation for Lab Operator:**
   Run: `op storage-cabinet maintenance-mode <grant_id> {"enable":true}`. Expect `DENIED` (`GRANT_ACTION_NOT_COVERED` / `POLICY_DENY`).
5. **Technician operation with required TOTP second factor:**
   Run `logout` → `login rui` (password + 6-digit TOTP) → `connect` → `op storage-cabinet maintenance-mode <grant_id> {"enable":true}`. Expect `ALLOWED`.
6. **Two sessions showing distinct key fingerprints (no raw keys exposed):**
   Compare `key_fp=` printed after `connect` across two separate `connect`/`disconnect` cycles (both client and device panels display distinct 16-hex fingerprints).
7. **Replayed protected command rejection:**
   Run the replay attack demonstration in `attacks/` (and verify `REQUEST_REPLAYED` / `REPLAY_DETECTED`).
8. **Revocation and subsequent denial:**
   Sign `revocation_v1.json` with `python -m authority.cli sign-revocations`, publish it in `gateway/cli.py publish`, push/apply it to the device via `Management`, and verify that the revoked identity/grant is immediately denied.

## 7. Security Notice

Private keys, passwords, TOTP secrets, reusable credentials, and live demonstration stores must **never** be committed to Git or packaged inside the final submission ZIP. This project is an educational prototype and is not intended for production deployment.
