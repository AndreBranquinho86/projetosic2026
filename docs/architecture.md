# Architecture — SecureLabBLE

SecureLabBLE is a proximity-access security platform for BLE-enabled laboratory resources. It treats Bluetooth Low Energy (BLE) strictly as an untrusted local transport and enforces independent identity validation, authenticated encrypted sessions, and local least-privilege authorization on every protected device.

## 1. System Components

| Component | Path | Responsibility |
|---|---|---|
| **Security Authority** *(offline)* | `authority/` | Root CA creation, X.509 certificate issuance (`user-client`, `device`, `gateway`, `policy-authority`), signed authorization grants, signed versioned policy and revocation bundles, and provisioning packages. Does **not** participate in normal BLE operations. |
| **Security Gateway** | `gateway/` | Registry of known devices and users with credential status, signed bundle verification with anti-rollback, automatic revocation propagation, minimal read-only HTTP/JSON distribution server (`127.0.0.1:8765`), and BLE Management push helper. Does **not** replace local enforcement on devices. |
| **Protected Device** | `device/` | BLE GATT peripheral (`bless`/BlueZ) exposing `Handshake`, `Secure Record`, `Public Status`, and `Management` characteristics. Acts as both **Policy Enforcement Point (PEP)** and final **Policy Decision Point (PDP)**. Emulates `storage-cabinet`, `environmental-sensor`, and `equipment-controller` resources with `normal`/`maintenance` modes and persistent anti-rollback state. |
| **User Client** | `client/` | Local user authentication (Scrypt password hashing with per-user salt, mandatory TOTP for `technician`, bounded retries, exponential backoff, lockout, explicit logout/zeroization), AES-256-GCM encryption at rest for user private keys and TOTP seeds, `bleak` BLE central client with bounded fragmentation, and interactive CLI (§18.1). |
| **Common Protocol** | `common/` | Shared cryptographic handshake (`ECDHE-P256`, `ECDSA-P256-SHA256`, `HKDF-SHA256`, HMAC-SHA-256 Finished confirmation), `AES-128-GCM` record protection, strict directional sequence numbers and replay protection, and adapters for both client and device. |
| **Attacks & Tests** | `attacks/`, `tests/` | Controlled attack demonstrations (§17) and automated unit/security/integration tests (`pytest`). |

## 2. Trust Boundaries and Data Flows

```mermaid
flowchart LR
    subgraph Z1["Zone 1: Offline Authority"]
        CA["Security Authority (authority/)<br/>Root CA + Policy-Signing Key"]
    end

    subgraph Z2["Zone 2: Administration"]
        GW["Security Gateway (gateway/)<br/>Registry + Distributor"]
    end

    subgraph Z3["Zone 3: User Workstation"]
        CL["User Client (client/)<br/>Local Auth (Scrypt + TOTP)<br/>Encrypted Key Store"]
    end

    subgraph Z4["Zone 4: Untrusted Transport"]
        BLE["BLE GATT Link<br/>(Untrusted Transport)"]
    end

    subgraph Z5["Zone 5: Protected Resource"]
        DEV["Protected Device (device/)<br/>PEP / PDP + Persistent State<br/>Resources (Cabinet / Sensor / Equipment)"]
    end

    CA -- "Offline provisioning:<br/>X.509 certs, grants,<br/>signed policy/revocation" --> GW
    CA -. "Offline provisioning:<br/>user cert, enc key, grant" .-> CL
    CA -. "Offline provisioning:<br/>device cert, key, CA, initial policy" .-> DEV
    GW -- "Signed bundles<br/>(HTTP sync / BLE Management)" --> BLE
    CL -- "Mutual Handshake +<br/>AES-128-GCM Records" --> BLE
    BLE -- "Fragmented GATT<br/>(!HHHH header)" --> DEV
```

### Trust Boundaries

1. **Offline Authority ↔ Operational Components:** The Root CA and policy-signing private keys stay offline and are never present in normal BLE traffic or committed to the repository. Compromise of a client, gateway, or device does not expose CA signing keys.
2. **User ↔ Client Local Authentication:** A local user must pass Scrypt password verification (and TOTP for `technician`) before the client decrypts the user's private key in memory.
3. **Client / Gateway ↔ BLE Link ↔ Protected Device:** Everything crossing BLE is treated as attacker-controlled. Devices independently validate certificates, handshake transcripts, record integrity, sequence numbers, signed grants, signed policies, and signed revocation bundles.
4. **Gateway ↔ Device (Offline Resilience):** Devices persist verified policies and revocation versions (`device_state.json`, atomic writes, `0600` on POSIX) so authorization keeps working when the Gateway is temporarily offline.

## 3. Defense-in-Depth Rationale

- **Layer 1 — Offline PKI & Provisioning:** Distinct X.509 profiles (`user-client`, `device`, `gateway`, `policy-authority`) with 128-bit non-MAC identifiers.
- **Layer 2 — Local User Authentication:** Per-user salted Scrypt, mandatory TOTP second factor for `technician`, encrypted keys at rest, backoff/lockout, zeroization on logout.
- **Layer 3 — Application-Layer Secure Session:** Mutually authenticated ephemeral ECDH handshake, role-separated HMAC Finished confirmation, `AES-128-GCM` records with direction-specific keys and strict sequence ordering.
- **Layer 4 — Local Authorization (PEP/PDP):** Default-deny RBAC combined with signed grants, certified roles, device mode (`normal`/`maintenance`), zone, and UTC time windows. High-risk actions (`unlock`, `start`, `maintenance-mode`, `configure-thresholds`) are never matched by `"*"` wildcards.
- **Layer 5 — Versioned Revocation & Anti-Rollback:** Signed revocation bundles invalidate certificates, identities, and individual grants; strictly increasing versions are persisted on both Gateway and Devices.
- **Layer 6 — Bounded Parsing & Fail-Closed Defaults:** Length-bounded fragmentation, strict JSON schemas (rejecting duplicates, unknown fields, and control characters), and explicit denial whenever policy, protocol, or trust material is missing or invalid.

## 4. Reference Deployment

A reference demonstration uses:
- One Security Gateway (`gateway/`),
- At least two Protected Devices (e.g., `storage-cabinet` and `environmental-sensor`),
- At least two user identities with different roles (`lab-operator` and `technician`),
- At least three BLE-capable hosts/adapters for the physical demonstration (§5, §19).

Optional extensions (audit log chaining, firewall rate limiting, NIDS/anomaly detection, quarantine mode, incident-response workflows) are intentionally out of scope for the core MVP.
