# Team Contributions — SecureLabBLE

> **Note:** Fill in each student's full name, student number, and final agreed percentage before submitting the ZIP archive (§22.8).

| Member | Student Number | Name | Component | Contribution (%) | Implemented Features |
|---|---|---|---|---|---|
| **Member 1** | `[TODO]` | `[TODO]` | Security Authority & PKI (`authority/`) | `[TODO %]` | Root CA creation, X.509 issuance and validation (`user-client`, `device`, `gateway`, `policy-authority`), signed grants, versioned policy & revocation bundles, user/device provisioning packages, encrypted PEM support for `client/cli.py`, and `tests/test_authority.py`. |
| **Member 2** | `[TODO]` | `João Silva` | Protected Devices & Access Control (`device/`) | `[TODO %]` | BLE GATT server (`bless`/BlueZ), bounded fragmentation (`device/framing.py`), `ProtectedDevice` lifecycle, local PEP/PDP RBAC + context enforcement, persistent anti-rollback state (`0600`), 3 emulated resources (`cabinet`, `environmental_sensor`, `equipment_controller`), §18.2 status panel, `attacks/privilege_violation/`, `docs/member2_measurements.md`, `tests/test_device_*.py`, `tests/test_authorization.py`. |
| **Member 3** | `126132` | `Martim Almeida` *(GitHub: `martimalmeida32`)* | User Client & Security Gateway (`client/`, `gateway/`) | **25%** | Local authentication (Scrypt + per-user salt, bounded retries, exponential backoff, temporary lockout, explicit logout/zeroization), mandatory TOTP with anti-replay for `technician`, AES-256-GCM encryption at rest for keys/TOTP, user & role management (128-bit IDs), `bleak` BLE client with bounded fragmentation and unsolicited close-record handling, §18.1 Client CLI wired to `common/` + `authority.pki`, Gateway device/user registry (RBAC, separation of duties), signed bundle verification with anti-rollback, minimal HTTP distribution server, §18.3 Gateway CLI, `tests/test_client_auth.py`, `tests/test_ble_client.py`, `tests/test_client_cli_wiring.py`, `tests/test_gateway.py`, `docs/` consolidation. |
| **Member 4** | `[TODO]` | `[TODO]` | Secure Session Protocol (`common/`) | `[TODO %]` | Mutually authenticated 5-message ECDHE-P256 handshake, downgrade-resistant negotiation, strict JSON codec, transcript-bound `grant_data`, HKDF-SHA-256 key derivation, role-separated HMAC-SHA-256 Finished confirmation, `AES-128-GCM` record layer with `2^20` per-direction cap, replay window, client and device adapters, `docs/member4_interfaces.md`, `docs/member4_security_review.md`, `tests/test_member4_*.py`. |
| **Total** | — | — | — | **100%** | — |

## Effort Deviations

*Report any deviations from equal contribution here (§2). If none, state: "No significant deviations from equal contribution."*
