# Test and Measurement Report — SecureLabBLE

## 1. Automated Test Suite (`pytest`)

Run with:
```bash
python -m pytest -v
```

Coverage mapped to §20 mandatory test categories:

| Required Test Category (§20) | Test File(s) | Status |
|---|---|---|
| Valid and invalid certificate chains | `tests/test_authority.py`, `tests/test_member4_handshake_integration.py`, `tests/test_device_provisioning.py` | Covered |
| Expired and revoked certificates or grants | `tests/test_authority.py`, `tests/test_authorization.py`, `tests/test_device_manager.py`, `tests/test_member4_device_protocol.py` | Covered |
| Handshake transcript modification | `tests/test_member4_handshake_integration.py`, `tests/test_member4_protocol.py` | Covered |
| Different session keys in repeated handshakes | `tests/test_device_manager.py`, `docs/member2_measurements.md` (50/50 distinct fingerprints) | Covered |
| AEAD integrity failure | `tests/test_member4_protocol.py`, `tests/test_device_manager.py`, `tests/test_ble_client.py` | Covered |
| Duplicate and out-of-window sequence numbers | `tests/test_member4_protocol.py`, `tests/test_device_manager.py` | Covered |
| Fragmentation and malformed-length handling | `tests/test_ble_client.py`, `tests/test_device_framing.py`, `tests/test_device_integration.py` | Covered |
| Allowed and denied actions for every role | `tests/test_authorization.py`, `tests/test_device_manager.py`, `tests/test_gateway.py` | Covered |
| Policy and revocation rollback attempts | `tests/test_gateway.py`, `tests/test_device_state.py` | Covered |
| Local auth, Scrypt, TOTP anti-replay, backoff/lockout, logout zeroize | `tests/test_client_auth.py` | Covered |
| Unsolicited peer close / tampered record queued on client | `tests/test_ble_client.py` | Covered |

**Note on Windows vs. Linux:** On Windows, 4 tests in `tests/test_device_provisioning.py` and `tests/test_device_state.py` fail solely because Windows reports POSIX `st_mode` as `0o666` instead of `0o600`. On Linux/BlueZ, `chmod 0600` is enforced as intended.

*Re-run `python -m pytest -v` on the final merged repository (Linux/BlueZ) and paste the final pass count here before zipping.*

## 2. Controlled Attacks (§17, §22.7)

### Attack A — Privilege Violation (§17, case 6) — **COMPLETE**
- **Directory & Script:** `attacks/privilege_violation/run_attack.py`
- **Automated Test:** `tests/test_attack_privilege_violation.py`
- **Evidence:** `attacks/privilege_violation/evidence/run_mtu20.txt` (simulated radio, with the device panel); `attacks/privilege_violation/evidence/run_ble.txt` and `run_ble_device.txt` (real BLE between two machines: device on a Linux laptop with BlueZ, attacker on a Windows PC with bleak)
- **Attacker objective & prerequisites:** Legitimate `lab-operator` (Ana) holding a valid certificate and grant attempts to enable `maintenance-mode` (reserved for `technician`), bypassing all client-side checks.
- **Injected behaviors (A1–A7):** Direct request with own grant, edited grant keeping original signature, stolen `technician` grant, unpresented grant ID, overly broad wildcard grant (`"actions": ["*"]`), forged technician grant signed outside official Authority tooling against a `lab-operator` cert, and erroneous `lab-operator` grant including `maintenance-mode`. Controls C1 (`status` by Ana) and C2 (`maintenance-mode` by Rui with TOTP) verify legitimate functionality.
- **Expected prevention mechanisms:** Local PDP in `device/access_control.py`: `GRANT_ACTION_NOT_COVERED`, `GRANT_SIGNATURE_INVALID`, `GRANT_SUBJECT_MISMATCH`, `GRANT_NOT_PRESENTED`, `ROLE_NOT_CERTIFIED`, `POLICY_DENY`.
- **Observed result:** All 7 malicious attempts denied (`ATTACK BLOCKED`, exit code `0`); device remained in `normal` mode; both controls C1 and C2 succeeded. Same result over real BLE: 10 handshakes with no failures, 3 requests allowed and 7 denied, no integrity, replay or framing errors, maintenance switched back off at the end.
- **Residual risk:** A compromised `technician` endpoint holding an unlocked private key could legitimately enter maintenance mode until revoked.

### Attack B — Unauthorized Client (§17, case 1) — **PENDING (Teammate)**
- **Objective & prerequisites:** `[TODO]`
- **Exact injected input / behavior:** `[TODO]`
- **Expected prevention mechanism:** `[TODO]`
- **Observed result:** `[TODO]`
- **Evidence / trace / screenshot:** `[TODO]`
- **Residual risk:** `[TODO]`

### Attack C — Replay Attack (§17, case 2) — **PENDING (Teammate)**
- **Objective & prerequisites:** `[TODO]`
- **Exact injected input / behavior:** `[TODO]`
- **Expected prevention mechanism:** `[TODO]`
- **Observed result:** `[TODO]`
- **Evidence / trace / screenshot:** `[TODO]`
- **Residual risk:** `[TODO]`

## 3. Performance Measurements (§20)

Processing measurements from `docs/member2_measurements.md` (AMD Ryzen 7 5800H, Python 3.10.12, `cryptography` 51.0.1, 50 runs, median [p95, min, max]):

| Measurement | Result | Source |
|---|---|---|
| **BLE discovery and connection time (real radio)** | `[TODO — capture during physical BLE demo]` | Physical BLE test |
| Full secure handshake time (processing, 5 messages) | `3.01 ms` (p95 `3.23`, min `2.86`, max `3.97`) | `docs/member2_measurements.md` |
| Device CPU time per handshake | `1.35 ms` (p95 `1.48`, min `1.29`, max `2.17`) | `docs/member2_measurements.md` |
| Protected-command RTT (`status`, processing) | `0.31 ms` (p95 `0.40`, min `0.30`, max `1.31`) | `docs/member2_measurements.md` |
| Device CPU time per protected command | `0.16 ms` (p95 `0.20`, min `0.15`, max `0.55`) | `docs/member2_measurements.md` |
| Record overhead (`status` request) | `46 B` (`205 B` plaintext → `251 B` record; `30 B` header + `16 B` tag) | `docs/member2_measurements.md` |
| Record overhead (`status` response) | `46 B` (`123 B` plaintext → `169 B` record) | `docs/member2_measurements.md` |
| Total GATT air overhead at 20 B payload (`status` req) | `21 fragments`, `419 B` (`+214 B` / `104%` vs plaintext) | `docs/member2_measurements.md` |
| Total GATT air overhead at 64 B payload (`status` req) | `5 fragments`, `291 B` (`+86 B` / `42%` vs plaintext) | `docs/member2_measurements.md` |
| Total GATT air overhead at 182–244 B payload (`status` req) | `2 fragments`, `267 B` (`+62 B` / `30%` vs plaintext) | `docs/member2_measurements.md` |
| Device session-state memory | `~6.4 KiB` per active session (max 1 concurrent session) | `docs/member2_measurements.md` |
