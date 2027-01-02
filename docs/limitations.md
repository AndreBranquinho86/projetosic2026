# Limitations and Known Weaknesses — SecureLabBLE

This document consolidates the known limitations across all four components (§22.9).

## 1. BLE Transport and Hardware Constraints

- **Single active BLE central (`device/`):** `bless` does not expose which central device wrote to a characteristic or the negotiated ATT MTU. Security identity therefore comes strictly from the verified X.509 certificate, never from BLE addresses. A new authenticated session replaces the previous one.
- **Notification chunk size inference (`device/`):** Because `bless` does not report MTU directly, notification fragment size is inferred from the largest fragment received from the client (capped at `244` bytes).
- **ATT read offset quirk (`device/`):** `bless` ignores read offsets for long reads. `Public Status` (≤ 89 bytes) fits in a single read once MTU ≥ 90 (BlueZ typically negotiates up to 517).
- **Minimum-MTU handshake bound (`client/` / `device/`):** With the minimum 20-byte ATT payload (12 useful bytes after the 8-byte `!HHHH` header) and `MAX_FRAGMENTS = 256`, messages are limited to `3072` bytes. Full certificate chains over minimum MTU require MTU negotiation above 23 bytes.
- **POSIX permission checks on Windows (`device/`):** `device/main.py` requires `0600` file permissions and `test_device_state.py` asserts `stat.S_IMODE == 0o600`. On Windows, `os.stat` reports `0o666`, causing those 4 POSIX-mode tests to fail even though they pass on Linux/BlueZ.

## 2. PKI and Authentication

- **Single-layer root CA (`authority/`):** Leaf certificates are issued directly from the self-signed root CA; an intermediate CA hierarchy is not implemented.
- **Provisional role encoding (`authority/` / `common/` / `device/`):** User roles are currently encoded as `OU=role:<role>` and identities in `CN` / `SAN URI`. A production PKI should define custom registered OIDs.
- **Local TOTP verification (`client/`):** TOTP is verified locally by the client before decrypting the technician's private key. The protected device cannot independently verify TOTP, so it relies on the assumption that only an authenticated technician can unlock that key.
- **Software key storage:** Private keys are protected with passphrases / AES-256-GCM and OS file permissions instead of hardware-backed TPMs, HSMs, or secure elements.
- **Single grant per handshake (`client/` / `common/`):** The client currently presents one `grant_data` object per handshake; presenting multiple grants requires extending the client interface.
- **Leaf-only `DeviceHello` (`common/`):** The device currently sends only its leaf certificate in `DeviceHello`; intermediate-CA chain delivery would be needed if an intermediate CA were introduced.

## 3. Availability, Relay, and Protocol Scope

- **Relay attacks:** Application-layer cryptography does not prevent real-time relay attacks; RSSI is informational only and is not a security defense (see `docs/threat_model.md`).
- **Bounded `request_id` cache (`device/`):** Replay cache keeps 4096 entries for 10 minutes. Primary replay defense relies on strict record-layer sequence numbers.
- **Clock synchronization:** Freshness checks (±300 s request window, certificate/grant/bundle validity) depend on synchronized system clocks across hosts.
- **Minimum Gateway distribution HTTP server (`gateway/`):** `gateway.cli serve` exposes a read-only stdlib HTTP server bound to `127.0.0.1` by default for online synchronization of already-signed bundles; it is not TLS-terminated because confidentiality is not required for public signed bundles and devices enforce all verification locally.
- **Optional extensions not implemented:** Tamper-evident hash-chained audit logs (§13), application firewall / rate limiting (§14), rule-based/behavioral NIDS (§15), incident-response workflow and quarantine mode (§16) are not implemented.

## 4. Integration / Demonstration Items Remaining

- **Physical BLE radio measurements:** Processing measurements (handshake, CPU, RTT, overhead, memory) are recorded in `docs/member2_measurements.md`. Real over-the-air BLE discovery and connection times must be captured during the physical lab demonstration and added to `docs/test_report.md`.
- **Two remaining attack scripts:** `attacks/privilege_violation/` is complete with evidence; the other two selected attacks (*Unauthorized Client* and *Replay Attack*) must be added by teammates before final submission.
