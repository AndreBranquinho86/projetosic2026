# Threat Model — SecureLabBLE

## 1. Protected Assets

1. **Authority CA and policy-signing private keys** (highest impact; kept strictly offline).
2. **Device and user private keys** (encrypted at rest; never committed to Git).
3. **Authorization policies, signed grants, and revocation bundles** (integrity, authenticity, and version freshness).
4. **Confidentiality and integrity of commands and responses** over BLE.
5. **Availability and safe state of laboratory resources** (e.g., cabinets remain locked and equipment stopped after restart/failure).
6. **Local user credentials and second-factor (TOTP) secrets**.

## 2. Attacker Model and Capabilities

An attacker is assumed to operate within radio range (or control a malicious BLE peer/client) and may:

- Scan BLE advertisements and connect to exposed GATT services (`Handshake`, `Secure Record`, `Public Status`, `Management`).
- Eavesdrop on, record, modify, inject, delay, reorder, and replay BLE fragments, handshake messages, encrypted records, or authorization grants.
- Present self-signed, expired, wrong-profile, or revoked certificates.
- Attempt protocol-version or cipher-suite downgrade during the handshake.
- Steal a previously valid authorization grant and present it from a different user identity.
- Flood a device with malformed fragments, oversized messages, invalid handshakes, or repeated authentication failures.
- Compromise one ordinary user account (e.g., `lab-operator`) and bypass all client-side UI checks (insider privilege-violation scenario).
- Roll back a previously signed policy or revocation bundle to an older version.

**Out of scope:** Breaking correctly implemented cryptographic primitives (`ECDSA-P256`, `ECDHE-P256`, `HKDF-SHA256`, `AES-128-GCM`, `Scrypt`, `SHA-256`) or extracting private keys from the offline Security Authority.

## 3. Trust Assumptions

- The offline Security Authority (`authority/`) runs on a trusted, isolated machine and generates valid fresh demonstration PKI material.
- System clocks across the Authority, Gateway, Client, and Protected Devices are synchronized within the 5-minute request freshness window (±300 s).
- The underlying operating system protects process memory and file ACLs (on Linux/BlueZ, `0600` file permissions are enforced for private keys and device state).
- Optional BLE link-layer pairing may be enabled as defense in depth, but is never trusted as the sole authentication mechanism.

## 4. Abuse Cases and Mitigations

| Abuse Case | Mechanism / Control | Where Enforced |
|---|---|---|
| Unauthorized client with self-signed or unknown cert | X.509 chain, validity, `BasicConstraints`, `KeyUsage`, `EKU`, and identity check; revocation callback invoked before accepting session. | `authority/pki.py`, `common/handshake.py`, `device/main.py` |
| Replayed encrypted record or stale request | Strict directional sequence numbers (`ReplayWindow`), `session_id` binding, unique `request_id` cache (4096 entries / 10 min), and ±5 min timestamp window. | `common/secure_record.py`, `common/replay_protection.py`, `device/device_manager.py` |
| Tampered ciphertext, tag, header, or handshake transcript | `AES-128-GCM` with record header as AAD; ECDSA P-256 signatures over full transcript + `grant_data`; HMAC-SHA-256 Finished confirmation. Integrity failures terminate the session. | `common/handshake.py`, `common/secure_record.py` |
| Protocol version / cipher-suite downgrade | Only version `"1.0"` and suite `ECDHE-P256_ECDSA-P256_AES-128-GCM_HKDF-SHA256` are accepted; selected values are inside the signed transcript and key schedule. | `common/constants.py`, `common/handshake.py` |
| Revoked certificate, identity, or grant | Signed, versioned revocation bundles (`revoked_ids`, `revoked_cert_fingerprints`, `revoked_cert_serials`, `revoked_grant_ids`); mid-session identity revocation closes active session immediately. | `gateway/distributor.py`, `device/state_manager.py`, `device/device_manager.py` |
| Policy or revocation rollback | Strictly increasing positive integer versions checked against persisted state (survives restart). | `gateway/verifier.py`, `device/state_manager.py` |
| Privilege violation / stolen grant | Local PDP checks `grant.subject_id == peer.subject_id`, certified X.509 role, signed policy rule, device mode, zone, UTC time window, and blocks `"*"` from matching high-risk actions. | `device/access_control.py`, `device/signed_objects.py` |
| Malformed/oversized BLE fragments | 8-byte `!HHHH` header, strict sequential order `0..total-1`, bounded `MAX_FRAGMENTS` (256), `MAX_MESSAGE_SIZE` (16 KiB), and reassembly timeout (10 s). | `client/ble_client.py`, `device/framing.py` |
| Local brute force on user client | Scrypt with random 16-byte per-user salt, bounded retries (5), exponential backoff, temporary lockout (60 s), no plaintext password/OTP logging. | `client/auth.py`, `client/crypto_storage.py` |
| Technician authentication bypass | Mandatory TOTP (RFC 6238) with local time-step anti-replay before unlocking the technician's private key. | `client/totp_manager.py`, `client/auth.py` |
| Unsolicited close / tampered record queued on client | Client drains and validates queued records before every `send_operation()` and fails closed on close/integrity errors. | `client/ble_client.py` |
| Gateway privilege escalation | Separation of duties (§11.3): only `gateway-admin` and `incident-responder` can mutate registry or publish bundles (`lab-operator`, `auditor`, and `technician` are denied). | `gateway/models.py`, `gateway/registry.py` |

## 5. Relay Attack and RSSI Limitations (§6.3)

A **relay (wormhole) attack** occurs when an attacker places two radios between a legitimate user client and a legitimate protected device and forwards BLE advertisements, GATT handshakes, and encrypted application records in real time. Because all signatures and ciphertexts remain valid, **application-layer cryptography alone does not prevent a relay attack**: the protected device believes a legitimate user is physically nearby even when they are far away.

**Why RSSI is not a defense:**
- Received Signal Strength Indicator (RSSI) varies heavily with walls, human bodies, antenna orientation, interference, and reflections.
- A relay node placed close to the device transmits at high power and reproduces a strong RSSI indistinguishable from an adjacent legitimate client.
- An attacker can spoof or manipulate distance perceptions across BLE links.

Accordingly, SecureLabBLE **never treats RSSI or BLE proximity as proof of identity or authorization**. RSSI is shown only as an informational scanning hint in the client CLI. Stronger mitigations for production deployments (outside this prototype) include authenticated ultra-wideband (UWB) / distance-bounding protocols, physical presence confirmation (e.g., button press on the device), or strict short-range hardware isolation.

## 6. Residual Risks

- **Compromised client endpoint:** If malware controls an authenticated user's host while unlocked, it can misuse that user's active session within the scope of their signed grant (local TOTP is also enforced client-side, not verifiable by the device).
- **No rate limiting / NIDS (optional):** Flooding BLE connections or failed handshakes can degrade availability (single active central limitation of `bless`).
- **Offline revocation staleness:** While temporarily disconnected from the Gateway, a device relies on its latest persisted revocation bundle until its validity window expires (`REVOCATION_STALE` fails closed once expired).
- **Software key storage:** Development keys are protected by passphrases/AES-256-GCM and file permissions rather than TPMs or secure elements (see `docs/pki_and_policy.md`).
- **Single-layer root CA:** Leaf certificates are currently issued directly from the root CA; intermediate CA separation is documented as a limitation.
