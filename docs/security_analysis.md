# Security Analysis — SecureLabBLE

This analysis explains how the implemented core architecture addresses the six required security properties (§6.3, §22.6).

## 1. Confidentiality

- **In transit:** All application commands and responses are encrypted with `AES-128-GCM` using fresh, direction-specific session keys derived via ephemeral `ECDH-P256` + `HKDF-SHA-256`. BLE advertisements and `Public Status` expose only non-sensitive metadata (`device_type`, `protocol_version`, `truncated_id`).
- **Forward secrecy:** Each handshake generates new ephemeral P-256 keys. Later compromise of a long-term ECDSA signing key does not reveal previously recorded session traffic.
- **At rest:** User private keys and TOTP seeds are encrypted with `AES-256-GCM` under a Scrypt-derived key; device and authority keys are encrypted PKCS#8 PEM files. Passwords are stored solely as salted Scrypt hashes and never logged.

## 2. Integrity

- **Handshake transcript:** `device_hello`, `client_auth` (including canonical `grant_data`), and both role-separated HMAC-SHA-256 `Finished` tags authenticate the full transcript, preventing field injection, grant substitution, or parameter tampering.
- **Records:** The 30-byte record header (`version`, `type`, `session_id`, `sequence`, `ciphertext_len`) is bound as AAD to the `AES-128-GCM` authentication tag. Any modification causes `INTEGRITY_FAILURE` and immediate session termination.
- **Governance objects:** Policies, revocation bundles, and authorization grants carry ECDSA P-256 + SHA-256 signatures over canonical JSON, re-verified by both Gateway and Protected Devices. Persistent device state is re-verified on startup.

## 3. Authentication

- **Local user authentication:** Scrypt password hashing with random per-user 16-byte salt, constant-time comparison (`hmac.compare_digest`), bounded retries (5), exponential backoff, temporary lockout (60 s), explicit logout with memory zeroization, and mandatory TOTP (RFC 6238) with local anti-replay for `technician`.
- **Mutual peer authentication:** Client and device exchange X.509 certificates pinned to the offline Root CA, verify validity, `BasicConstraints`, `KeyUsage`, exact `EKU`, 128-bit identity binding, and revocation status, and prove private-key possession by signing the transcript.
- **Local identity binding:** `common/handshake.py` verifies that the authenticated local `AuthSession.user_id` matches the identity inside the client certificate before sending `ClientHello`.

## 4. Authorization

- **Independent local enforcement:** Every protected device is both PEP and final PDP (`device/access_control.py`), defaulting to deny when policy, grant, or certificate data is missing or invalid.
- **Multi-factor policy decision:** Combines verified X.509 identity and certified roles, signed authorization grant (scope, `subject_id`, `policy_version`, validity, context), signed RBAC policy, device mode (`normal`/`maintenance`), laboratory zone, and UTC time window.
- **Least privilege and separation of duties:** High-risk actions (`unlock`, `start`, `maintenance-mode`, `configure-thresholds`) are never covered by `"*"` wildcards; `auditor` is read-only; Gateway administrative mutations exclude `lab-operator`, `auditor`, and `technician`.

## 5. Freshness

- **Session freshness:** 32-byte random client and device nonces plus fresh ephemeral ECDH keys prevent cross-session replay and produce unique `key_fingerprint` values per handshake.
- **Record freshness:** Strict monotonically increasing 64-bit sequence numbers per direction (`ReplayWindow`), bound into both the AES-GCM nonce and AAD; cap of `2^20` records per direction triggers rekeying.
- **Request freshness:** Unique `request_id` replay cache (4096 entries / 10 min) and ±300 s timestamp window (`REQUEST_STALE`).
- **Policy/revocation freshness:** Strictly increasing positive version integers reject rollback attempts across restarts (`BUNDLE_ROLLBACK_REJECTED`); expired bundles fail closed (`POLICY_EXPIRED`, `REVOCATION_STALE`).
- **TOTP freshness:** Local `last_totp_step` tracking rejects reused 6-digit codes within the same time window (`AUTH_TOTP_REPLAYED`).

## 6. Availability

- **Offline resilience:** Protected devices store signed policies and revocations locally, continuing to enforce authorization when the Gateway is unreachable.
- **Bounded resource usage:** Fragment lengths, message sizes (`16 KiB` / `8 KiB`), fragment counts (`256`), reassembly timeouts (`10 s`), JSON nesting/integer sizes, and request caches are strictly bounded to prevent memory exhaustion.
- **Replay DoS resilience:** Replayed application records on the device are dropped and counted without tearing down a legitimate active session.
- **Fail-safe physical defaults:** Unlocked cabinets and running equipment are never restored after a reboot or power loss.
- **Trade-off:** Rate limiting, firewall filtering, NIDS, and quarantine mode are optional extensions not implemented in the MVP, so sustained connection/handshake flooding remains a residual availability risk.

## 7. Optional Extensions

The group prioritized complete, tested coverage of all mandatory requirements. Optional extensions (tamper-evident hash-chained audit logs, application firewall/rate limiting, rule-based/behavioral NIDS, quarantine mode, and incident-response workflows) are not implemented.
