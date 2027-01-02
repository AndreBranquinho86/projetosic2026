# Member 4 — Secure Protocol Security Review

**Review scope:** `common/` protocol implementation and its integration boundary.  
**Status:** First review pass completed; current Authority PKI profile integrated and checked. Physical BLE testing and cross-member revocation lifecycle checks remain.

## Changes made in this review

1. Replaced the previous `SHA-256(finished_key || transcript_hash)` confirmation
   with role-separated HMAC-SHA-256 Finished values derived from HKDF.
2. Bound the local authenticated `AuthSession.user_id` to the identity returned by
   the trusted client-certificate callback before starting the handshake.
3. Reduced the per-direction AES-GCM record limit from 2^32 to 2^20 records.
4. Enforced the record-use limit independently for sending and receiving.
5. Invalidated client session state after record-protection failures and after an
   authenticated peer-close record.
6. Made the device's rekey indication consider both sent and received records.
7. Made handshake JSON decoding reject duplicate keys, unknown message types,
   missing fields and unexpected fields.
8. Added regression tests for Finished HMAC separation, malformed handshake JSON,
   local identity mismatch, receive-side record limits and peer-initiated close.

## PKI integration completed with Member 1

The latest Authority implementation defines the concrete profile, and the device-side
handshake validation has been tightened to match it:

- Identity is extracted from CN/SAN and must resolve to one consistent 128-bit ID.
- Roles are read from `OU=role:<role>`; missing, malformed or unknown roles are rejected.
- The client leaf must have `CA=False`, `digitalSignature`, and exactly the
  `clientAuth` EKU. Missing or extra EKUs are rejected.
- The pinned root must be a valid, currently-valid, self-signed P-256 CA with
  `keyCertSign`; chain signatures and path-length constraints are checked.
- The client trust callback uses Member 1's `authority.pki.validate_certificate()`
  to validate the device certificate and profile.

The current Authority issues leaves directly from a path-length-zero root, so the
DeviceHello leaf-only certificate field is sufficient for the present profile. A
future intermediate CA hierarchy will require a coordinated chain-delivery change.

## Integration observations

- The grant is bound to the client's signed ClientAuth transcript and is separately
  verified by the device against the Authority public key before authorization.
- BLE peer addresses are not used as authenticated identities.
- BLE fragmentation remains outside `common/`; the client and device transports must
  enforce their own message-size and reassembly limits.
- The device currently sends a close record after a rekey threshold. The client
  transport may leave that notification queued after receiving the final application
  response; Member 3 should ensure stale close notifications are consumed/handled
  before another operation is attempted.

## Latest integration checks (2 January 2027)

- Tightened server-side client-certificate validation to mirror the Authority profile.
- Updated real-handshake fixtures to use certificates issued by `authority.pki`.
- Added/retained interoperability coverage for Authority-issued certificates and grants.
- Separate integration observation: `ProtectedDevice.is_certificate_revoked()` currently
  checks certificate fingerprints and serials, while `revoked_ids` are enforced by the
  access-control decision for each operation. This denies operations for a revoked
  identity, but does not itself terminate an already-established session at handshake
  lifecycle level. The DeviceManager owner should decide whether to add immediate
  session termination for revoked IDs; this is outside the Member 4 protocol adapter.

## Test evidence

- Member 4 protocol/handshake tests: **26 passed**.
- Full available suite excluding `tests/test_client_auth.py` and
  `tests/test_client_cli_wiring.py` (the current review container does not have the
  declared `pyotp` dependency): **198 passed** after the PKI integration changes.
- `python -m compileall -q common device client`: passed.

The full suite must be rerun in the project virtual environment after installing
`requirements.txt`. Passing tests do not establish production-grade security or
replace review against the final Authority certificate profile and physical BLE.

## Controlled attacks (2 January 2027)

- Added an Unauthorized Client demonstration: a syntactically valid `user-client` leaf
  certificate issued by an unrelated throw-away root is presented while client-side
  preflight is bypassed. The device rejects the untrusted chain and installs no session.
- Added a Replay Attack demonstration: the exact encrypted record for a successful `status`
  request is retransmitted in the same session. The replay window rejects it before a
  second application request is processed.
- The replay demonstration exposed a protocol-adapter defect: `_DeviceSecureSession.unprotect()`
  caught an unbound `RecordError` name, causing replay exceptions to be classified as internal
  errors rather than `REPLAY_DETECTED`. The adapter now imports and catches the common
  `SecureRecordLayer` exception explicitly; replay attempts are counted as replays and do not
  terminate an otherwise valid session.
- Attack regression tests: **11 passed** (including the existing privilege-violation tests).
- Available project suite excluding the two `pyotp`-dependent test modules: **201 passed**.
- `python -m compileall -q common attacks tests`: passed.

The Unauthorized Client script uses a one-second client handshake timeout because the device
fails closed without sending a detailed unauthenticated alert. The decisive evidence is the
device-side failed-handshake counter and absence of an installed session, not the client timeout
message itself.
