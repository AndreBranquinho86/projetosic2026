# Member 4 — Secure Protocol Security Review

**Review scope:** `common/` protocol implementation and its integration boundary.  
**Status:** First review pass completed; final PKI-dependent checks remain pending.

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

## Findings requiring Member 1's final PKI profile

- The device currently extracts client identity from provisional CN/UID/SAN
  conventions and roles from OU text. Replace this with the exact identity and role
  OIDs/SAN/EKU profile agreed with the Authority implementation.
- `_verify_client_chain` currently permits absent leaf KeyUsage and EKU extensions.
  The final Authority profile must state which extensions are mandatory; enforce
  them strictly, as well as CA `keyCertSign`, path-length constraints and any
  applicable critical-extension rules.
- The client trust callback must validate the device certificate chain, identity,
  validity, KU/EKU and revocation using Member 1's trust implementation. The current
  DeviceHello carries the leaf certificate only, so the intermediate-chain delivery
  mechanism must be agreed.
- The device must fail closed if the certificate contains no recognized roles, if
  roles cannot be parsed, or if the grant role is not certified. The current device
  access-control component treats an empty `peer.roles` tuple as “no role restriction”;
  this must not remain the final behavior if roles are required by the PKI profile.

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

## Test evidence

- Member 4 protocol/handshake tests: **24 passed**.
- Full available suite excluding `tests/test_client_auth.py` (the current review
  container does not have the declared `pyotp` dependency): **172 passed**.
- `python -m compileall -q common device client`: passed.

The full suite must be rerun in the project virtual environment after installing
`requirements.txt`. Passing tests do not establish production-grade security or
replace review against the final Authority certificate profile and physical BLE.
