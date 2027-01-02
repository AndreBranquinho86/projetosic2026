# Common Secure Protocol — Member 4

This package implements the client-side secure-session adapter and reusable protocol
primitives for SecureLabBLE.

## Current profile

- ECDSA P-256 / SHA-256 identity signatures.
- Ephemeral ECDH P-256.
- HKDF-SHA-256 key schedule with role-separated HMAC-SHA-256 Finished confirmations.
- AES-128-GCM with independent client-to-device and device-to-client keys.
- Canonical JSON handshake messages with duplicate-key and exact-field-set rejection.
- Strict in-order 64-bit record sequence numbers and a conservative per-direction
  limit of 2^20 records per AES-GCM key.
- Authenticated record headers and session binding; malformed records and peer-close
  notifications invalidate the local session.

## Important integration boundary

`SecureSessionAdapterImpl` implements the interface expected by
`client.ble_client.SecureSessionAdapter`. It requires:
- the client certificate PEM;
- a `trust_peer(certificate, role)` callback that validates the certificate chain,
  validity, key usage, extended key usage, identity binding and revocation, and
  returns the stable 128-bit identity;
- `AuthSession.private_key_material` containing the matching PEM private key.

The callback is intentionally mandatory: this module must not silently trust an
unverified certificate. It must be wired to Member 1's PKI implementation.

The device-side counterpart must implement the message exchange described in
`docs/member4_interfaces.md`, verify the client's certificate and signed grant,
and validate authorization locally. A valid certificate alone does not grant
permission to execute an operation.

## Record format

Network byte order:
`version:u8 | type:u8 | session_id:16 bytes | sequence:u64 | ciphertext_length:u32 | AES-GCM ciphertext+tag`

The 32-bit/64-bit sequence-derived 96-bit GCM nonce is unique for each record
under a direction-specific key. The complete header is AEAD associated data.
BLE fragmentation is handled by `client/ble_client.py`, not by this package.

## Tests

Run from the repository root:

```bash
pytest -q tests/test_member4_protocol.py
```

## Integration status

The device endpoint is implemented by `create_device_protocol()` against
`device.session_interface`. The implementation is aligned with Member 1's current
Authority-issued certificate profile: 128-bit CN/SAN identity, `OU=role:<role>`,
mandatory leaf constraints/key usage, exact client-auth EKU, P-256 root and direct
root-issued leaf certificates. The client trust callback is wired to the Authority
certificate validator. Physical BLE testing and any future intermediate-CA profile
remain outside the current integration evidence.

This is an academic prototype, not a production-ready security product.

## Device-side integration

The module exports `create_device_protocol()` for `device.main` to load using
`common.handshake:create_device_protocol`. It implements the sans-IO
`DeviceSessionProtocol` expected by `device/session_interface.py`. See
`docs/member4_interfaces.md` for the shared handshake contract and the integrated
X.509 identity/role mapping.
