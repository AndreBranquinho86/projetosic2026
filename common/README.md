# Common Security Protocol

## Purpose

The Common component provides the shared cryptographic protocol, secure message framing and validation mechanisms used by the SecureLabBLE Client and Protected Devices.

It ensures that both communication endpoints use the same protocol definitions and security mechanisms.

## Responsibilities

- Implement the mutually authenticated secure-session handshake.
- Support ephemeral key agreement and Forward Secrecy.
- Authenticate the complete handshake transcript.
- Derive session keys using HKDF.
- Provide authenticated encryption and decryption for protected records.
- Implement session identifiers and direction-specific sequence numbers.
- Detect and reject replayed, stale or invalid records.
- Define shared message types and protocol constants.
- Implement safe message framing and fragmentation handling.
- Define session termination, timeout and error behavior.

## Cryptographic Profile

The initial recommended profile is:

- ECDSA with P-256 and SHA-256 for signatures.
- ECDH with P-256 or X25519 for ephemeral key agreement.
- HKDF-SHA-256 for key derivation.
- AES-128-GCM or ChaCha20-Poly1305 for authenticated encryption.
- SHA-256 for certificate fingerprints.

All cryptographic algorithms must be provided by established libraries.

## Security Requirements

- No custom cryptographic algorithm implementations.
- Fresh session keys for every handshake.
- No nonce or sequence-number reuse under the same key.
- Fail-closed handling of authentication and integrity failures.
- Downgrade-resistant protocol negotiation.
- Strict validation of record lengths and sequence numbers.

## Responsible Member

Member 4 — Secure Protocol

## Development Status

Not implemented yet.

## Related Components

- `authority/` — Certificate validation and trust material.
- `client/` — Client-side session establishment and record protection.
- `device/` — Device-side session establishment and record protection.
