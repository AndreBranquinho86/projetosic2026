# User Client

## Purpose

The User Client handles local user authentication, user/role management, BLE discovery,
fragmented GATT transport, secure-session integration, and the interactive CLI (§8, §9, §12, §18.1).

## Modules

- `models.py` — Roles (`lab-operator`, `technician`, `auditor`, optional `incident-responder`), 128-bit ID validation, session and operation schemas.
- `crypto_storage.py` — Scrypt password hashing with per-user salts, AES-256-GCM encryption at rest for TOTP seeds and user private keys, atomic restricted file writes, and in-memory buffer zeroization.
- `totp_manager.py` — `pyotp` (RFC 6238) enrollment and verification with local time-step anti-replay.
- `user_store.py` — Local user and role management stored outside the Git repository (`~/.securelabble/users.json` by default).
- `auth.py` — Local authenticator enforcing bounded retries, exponential backoff, temporary lockout, mandatory TOTP for `technician`, no plaintext logging, and explicit logout.
- `ble_client.py` — `bleak`-based BLE central client, bounded fragmentation/reassembly, `Public Status` parsing, `Management` push helper, and `SecureSessionAdapter` integration protocol (fails closed if no adapter is configured).
- `cli.py` — Interactive CLI and user-management subcommands satisfying §18.1.

## Quick Usage

```bash
# Install dependencies
pip install -r requirements.txt

# Create a technician user (TOTP enrolled automatically; URI shown once)
python -m client.cli user-create alice --role technician

# Create a lab operator user
python -m client.cli user-create bob --role lab-operator

# Attach certificate, signed grant, and encrypt the user's private key at rest
python -m client.cli user-attach alice --cert /path/to/alice.crt --grant /path/to/grant.json --key /path/to/alice.key

# List users (sanitized, no secrets)
python -m client.cli user-list

# Start interactive BLE client CLI
python -m client.cli interactive
```

## Security Notes

- Passwords, hashes, TOTP secrets, OTP codes, and private keys are never logged or committed to Git.
- `user-attach --key` accepts an Authority-encrypted PEM; it prompts for that key's passphrase,
  checks the key against the attached certificate and local user identity, then stores it
  encrypted with the local user's password.
- RSSI reported during BLE scanning is informational only and is never treated as proof of identity (§6.3).
- Protected devices remain the sole Policy Decision/Enforcement Point (§11.2).
- Connecting to a device without a real `SecureSessionAdapter` (from `common/`) fails closed (`SESSION_PROTOCOL_NOT_CONFIGURED`).

## Responsible Member

Member 3 — User Client & Security Gateway

## Development Status

Implemented (ready for integration with `common/` secure protocol, `device/` GATT server, and `authority/` PKI artifacts).
