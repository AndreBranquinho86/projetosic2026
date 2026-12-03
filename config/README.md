# Configuration

## Purpose

This directory contains non-secret example configuration files used to configure and demonstrate SecureLabBLE.

## Expected Configuration Files

- `devices.example.json` — Protected-device identifiers and non-sensitive settings.
- `users.example.json` — Example user identities and role assignments.
- `policies.example.json` — Example access-control policies.

## Security Requirements

- No private keys or reusable secrets may be committed.
- Example configurations must not contain real user credentials.
- Generated certificates and demonstration credentials must be stored outside the tracked repository.
- Sensitive values must be supplied through protected files or other appropriate mechanisms.

## Development Status

Initial configuration examples will be added during implementation.
