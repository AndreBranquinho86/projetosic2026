# Automated Tests

## Purpose

This directory contains automated tests used to verify the correctness, security and robustness of SecureLabBLE.

Each component must provide tests for its own functionality, while integration tests validate the complete system.

## Required Test Coverage

- Valid and invalid certificate chains.
- Expired and revoked certificates or authorization grants.
- Handshake transcript modification.
- Different session keys across repeated handshakes.
- Authenticated-encryption integrity failures.
- Duplicate and out-of-window sequence numbers.
- Message fragmentation and malformed-length handling.
- Allowed and denied operations for every role.
- Policy and revocation rollback attempts.

## Test Categories

- Unit Tests — Individual component behavior.
- Security Tests — Authentication, integrity, authorization and replay protection.
- Integration Tests — Communication between client, gateway, authority and devices.
- Attack Tests — Reproducible execution of the three mandatory controlled attacks.

## Execution

Tests will be executed using pytest.

Execution instructions will be added once the development environment is finalized.

## Development Status

Not implemented yet.
