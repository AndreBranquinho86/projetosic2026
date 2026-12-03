# Controlled Security Attacks

## Purpose

This directory contains controlled attack scripts and procedures used to demonstrate the security properties of SecureLabBLE.

All attacks must be performed exclusively against the group's own laboratory devices and accounts.

## Mandatory Attack Demonstrations

The initial MVP will implement the following three attacks:

1. Unauthorized Client
   - Attempt to connect using an unknown or self-signed certificate.
   - Verify that authentication is rejected.

2. Replay Attack
   - Reuse a previously valid protected command or authorization grant.
   - Verify that the system rejects the replay.

3. Privilege Violation
   - Attempt to execute a Technician-only operation using a Lab Operator identity.
   - Verify that local authorization enforcement denies the request.

## Attack Documentation

Each attack must document:

- Attacker objective and prerequisites.
- Injected input or malicious behavior.
- Expected security mechanism.
- Observed result.
- Supporting traces or screenshots.
- Residual risk.

## Security Constraints

- Attacks must only target the group's own test environment.
- No third-party BLE devices or accounts may be targeted.
- Attack results must be reproducible.

## Development Status

Not implemented yet.
