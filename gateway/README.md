# Security Gateway

## Purpose

The Security Gateway acts as the central policy-management and revocation-distribution component of SecureLabBLE.

It provides administrative support to the system without replacing the local security enforcement performed by protected devices.

## Responsibilities

- Register known users and protected devices.
- Maintain device and credential status.
- Distribute signed authorization policies.
- Distribute signed and versioned revocation information.
- Track policy and revocation versions.
- Provide a minimal administrative interface for system management.

## Security Requirements

- The Gateway must not replace local authorization enforcement.
- Protected devices must be able to enforce previously issued policies while temporarily offline.
- Policy and revocation updates must be authenticated and integrity-protected.
- Older revocation versions must not be accepted by protected devices.
- Gateway administrative functions must be restricted to authorized identities.

## Responsible Member

Member 3 — User Client & Security Gateway

## Development Status

Not implemented yet.

## Related Components

- `authority/` — Creates and signs policies and revocation information.
- `device/` — Receives and locally enforces policy updates.
- `common/` — Shared message formats and security utilities.
