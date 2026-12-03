# Security Authority

## Purpose

The Security Authority is responsible for establishing and maintaining the trust infrastructure of SecureLabBLE.

It acts as the trusted provisioning and policy-signing component and is not involved in normal BLE operations.

## Responsibilities

- Create and manage the Certificate Authority (CA).
- Issue X.509 certificates for users, protected devices and the Security Gateway.
- Validate certificate chains, validity periods, key usage and identity bindings.
- Generate and digitally sign authorization grants.
- Create and sign access-control policies.
- Generate signed, versioned certificate and grant revocation information.
- Provision new users and protected devices.

## Security Requirements

- Private keys must never be committed to the repository.
- Certificate validation must fail closed.
- Revocation information must be signed and protected against rollback.
- Authorization grants must be bound to the intended identity and permissions.
- The Authority must remain offline during normal BLE operations.

## Responsible Member

Member 1 — Security Authority & PKI

## Development Status

Not implemented yet.

## Related Components

- `gateway/` — Policy and revocation distribution.
- `device/` — Local certificate, grant and policy validation.
- `client/` — User identity and certificate handling.
- `common/` — Shared cryptographic utilities.
