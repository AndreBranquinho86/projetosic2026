# Protected Devices

## Purpose

The Protected Devices component implements BLE-enabled laboratory resources and enforces security locally.

Each device authenticates its communication peers, establishes secure application sessions and validates authorization before executing protected operations.

## Responsibilities

- Implement a BLE GATT server.
- Expose the required handshake, secure record, public status and management characteristics.
- Implement at least two distinct protected-device types.
- Support at least six distinct protected operations.
- Authenticate clients and establish secure sessions.
- Validate authorization grants and locally enforce access-control policies.
- Reject unauthorized, invalid or replayed requests.
- Maintain normal and maintenance device states.
- Apply policy and revocation updates received from the Security Gateway.

## Initial Protected Resources

- Storage Cabinet
- Environmental Sensor

## Security Requirements

- All sensitive operations must require authentication and authorization.
- Access control must follow a default-deny policy.
- BLE pairing alone must not be treated as sufficient authentication.
- Message parsing must be length-bounded and robust against malformed inputs.
- Security checks must fail closed.

## Responsible Member

Member 2 — Protected Devices & Access Control

## Development Status

Not implemented yet.

## Related Components

- `authority/` — Certificates, grants and signed policies.
- `gateway/` — Policy and revocation distribution.
- `common/` — Secure session protocol and message protection.
- `client/` — BLE connections and operation requests.
