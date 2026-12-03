# SecureLabBLE

**Secure Proximity Access to Laboratory Valuables**

Projeto final da unidade curricular de Segurança Informática e nas Comunicações (SIC) — 2026/2027.

## 1. Project Overview

SecureLabBLE is a secure proximity-access platform for BLE-enabled laboratory devices.

The system provides:
- Certificate-based mutual authentication
- Secure application sessions over Bluetooth Low Energy
- Role-Based Access Control (RBAC)
- Signed authorization grants and policies
- Certificate and authorization grant revocation
- Replay protection and authenticated encryption

The project follows a minimum viable implementation approach, prioritizing all mandatory requirements before optional extensions.

## 2. Architecture

The system consists of the following components:

| Component | Responsibility |
|---|---|
| Authority | PKI, certificates, authorization grants, policies and revocation |
| Gateway | Device registry and policy/revocation distribution |
| Device | BLE GATT server, protected resources and local access control |
| Client | Local user authentication, BLE discovery and secure operations |
| Common | Shared cryptographic protocol, message framing and validation |
| Attacks | Controlled security attack demonstrations |
| Tests | Unit, security and integration tests |

## 3. Repository Structure

- `authority/` — Security Authority and PKI
- `gateway/` — Security Gateway
- `device/` — Protected BLE devices
- `client/` — User Client
- `common/` — Shared protocol and security modules
- `attacks/` — Controlled attack demonstrations
- `tests/` — Automated tests
- `config/` — Non-secret example configurations
- `docs/` — Architecture, threat model and technical documentation
- `scripts/` — Setup, provisioning and demonstration scripts

## 4. Setup

Setup instructions will be added as the development environment and dependencies are finalized.

## 5. Running the Project

Execution and demonstration instructions will be documented once the MVP is integrated.

## 6. Testing

The project will include automated tests for cryptographic framing, replay protection, authorization, certificate validation and protocol security.

## 7. Team Contributions

See [docs/contributions.md](docs/contributions.md).

## 8. Security Notice

Private keys, passwords, reusable credentials and sensitive demonstration data must never be committed to this repository.

The project is an educational security prototype and is not intended for production deployment.

## 9. Project Status

**Phase:** Initial setup and architecture definition

**Target:** Mandatory MVP implementation

Optional features will only be considered after all mandatory requirements are implemented and tested.
