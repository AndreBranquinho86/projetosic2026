# PKI and Policy Specification — SecureLabBLE

## 1. Identifiers (§7.1)

Every user, protected device, and gateway has a stable random **128-bit identifier** encoded as 32 lowercase hexadecimal characters (e.g., `3f6c1a2b9d8e4f7081a2b3c4d5e6f708`). Bluetooth MAC addresses (e.g., `AA:BB:CC:DD:EE:FF`) are explicitly rejected by `authority/`, `client/`, `gateway/`, and `device/`.

## 2. X.509 Certificate Profiles (§7.2)

Issued offline by `authority/pki.py` using ECDSA P-256 (`secp256r1`) with SHA-256:

| Profile | BasicConstraints | KeyUsage | ExtendedKeyUsage (exact match) | Subject / SAN Identity | Roles |
|---|---|---|---|---|---|
| Root CA | `CA=True` (critical) | `keyCertSign`, `crlSign` | — | Self-signed root DN | — |
| `user-client` | `CA=False` (critical) | `digitalSignature` | `clientAuth` | `CN=<32 hex>`, `SAN URI=urn:securelabble:user-client/<id>` | `OU=role:<role>` |
| `device` | `CA=False` (critical) | `digitalSignature` | `serverAuth` | `CN=<32 hex>`, `SAN URI=urn:securelabble:device/<id>` | — |
| `gateway` | `CA=False` (critical) | `digitalSignature` | `clientAuth`, `serverAuth` | `CN=<32 hex>`, `SAN URI=urn:securelabble:gateway/<id>` | — |
| `policy-authority` | `CA=False` (critical) | `digitalSignature` | `codeSigning` | `CN=policy-authority` | — |

Validation checks enforced by `authority.pki.validate_certificate()`:
- Pinning and self-signature verification of the root CA (`BasicConstraints.ca=True`, `KeyUsage.key_cert_sign=True`, validity UTC).
- Issuer/subject match and signature verification of the leaf certificate.
- Validity window (`not_valid_before_utc <= now <= not_valid_after_utc`).
- Exact EKU match (rejects both missing and extra EKUs).
- ECDSA P-256 public-key check and exact single 128-bit identity extraction.

> **Note:** In this prototype, leaf certificates are issued directly from the root CA and roles use the `OU=role:<role>` convention shared by `authority/`, `common/`, and `device/`. A production deployment should adopt an intermediate CA hierarchy and custom registered OIDs for identity/role attributes.

## 3. Private-Key Protection (§7.3)

- **Repository hygiene:** `.gitignore` blocks `*.key`, `*.p12`, `*.pfx`, `*.jks`, `certs/`, `secrets/`, `private/`, and `*.db`. All demo PKI is generated fresh outside Git (e.g., `~/.securelabble/pki`).
- **Authority & Device keys:** PKCS#8 PEM encrypted with a passphrase (`SLB_DEVICE_KEY_PASSPHRASE` for devices). Devices refuse to start on POSIX if private-key files are accessible by group/others (`0600` required).
- **User private keys & TOTP seeds:** Re-encrypted at rest by `client/crypto_storage.py` using `AES-256-GCM` with a key derived from the user's password via `Scrypt` + fresh salt + identity-bound AAD. Decrypted keys live in mutable `bytearray` buffers and are zeroized on `logout()`.
- **Production alternatives:** Hardware Security Modules (HSMs), Trusted Platform Modules (TPMs), dedicated secure elements (e.g., ATECC608B), or OS hardware-backed keystores (Android Keystore / Apple Secure Enclave) to prevent key extraction even under full OS compromise.

## 4. Signed Bundles (Policies and Revocations)

Both policies and revocations share the canonical `SignedBundle` envelope verified by `gateway/verifier.py` and `device/signed_objects.py`:

```json
{
  "bundle_type": "policy | revocation",
  "version": 1,
  "issued_at": "2027-01-02T14:00:00+00:00",
  "expires_at": "2027-02-01T14:00:00+00:00",
  "issuer_id": "policy-authority",
  "payload": {},
  "signature": "<base64 DER ECDSA-P256-SHA256 over canonical JSON without 'signature'>"
}
```

Canonical serialization: `json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")`.

### Revocation Payload (§7.4)

```json
{
  "revoked_ids": ["<128-bit hex user or device id>"],
  "revoked_cert_fingerprints": ["<64-char sha256 hex of DER cert>"],
  "revoked_cert_serials": ["<hex serial>"],
  "revoked_grant_ids": ["<grant_id>"]
}
```

- Versions are positive integers and **must strictly increase** (`new_version > current_version`); older or equal versions are rejected (`BUNDLE_ROLLBACK_REJECTED`) both in the Gateway and in the Device (persisted across restarts).
- Revocation uses signed, versioned bundles rather than X.509 CRLs to keep BLE payloads compact and support individual grant revocation cleanly.

## 5. Signed Authorization Grant Format (§11.1)

```json
{
  "grant_format": 1,
  "grant_id": "<128-bit hex>",
  "subject_id": "<user 128-bit hex matching client certificate>",
  "issuer_id": "policy-authority",
  "role": "lab-operator | technician | auditor | incident-responder",
  "device_types": ["storage-cabinet"],
  "device_ids": ["<optional device 128-bit hex>"],
  "actions": ["status", "unlock", "lock"],
  "not_before": "2027-01-02T08:00:00+00:00",
  "not_after": "2027-01-02T20:00:00+00:00",
  "policy_version": 1,
  "context": {
    "zone": "lab-1",
    "time_window": {"start": "08:00", "end": "20:00"}
  },
  "signature": "<base64 DER ECDSA-P256-SHA256>"
}
```

- Grants are verified locally on each device (`unknown fields → GRANT_INVALID`).
- `grant.subject_id` must match the authenticated certificate's identity (`GRANT_SUBJECT_MISMATCH`).
- `grant.role` must appear in the client certificate's certified roles (`ROLE_NOT_CERTIFIED`).
- `min_grant_policy_version <= grant.policy_version <= installed_policy_version`.

## 6. Reference RBAC + Context Policy Matrix (`config/policies.example.json`)

Default deny: anything not explicitly allowed is rejected (`POLICY_DENY`). Wildcards (`"*"`) **never** cover high-risk actions (`unlock`, `start`, `maintenance-mode`, `configure-thresholds`).

| Role | `storage-cabinet` | `environmental-sensor` | `equipment-controller` | Allowed Modes |
|---|---|---|---|---|
| `lab-operator` | `status`, `unlock`, `lock` | `read-current`, `read-history` | `status`, `start`, `stop` | `normal` *(sensor reads also in `maintenance`)* |
| `technician` | `status`, `lock`, `maintenance-mode` | `read-current`, `read-history`, `configure-thresholds` (`maintenance` only), `maintenance-mode` | `status`, `stop`, `maintenance-mode` | `normal` / `maintenance` |
| `auditor` | `status` | `read-current`, `read-history` | `status` | `normal`, `maintenance` |

### Separation of Duties (§11.3)

- The CA key cannot be used as a client, device, or gateway identity (distinct profile & EKU).
- `lab-operator`, `auditor`, and `technician` cannot modify Gateway registry or publish bundles (`AUTHORIZED_GATEWAY_ADMIN_ROLES = {"gateway-admin", "incident-responder"}`).
- `auditor` is strictly read-only on all protected devices.
- High-risk operations (`unlock`, `start`, `maintenance-mode`, `configure-thresholds`) must be listed explicitly in both policy rules and grants.
