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

The initial offline implementation is available through `pki.py`, `signed_objects.py`
and `cli.py`. It supports a self-signed root CA, direct leaf certificates for the
`user-client`, `device`, `gateway` and `policy-authority` profiles, grants, and
versioned policy/revocation bundles.

The current certificate convention follows the handshake's provisional contract:

- User, device and gateway identities are lowercase 128-bit hexadecimal IDs in the
  certificate CN and `urn:securelabble:<profile>/<id>` SAN URI.
- User roles are encoded as `OU=role:<role>`.
- EKUs are `clientAuth` for users, `serverAuth` for devices, both for gateways, and
  `codeSigning` for the policy authority.
- The Authority currently issues leaf certificates directly from the root CA; an
  intermediate CA hierarchy and certificate revocation-list generation are not yet
  implemented. Revocation is distributed through the signed bundles.

Example workflow (run from the project directory; keep all key material outside Git):

```powershell
$env:SLB_AUTHORITY_KEY_PASSPHRASE = "use-a-long-local-development-passphrase"
python -m authority.cli create-ca --out-dir "$HOME\.securelabble\pki"
python -m authority.cli issue-cert --ca-cert "$HOME\.securelabble\pki\ca.crt" --ca-key "$HOME\.securelabble\pki\ca.key" --profile policy-authority --identity policy-authority --out-dir "$HOME\.securelabble\pki\policy-authority"

$userId = [guid]::NewGuid().ToString("N")
python -m authority.cli issue-cert --ca-cert "$HOME\.securelabble\pki\ca.crt" --ca-key "$HOME\.securelabble\pki\ca.key" --profile user-client --identity $userId --role lab-operator --out-dir "$HOME\.securelabble\pki\users\$userId"

$deviceId = [guid]::NewGuid().ToString("N")
python -m authority.cli issue-cert --ca-cert "$HOME\.securelabble\pki\ca.crt" --ca-key "$HOME\.securelabble\pki\ca.key" --profile device --identity $deviceId --out-dir "$HOME\.securelabble\pki\devices\$deviceId"

python -m authority.cli sign-bundle --key "$HOME\.securelabble\pki\policy-authority\private.key" --type policy --payload config\policies.example.json --version 1 --out "$HOME\.securelabble\pki\policy_v1.json"
python -m authority.cli sign-grant --key "$HOME\.securelabble\pki\policy-authority\private.key" --subject-cert "$HOME\.securelabble\pki\users\$userId\certificate.crt" --ca-cert "$HOME\.securelabble\pki\ca.crt" --role lab-operator --device-type storage-cabinet --action status --action unlock --action lock --out "$HOME\.securelabble\pki\grant.json"
```

`issue-cert` also accepts `user-client` and `device` profiles, with a `--role` option
for each role assigned to a user. Use `sign-grant` to issue a grant and `sign-bundle`
with `--type policy` or `--type revocation` to sign bundle payloads. Private keys are
encrypted with the passphrase above and are never overwritten by the CLI.

A revocation payload can, for example, contain:

```json
{
  "revoked_ids": [],
  "revoked_cert_fingerprints": [],
  "revoked_cert_serials": [],
  "revoked_grant_ids": []
}
```

This is a development PKI, not a production CA or a substitute for protected key
storage. On Windows, store the output in a user-protected directory and do not add
the passphrase to scripts or source control.

## Related Components

- `gateway/` — Policy and revocation distribution.
- `device/` — Local certificate, grant and policy validation.
- `client/` — User identity and certificate handling.
- `common/` — Shared cryptographic utilities.
