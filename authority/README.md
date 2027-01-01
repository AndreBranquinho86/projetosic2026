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

The offline implementation is available through `pki.py`, `signed_objects.py`,
`provisioning.py` and `cli.py`. It supports a self-signed root CA, direct leaf
certificates for the `user-client`, `device`, `gateway` and `policy-authority`
profiles, certificate validation, grants, versioned policy/revocation bundles, and
ready-to-consume user/device provisioning packages.

The current certificate convention follows the handshake's provisional contract:

- User, device and gateway identities are lowercase 128-bit hexadecimal IDs in the
  certificate CN and `urn:securelabble:<profile>/<id>` SAN URI.
- User roles are encoded as `OU=role:<role>`.
- EKUs are `clientAuth` for users, `serverAuth` for devices, both for gateways, and
  `codeSigning` for the policy authority.
- The Authority currently issues leaf certificates directly from the root CA; an
  intermediate CA hierarchy is not yet implemented. Revocation uses signed,
  versioned bundles as expected by the Gateway and devices, not X.509 CRLs.

Example workflow (run from the project directory; keep all key material outside Git).
The CLI prompts for passphrases; do not put real passphrases in scripts or source control.

```powershell
$pki = Join-Path $HOME ".securelabble\pki"
$pa = Join-Path $pki "policy-authority"
$userOut = Join-Path $pki "users\alice"
$deviceOut = Join-Path $pki "devices\cabinet-a"
$gateway = Join-Path $pki "gateway"
$userId = [guid]::NewGuid().ToString("N")

# Create the CA once. Save the passphrase securely.
python -m authority.cli create-ca --out-dir $pki

# Create the policy-signing identity.
python -m authority.cli issue-cert `
  --ca-cert (Join-Path $pki "ca.crt") --ca-key (Join-Path $pki "ca.key") `
  --profile policy-authority --identity policy-authority --out-dir $pa

# Sign the policy used by the example device.
python -m authority.cli sign-bundle `
  --key (Join-Path $pa "private.key") --type policy `
  --payload config\policies.example.json --version 1 `
  --out (Join-Path $pki "policy_v1.json")

# Provision a user certificate, encrypted private key, and signed grant.
python -m authority.cli provision-user `
  --ca-cert (Join-Path $pki "ca.crt") --ca-key (Join-Path $pki "ca.key") `
  --authority-cert (Join-Path $pa "certificate.crt") `
  --authority-key (Join-Path $pa "private.key") `
  --user-id $userId --role lab-operator --grant-role lab-operator `
  --device-type storage-cabinet --action status --action unlock `
  --out-dir $userOut

# Provision a device identity and generate its devices.json config.
python -m authority.cli provision-device `
  --ca-cert (Join-Path $pki "ca.crt") --ca-key (Join-Path $pki "ca.key") `
  --authority-cert (Join-Path $pa "certificate.crt") `
  --authority-key (Join-Path $pa "private.key") `
  --policy (Join-Path $pki "policy_v1.json") `
  --name Cabinet-A --device-type storage-cabinet --zone lab-1 `
  --out-dir $deviceOut

# Validate one of the issued certificates.
python -m authority.cli validate-cert `
  --ca-cert (Join-Path $pki "ca.crt") `
  --cert (Join-Path $userOut "certificate.crt") `
  --profile user-client --identity $userId

# Deliver trust artifacts through the existing Gateway commands.
$null = New-Item -ItemType Directory -Force -Path $gateway
python -m gateway.cli --authority-key (Join-Path $pa "certificate.crt") `
  --registry (Join-Path $gateway "registry.json") --state (Join-Path $gateway "distribution.json") `
  register-user --id $userId --username alice --role lab-operator `
  --cert (Join-Path $userOut "certificate.crt") --ca-cert (Join-Path $pki "ca.crt")

$deviceId = (Get-Content (Join-Path $deviceOut "provisioning.json") | ConvertFrom-Json).device_id
python -m gateway.cli --authority-key (Join-Path $pa "certificate.crt") `
  --registry (Join-Path $gateway "registry.json") --state (Join-Path $gateway "distribution.json") `
  register-device --id $deviceId --name Cabinet-A --type storage-cabinet `
  --cert (Join-Path $deviceOut "certificate.crt") --ca-cert (Join-Path $pki "ca.crt")

python -m gateway.cli --authority-key (Join-Path $pa "certificate.crt") `
  --registry (Join-Path $gateway "registry.json") --state (Join-Path $gateway "distribution.json") `
  publish (Join-Path $pki "policy_v1.json") --type policy
```

The user package can be added to the existing local Client account. First create the
account with the Authority-issued ID and certificate, then attach the grant and key:

```powershell
python -m client.cli user-create alice --role lab-operator --user-id $userId `
  --cert (Join-Path $userOut "certificate.crt")
python -m client.cli user-attach alice `
  --grant (Join-Path $userOut "grant.json") `
  --key (Join-Path $userOut "private.key")
```

`user-attach` asks for the Authority key passphrase to decrypt the incoming PEM and
the local Client password to encrypt the key in the user's local store. The key is
checked against the certificate and identity before it is imported.

The device package contains its certificate, encrypted key, CA and policy-authority
certificates, signed initial policy, and `devices.json`. Set
`SLB_DEVICE_KEY_PASSPHRASE` to the device-key passphrase when running the device.
Devices enforce policy locally; the Gateway accepts signed bundles and distributes
them through its existing endpoints/Management integration. The offline Authority
does not participate in normal BLE operations.

Create and publish a later revocation bundle with:

```powershell
python -m authority.cli sign-revocations `
  --key (Join-Path $pa "private.key") --version 1 `
  --identity-id $userId --out (Join-Path $pki "revocation_v1.json")
python -m gateway.cli --authority-key (Join-Path $pa "certificate.crt") `
  --registry (Join-Path $gateway "registry.json") --state (Join-Path $gateway "distribution.json") `
  publish (Join-Path $pki "revocation_v1.json") --type revocation
```

This is a development PKI, not a production CA or a substitute for protected key
storage. On Windows, store the output in a user-protected directory and do not add
the passphrase to scripts or source control. BLE device execution and POSIX `0600`
key-permission enforcement should be validated on the project's supported Linux/BlueZ
environment; Windows reports file-mode bits differently.

## Related Components

- `gateway/` — Policy and revocation distribution.
- `device/` — Local certificate, grant and policy validation.
- `client/` — User identity and certificate handling.
- `common/` — Shared cryptographic utilities.
