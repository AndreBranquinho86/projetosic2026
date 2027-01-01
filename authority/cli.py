"""Command-line tools for the offline SecureLabBLE Security Authority."""

from __future__ import annotations

import argparse
from datetime import datetime
import getpass
import json
import os
from pathlib import Path
import sys
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from common.crypto import load_private_key_pem
from device.constants import KNOWN_ROLES

from .pki import (
    AuthorityError,
    CERTIFICATE_PROFILES,
    certificate_pem,
    create_ca,
    issue_certificate,
    load_encrypted_private_key,
    validate_certificate,
    write_private_key,
)
from .provisioning import provision_device, provision_user
from .signed_objects import sign_authorization_grant, sign_bundle, sign_revocations


PASSPHRASE_ENV = "SLB_AUTHORITY_KEY_PASSPHRASE"


# Read and validate the password used to protect authority private keys.
def _passphrase(*, confirm: bool = False) -> bytes:
    value = os.environ.get(PASSPHRASE_ENV)
    if value is None:
        value = getpass.getpass("Authority key passphrase: ")
        if confirm:
            repeated = getpass.getpass("Repeat passphrase: ")
            if value != repeated:
                raise AuthorityError("Passphrases do not match.")
    if len(value.encode("utf-8")) < 12:
        raise AuthorityError("Passphrase must contain at least 12 characters.")
    return value.encode("utf-8")


def _load_signing_key(path: str):
    try:
        return load_private_key_pem(Path(path).read_bytes(), password=_passphrase())
    except OSError as exc:
        raise AuthorityError(f"Cannot read signing key '{path}': {exc}") from exc


# Keep JSON output deterministic so signed payloads are easy to inspect and compare.
def _write_json(path: str, value: Any) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )


def _read_json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AuthorityError(f"Cannot read JSON file '{path}': {exc}") from exc


def _read_certificate(path: str, label: str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise AuthorityError(f"Cannot load {label} certificate '{path}': {exc}") from exc


def _date(value: str | None, name: str) -> datetime | None:
    if value is None:
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AuthorityError(f"{name} must be an ISO-8601 timestamp.") from exc
    if result.tzinfo is None:
        raise AuthorityError(f"{name} must include a timezone.")
    return result


# Add common key arguments to commands that create signed objects.
def _add_signing_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--key", required=True, help="Encrypted ECDSA P-256 private key.")


def _build_parser() -> argparse.ArgumentParser:
    # Define the Authority's certificate, signing and provisioning commands.
    parser = argparse.ArgumentParser(prog="python -m authority.cli")
    commands = parser.add_subparsers(dest="command", required=True)

    ca = commands.add_parser("create-ca", help="Create an offline root CA.")
    ca.add_argument("--out-dir", required=True)
    ca.add_argument("--common-name", default="SecureLabBLE Root CA")
    ca.add_argument("--validity-days", type=int, default=3650)

    issue = commands.add_parser("issue-cert", help="Issue a profile-bound certificate.")
    issue.add_argument("--ca-cert", required=True)
    issue.add_argument("--ca-key", required=True)
    issue.add_argument("--profile", choices=sorted(CERTIFICATE_PROFILES), required=True)
    issue.add_argument("--identity", required=True, help="128-bit hex ID, except policy-authority.")
    issue.add_argument("--role", action="append", choices=sorted(KNOWN_ROLES), default=[])
    issue.add_argument("--validity-days", type=int, default=365)
    issue.add_argument("--out-dir", required=True)

    validate = commands.add_parser(
        "validate-cert", help="Validate a directly-issued certificate and its profile."
    )
    validate.add_argument("--ca-cert", required=True)
    validate.add_argument("--cert", required=True)
    validate.add_argument("--profile", choices=sorted(CERTIFICATE_PROFILES), required=True)
    validate.add_argument("--identity")

    grant = commands.add_parser("sign-grant", help="Create and sign an authorization grant.")
    _add_signing_args(grant)
    grant.add_argument("--subject-cert", required=True)
    grant.add_argument("--ca-cert", required=True, help="Root CA certificate for the user.")
    grant.add_argument("--role", choices=sorted(KNOWN_ROLES), required=True)
    grant.add_argument("--device-type", action="append", default=[])
    grant.add_argument("--device-id", action="append", default=[])
    grant.add_argument("--action", action="append", required=True)
    grant.add_argument("--policy-version", type=int, default=1)
    grant.add_argument("--not-before")
    grant.add_argument("--not-after")
    grant.add_argument("--context-json", help="Optional JSON object containing zone/time_window.")
    grant.add_argument("--out", required=True)

    bundle = commands.add_parser("sign-bundle", help="Sign a policy or revocation bundle.")
    _add_signing_args(bundle)
    bundle.add_argument("--type", choices=("policy", "revocation"), required=True)
    bundle.add_argument("--payload", required=True, help="Path to the JSON payload object.")
    bundle.add_argument("--version", type=int, required=True)
    bundle.add_argument("--issuer-id", default="policy-authority")
    bundle.add_argument("--expires-at")
    bundle.add_argument("--out", required=True)

    revocations = commands.add_parser(
        "sign-revocations", help="Create and sign a validated revocation bundle."
    )
    _add_signing_args(revocations)
    revocations.add_argument("--version", type=int, required=True)
    revocations.add_argument("--issuer-id", default="policy-authority")
    revocations.add_argument(
        "--identity-id",
        "--user-id",
        "--device-id",
        dest="revoked_id",
        action="append",
        default=[],
        help="User or device 128-bit ID to revoke (repeatable).",
    )
    revocations.add_argument("--cert-fingerprint", action="append", default=[])
    revocations.add_argument("--cert-serial", action="append", default=[])
    revocations.add_argument("--grant-id", action="append", default=[])
    revocations.add_argument("--expires-at")
    revocations.add_argument("--out", required=True)

    user = commands.add_parser(
        "provision-user", help="Issue a user certificate, encrypted key and signed grant."
    )
    user.add_argument("--ca-cert", required=True)
    user.add_argument("--ca-key", required=True)
    user.add_argument("--authority-cert", required=True)
    user.add_argument("--authority-key", required=True)
    user.add_argument("--user-id", help="Optional 128-bit hex ID; generated if omitted.")
    user.add_argument("--role", action="append", choices=sorted(KNOWN_ROLES), required=True)
    user.add_argument("--grant-role", choices=sorted(KNOWN_ROLES), required=True)
    user.add_argument("--device-type", action="append", default=[])
    user.add_argument("--device-id", action="append", default=[])
    user.add_argument("--action", action="append", required=True)
    user.add_argument("--policy-version", type=int, default=1)
    user.add_argument("--validity-days", type=int, default=365)
    user.add_argument("--out-dir", required=True)

    device = commands.add_parser(
        "provision-device", help="Issue a device identity and produce a device config package."
    )
    device.add_argument("--ca-cert", required=True)
    device.add_argument("--ca-key", required=True)
    device.add_argument("--authority-cert", required=True)
    device.add_argument("--authority-key", required=True)
    device.add_argument("--policy", required=True, help="Signed initial policy JSON.")
    device.add_argument("--revocation", help="Optional signed initial revocation JSON.")
    device.add_argument("--device-id", help="Optional 128-bit hex ID; generated if omitted.")
    device.add_argument("--name", required=True)
    device.add_argument("--device-type", choices=(
        "storage-cabinet", "environmental-sensor", "equipment-controller",
    ), required=True)
    device.add_argument("--zone", default="lab-1")
    device.add_argument("--adapter")
    device.add_argument("--validity-days", type=int, default=365)
    device.add_argument("--out-dir", required=True)
    return parser


def _run(args: argparse.Namespace) -> None:
    # Create the root CA and store its key encrypted and without overwriting.
    if args.command == "create-ca":
        key, cert = create_ca(args.common_name, validity_days=args.validity_days)
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        if (out / "ca.crt").exists():
            raise AuthorityError(f"Refusing to overwrite existing certificate '{out / 'ca.crt'}'.")
        write_private_key(out / "ca.key", key, _passphrase(confirm=True))
        (out / "ca.crt").write_bytes(certificate_pem(cert))
        print(f"Created offline CA certificate at {out / 'ca.crt'}")
        return

    if args.command == "issue-cert":
        # Load the CA material, issue the requested profile and verify it before saving.
        try:
            ca_cert = _read_certificate(args.ca_cert, "CA")
            ca_key = load_encrypted_private_key(args.ca_key, _passphrase())
        except AuthorityError:
            raise
        except (OSError, ValueError, TypeError) as exc:
            raise AuthorityError(f"Cannot load CA material: {exc}") from exc
        key, cert = issue_certificate(
            ca_cert,
            ca_key,
            args.identity,
            args.profile,
            roles=args.role,
            validity_days=args.validity_days,
        )
        validate_certificate(cert, ca_cert, args.profile, identity=args.identity)
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        if (out / "certificate.crt").exists():
            raise AuthorityError(
                f"Refusing to overwrite existing certificate '{out / 'certificate.crt'}'."
            )
        write_private_key(out / "private.key", key, _passphrase(confirm=True))
        (out / "certificate.crt").write_bytes(certificate_pem(cert))
        print(f"Issued {args.profile} certificate at {out / 'certificate.crt'}")
        return

    if args.command == "validate-cert":
        ca_cert = _read_certificate(args.ca_cert, "CA")
        cert = _read_certificate(args.cert, "issued")
        validate_certificate(
            cert, ca_cert, args.profile, identity=args.identity
        )
        print(
            f"Certificate valid: profile={args.profile} "
            f"serial={cert.serial_number:x} "
            f"sha256={cert.fingerprint(hashes.SHA256()).hex()}"
        )
        return

    if args.command == "sign-grant":
        # Validate the grant inputs and sign permissions for one certified user.
        signing_key = _load_signing_key(args.key)
        context = _read_json(args.context_json) if args.context_json else None
        if context is not None and not isinstance(context, dict):
            raise AuthorityError("context-json must contain a JSON object.")
        subject_cert = _read_certificate(args.subject_cert, "user")
        trust_anchor = _read_certificate(args.ca_cert, "CA")
        data = sign_authorization_grant(
            signing_key,
            subject_certificate=subject_cert,
            trust_anchor=trust_anchor,
            role=args.role,
            actions=args.action,
            device_types=args.device_type,
            device_ids=args.device_id,
            policy_version=args.policy_version,
            not_before=_date(args.not_before, "not-before"),
            not_after=_date(args.not_after, "not-after"),
            context=context,
        )
        _write_json(args.out, data)
        print(f"Signed grant written to {args.out}")
        return

    if args.command == "sign-revocations":
        # Publish revoked identities and credentials in a signed bundle.
        data = sign_revocations(
            _load_signing_key(args.key),
            version=args.version,
            revoked_ids=args.revoked_id,
            revoked_cert_fingerprints=args.cert_fingerprint,
            revoked_cert_serials=args.cert_serial,
            revoked_grant_ids=args.grant_id,
            issuer_id=args.issuer_id,
            expires_at=_date(args.expires_at, "expires-at"),
        )
        _write_json(args.out, data)
        print(f"Signed revocation bundle written to {args.out}")
        return

    if args.command in {"provision-user", "provision-device"}:
        # Provisioning needs both the issuing CA and the policy-authority signer.
        ca_cert = _read_certificate(args.ca_cert, "CA")
        authority_cert = _read_certificate(args.authority_cert, "policy authority")
        ca_key = load_encrypted_private_key(args.ca_key, _passphrase())
        authority_key = load_encrypted_private_key(args.authority_key, _passphrase())
        output_passphrase = _passphrase(confirm=True)
        if args.command == "provision-user":
            result = provision_user(
                ca_cert=ca_cert,
                ca_key=ca_key,
                authority_cert=authority_cert,
                authority_key=authority_key,
                roles=args.role,
                grant_role=args.grant_role,
                actions=args.action,
                device_types=args.device_type,
                device_ids=args.device_id,
                policy_version=args.policy_version,
                output_dir=args.out_dir,
                user_id=args.user_id,
                validity_days=args.validity_days,
                key_passphrase=output_passphrase,
            )
            print(f"Provisioned user {result['user_id']} at {args.out_dir}")
        else:
            result = provision_device(
                ca_cert=ca_cert,
                ca_key=ca_key,
                authority_cert=authority_cert,
                authority_key=authority_key,
                policy_path=args.policy,
                revocation_path=args.revocation,
                device_type=args.device_type,
                name=args.name,
                zone=args.zone,
                output_dir=args.out_dir,
                device_id=args.device_id,
                validity_days=args.validity_days,
                adapter=args.adapter,
                key_passphrase=output_passphrase,
            )
            print(f"Provisioned device {result['device_id']} at {args.out_dir}")
        return

    # The remaining command signs a policy or revocation payload from a JSON file.
    payload = _read_json(args.payload)
    if not isinstance(payload, dict):
        raise AuthorityError("Bundle payload file must contain a JSON object.")
    data = sign_bundle(
        _load_signing_key(args.key),
        bundle_type=args.type,
        version=args.version,
        payload=payload,
        issuer_id=args.issuer_id,
        expires_at=_date(args.expires_at, "expires-at"),
    )
    _write_json(args.out, data)
    print(f"Signed {args.type} bundle written to {args.out}")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        _run(args)
    except (AuthorityError, OSError, ValueError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
