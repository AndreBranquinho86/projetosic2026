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
from common.crypto import load_private_key_pem
from device.constants import KNOWN_ROLES

from .pki import (
    AuthorityError,
    CERTIFICATE_PROFILES,
    certificate_pem,
    create_ca,
    issue_certificate,
    validate_certificate,
    write_private_key,
)
from .signed_objects import sign_authorization_grant, sign_bundle


PASSPHRASE_ENV = "SLB_AUTHORITY_KEY_PASSPHRASE"


def _passphrase(*, confirm: bool = False) -> bytes:
    value = os.environ.get(PASSPHRASE_ENV)
    if value is None:
        value = getpass.getpass("Authority key passphrase: ")
        if confirm:
            repeated = getpass.getpass("Repeat passphrase: ")
            if value != repeated:
                raise AuthorityError("Passphrases do not match.")
    if len(value.encode("utf-8")) < 12:
        raise AuthorityError(f"{PASSPHRASE_ENV} must contain at least 12 characters.")
    return value.encode("utf-8")


def _load_signing_key(path: str):
    try:
        return load_private_key_pem(Path(path).read_bytes(), password=_passphrase())
    except OSError as exc:
        raise AuthorityError(f"Cannot read signing key '{path}': {exc}") from exc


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


def _add_signing_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--key", required=True, help="Encrypted ECDSA P-256 private key.")


def _build_parser() -> argparse.ArgumentParser:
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
    return parser


def _run(args: argparse.Namespace) -> None:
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
        try:
            ca_cert = x509.load_pem_x509_certificate(Path(args.ca_cert).read_bytes())
            ca_key = load_private_key_pem(
                Path(args.ca_key).read_bytes(), password=_passphrase()
            )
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

    signing_key = _load_signing_key(args.key)
    if args.command == "sign-grant":
        context = _read_json(args.context_json) if args.context_json else None
        if context is not None and not isinstance(context, dict):
            raise AuthorityError("context-json must contain a JSON object.")
        try:
            subject_cert = x509.load_pem_x509_certificate(
                Path(args.subject_cert).read_bytes()
            )
            trust_anchor = x509.load_pem_x509_certificate(Path(args.ca_cert).read_bytes())
        except (OSError, ValueError) as exc:
            raise AuthorityError(f"Cannot load user or CA certificate: {exc}") from exc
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

    payload = _read_json(args.payload)
    if not isinstance(payload, dict):
        raise AuthorityError("Bundle payload file must contain a JSON object.")
    data = sign_bundle(
        signing_key,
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
