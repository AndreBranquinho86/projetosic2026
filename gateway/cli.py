"""Command-line interface for the SecureLabBLE Security Gateway (§18.3).

Displays:
- Registered devices and credential status
- Registered users and credential status
- Current policy and revocation versions (and applied versions per device)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .distributor import DistributionService, build_http_server
from .registry import DEFAULT_GATEWAY_DIR, GatewayRegistry, RegistryError
from .verifier import VerificationError, load_public_key_from_cert_or_pem


def render_gateway_status(distributor: DistributionService) -> str:
    """Render the §18.3 Gateway status summary."""
    summary = distributor.status_summary()
    lines = [
        "=== SecureLabBLE Security Gateway Status ===",
        f"Policy version     : v{summary['policy_version']} "
        f"(digest={summary['policy_digest'][:16] + '...' if summary['policy_digest'] else 'none'})",
        f"Revocation version : v{summary['revocation_version']} "
        f"(revoked_grants={summary['revoked_grant_count']})",
        f"Registered devices : {summary['device_count']}",
    ]
    if not summary["devices"]:
        lines.append("  (no devices registered)")
    else:
        for d in summary["devices"]:
            lines.append(
                f"  - {d['name']} [{d['device_type']}] id={d['device_id']} "
                f"cred={d['credential_status']} state={d['status']} "
                f"pol=v{d['applied_policy_version']} rev=v{d['applied_revocation_version']}"
            )
    lines.append(f"Registered users   : {summary['user_count']}")
    for u in summary["users"]:
        lines.append(
            f"  - {u['username']} id={u['user_id']} roles={','.join(u['roles'])} "
            f"cred={u['credential_status']}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securelabble-gateway",
        description="SecureLabBLE Security Gateway registry and distribution CLI.",
    )
    parser.add_argument(
        "--registry",
        default=str(DEFAULT_GATEWAY_DIR / "registry.json"),
        help="Path to gateway registry.json.",
    )
    parser.add_argument(
        "--state",
        default=str(DEFAULT_GATEWAY_DIR / "distribution_state.json"),
        help="Path to gateway distribution_state.json.",
    )
    parser.add_argument(
        "--authority-key",
        default=None,
        help="Path to Security Authority X.509 cert or EC P-256 public key PEM.",
    )
    parser.add_argument(
        "--actor-role",
        default="gateway-admin",
        help="Role performing administrative actions.",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("status", help="Show registered devices, credentials, and versions.")

    reg_dev = sub.add_parser("register-device", help="Register a known protected device.")
    reg_dev.add_argument("--id", required=True, help="128-bit hex device identifier.")
    reg_dev.add_argument("--name", required=True)
    reg_dev.add_argument(
        "--type",
        required=True,
        choices=("storage-cabinet", "environmental-sensor", "equipment-controller"),
    )
    reg_dev.add_argument("--cert", default=None, help="Path to device X.509 certificate PEM.")
    reg_dev.add_argument("--ca-cert", default=None, help="Optional CA certificate for chain check.")
    reg_dev.add_argument("--fingerprint", default=None, help="SHA-256 cert fingerprint (if no PEM).")
    reg_dev.add_argument("--ble-address", default=None)

    reg_user = sub.add_parser("register-user", help="Register a known user identity.")
    reg_user.add_argument("--id", required=True, help="128-bit hex user identifier.")
    reg_user.add_argument("--username", required=True)
    reg_user.add_argument("--role", action="append", required=True)
    reg_user.add_argument("--cert", default=None)
    reg_user.add_argument("--ca-cert", default=None)
    reg_user.add_argument("--fingerprint", default=None)

    pub = sub.add_parser("publish", help="Verify and publish a signed policy or revocation bundle.")
    pub.add_argument("bundle_path", help="Path to signed bundle JSON file.")
    pub.add_argument("--type", choices=("policy", "revocation"), default=None)

    srv = sub.add_parser("serve", help="Start minimal read-only HTTP distribution server.")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8765)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    registry = GatewayRegistry(args.registry)
    auth_key = None
    if args.authority_key:
        auth_key = load_public_key_from_cert_or_pem(args.authority_key)
    distributor = DistributionService(
        registry,
        authority_public_key=auth_key,
        state_path=args.state,
    )

    try:
        if args.command in (None, "status"):
            print(render_gateway_status(distributor))
            return 0
        if args.command == "register-device":
            dev = registry.register_device(
                device_id=args.id,
                name=args.name,
                device_type=args.type,
                actor_role=args.actor_role,
                cert_path=args.cert,
                cert_fingerprint=args.fingerprint,
                ca_cert_path=args.ca_cert,
                ble_address=args.ble_address,
            )
            print(
                f"Registered device '{dev.name}' id={dev.device_id} cred={dev.credential_status}"
            )
            return 0
        if args.command == "register-user":
            user = registry.register_user(
                user_id=args.id,
                username=args.username,
                roles=args.role,
                actor_role=args.actor_role,
                cert_path=args.cert,
                cert_fingerprint=args.fingerprint,
                ca_cert_path=args.ca_cert,
            )
            print(
                f"Registered user '{user.username}' id={user.user_id} cred={user.credential_status}"
            )
            return 0
        if args.command == "publish":
            bundle_data = json.loads(Path(args.bundle_path).read_text(encoding="utf-8"))
            bundle = distributor.publish_bundle(
                bundle_data,
                actor_role=args.actor_role,
                expected_type=args.type,
            )
            print(
                f"Published {bundle.bundle_type} bundle v{bundle.version} "
                f"(digest={bundle.payload_digest()[:16]}...)"
            )
            return 0
        if args.command == "serve":
            server = build_http_server(distributor, host=args.host, port=args.port)
            print(f"Gateway distribution server listening on http://{args.host}:{args.port}")
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                print("\nShutting down gateway server.")
            finally:
                server.server_close()
            return 0
    except (RegistryError, VerificationError, ValueError, OSError, json.JSONDecodeError) as exc:
        code = getattr(exc, "reason_code", "ERROR")
        print(f"Error [{code}]: {exc}")
        return 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
