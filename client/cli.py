"""Command-line interface for the SecureLabBLE User Client (§18.1).

Displays:
- Authenticated local user and active role
- Discovered BLE devices and public status (noting RSSI is informational only)
- Certificate and authorization-grant status
- Session state and selected cryptographic suite
- Allowed (advisory UI) operations for the selected device
- Operation result and denial reason code
- Explicit logout and session termination
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import getpass
import json
from pathlib import Path
from typing import Any

from cryptography import x509

from .auth import AuthenticationError, LocalAuthenticator
from .ble_client import BleClientError, SecureLabBleClient
from .crypto_storage import CryptoStorageError
from .models import (
    DEVICE_OPERATIONS,
    UI_SUGGESTED_ACTIONS_BY_ROLE,
    AuthSession,
    DiscoveredDevice,
    Role,
)
from .user_store import UserStore, UserStoreError


def inspect_certificate_status(cert_path: str | None) -> str:
    """Summarize X.509 certificate validity without exposing private keys."""
    if not cert_path:
        return "not configured"
    path = Path(cert_path)
    if not path.exists():
        return f"missing ({path})"
    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        now = datetime.now(timezone.utc)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        if now < not_before:
            validity = "not-yet-valid"
        elif now > not_after:
            validity = "expired"
        else:
            validity = "valid"
        return f"{validity} (serial={cert.serial_number:x}, expires={not_after.date().isoformat()})"
    except Exception:
        return "invalid/unreadable"


def inspect_grant_status(grant_paths: tuple[str, ...]) -> list[dict[str, Any]]:
    """Summarize locally attached authorization grants."""
    summaries: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)
    for raw_path in grant_paths:
        path = Path(raw_path)
        if not path.exists():
            summaries.append({"path": raw_path, "status": "missing"})
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            grant_id = data.get("grant_id", "unknown")
            not_after_raw = data.get("not_after")
            status = "present"
            if not_after_raw:
                not_after = datetime.fromisoformat(str(not_after_raw).replace("Z", "+00:00"))
                status = "expired" if now > not_after else "valid"
            summaries.append(
                {
                    "path": raw_path,
                    "grant_id": grant_id,
                    "status": status,
                    "policy_version": data.get("policy_version"),
                    "allowed_actions": data.get("allowed_actions", []),
                }
            )
        except Exception:
            summaries.append({"path": raw_path, "status": "invalid/unreadable"})
    return summaries


def render_status_panel(
    session: AuthSession | None,
    ble_client: SecureLabBleClient,
    selected_device: DiscoveredDevice | None,
) -> str:
    """Render the mandatory §18.1 client status overview."""
    lines = ["=== SecureLabBLE Client Status ==="]
    if session is None or not session.active:
        lines.append("Local user     : NOT AUTHENTICATED")
        lines.append("Active role    : none")
        lines.append("Certificate    : n/a")
        lines.append("Grants         : n/a")
    else:
        lines.append(
            f"Local user     : {session.username} (id={session.user_id}, totp_verified={session.totp_verified})"
        )
        lines.append(f"Active role    : {session.active_role.value}")
        lines.append(f"Certificate    : {inspect_certificate_status(session.cert_path)}")
        grants = inspect_grant_status(session.grant_paths)
        if not grants:
            lines.append("Grants         : none attached")
        else:
            for g in grants:
                gid = g.get("grant_id", "?")
                lines.append(
                    f"Grant          : id={gid} status={g['status']} policy_v={g.get('policy_version')}"
                )

    info = ble_client.session_info
    lines.append(
        f"BLE session    : state={info.state} suite={info.cipher_suite or 'none'} "
        f"proto={info.protocol_version or 'none'} peer={info.peer_device_id or info.peer_address or 'none'}"
    )
    if selected_device is not None:
        ps = selected_device.public_status
        dev_type = ps.device_type if ps else "unknown"
        lines.append(
            f"Selected dev   : {selected_device.name} ({selected_device.address}) "
            f"type={dev_type} proto={ps.protocol_version if ps else 'unknown'}"
        )
        if session and session.active:
            suggested = UI_SUGGESTED_ACTIONS_BY_ROLE.get(session.active_role, {}).get(dev_type, ())
            all_ops = DEVICE_OPERATIONS.get(dev_type, ())
            lines.append(
                f"Role actions   : {', '.join(suggested) if suggested else 'unknown'} "
                f"(device ops: {', '.join(all_ops) if all_ops else 'unknown'}; final decision is on device)"
            )
    return "\n".join(lines)


def _cmd_user_create(store: UserStore, args: argparse.Namespace) -> int:
    password = getpass.getpass("Password (min 8 chars): ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Error: passwords do not match.")
        return 1
    try:
        res = store.create_user(
            args.username,
            password,
            args.role,
            user_id=args.user_id,
            enable_totp=args.enable_totp,
            cert_path=args.cert,
        )
    except (UserStoreError, CryptoStorageError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1
    print(f"Created user '{res.user.username}' with id={res.user.user_id} roles={res.user.roles}")
    for warn in res.warnings:
        print(f"Warning: {warn}")
    if res.totp_provisioning_uri:
        print("TOTP enrolled. Save this provisioning URI in your authenticator app (shown ONCE):")
        print(f"  {res.totp_provisioning_uri}")
    return 0


def _cmd_user_list(store: UserStore) -> int:
    users = store.list_users()
    if not users:
        print("No local users registered.")
        return 0
    for u in users:
        print(
            f"- {u['username']} | id={u['user_id']} | roles={','.join(u['roles'])} "
            f"| totp={u['totp_enabled']} | active={u['active']} | key_enc={u['encrypted_key_configured']}"
        )
    return 0


def _cmd_user_role(store: UserStore, args: argparse.Namespace) -> int:
    try:
        if args.action == "add":
            pw = None
            if args.role.lower() == Role.TECHNICIAN.value:
                rec = store.get_user(args.username)
                if rec and not rec.totp_enabled:
                    pw = getpass.getpass("Password (required to enroll TOTP for technician): ")
            uri = store.add_role(args.username, args.role, password_for_totp_setup=pw)
            print(f"Added role '{args.role}' to '{args.username}'.")
            if uri:
                print("TOTP enrolled (shown ONCE):")
                print(f"  {uri}")
        else:
            store.remove_role(args.username, args.role)
            print(f"Removed role '{args.role}' from '{args.username}'.")
    except (UserStoreError, CryptoStorageError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1
    return 0


def _cmd_user_attach(store: UserStore, args: argparse.Namespace) -> int:
    try:
        if args.cert:
            store.attach_certificate(args.username, args.cert)
            print(f"Attached certificate to '{args.username}'.")
        if args.grant:
            store.attach_grant(args.username, args.grant)
            print(f"Attached grant to '{args.username}'.")
        if args.key:
            key_passphrase = getpass.getpass(
                "Private key passphrase (leave blank if the PEM is unencrypted): "
            )
            pw = getpass.getpass("User password (to encrypt private key at rest): ")
            enc = store.import_private_key(
                args.username,
                pw,
                args.key,
                private_key_passphrase=key_passphrase.encode("utf-8") or None,
                remove_source=args.remove_source_key,
            )
            print(f"Encrypted private key stored at: {enc}")
    except (UserStoreError, CryptoStorageError, OSError) as exc:
        print(f"Error: {exc}")
        return 1
    return 0


def _cmd_user_password(store: UserStore, args: argparse.Namespace) -> int:
    old_pw = getpass.getpass("Current password: ")
    new_pw = getpass.getpass("New password: ")
    confirm = getpass.getpass("Confirm new password: ")
    if new_pw != confirm:
        print("Error: passwords do not match.")
        return 1
    try:
        store.rotate_password(args.username, old_pw, new_pw)
        print(f"Password updated and secrets re-encrypted for '{args.username}'.")
    except (UserStoreError, CryptoStorageError) as exc:
        print(f"Error: {exc}")
        return 1
    return 0


def _interactive_loop(store: UserStore) -> int:
    auth = LocalAuthenticator(store)
    ble_client = SecureLabBleClient()
    session: AuthSession | None = None
    selected: DiscoveredDevice | None = None

    print("SecureLabBLE Client CLI — type 'help' for commands.")
    while True:
        print()
        print(render_status_panel(session, ble_client, selected))
        try:
            raw = input("client> ").strip()
        except (EOFError, KeyboardInterrupt):
            raw = "quit"

        if not raw:
            continue
        parts = raw.split()
        cmd = parts[0].lower()

        if cmd == "help":
            print(
                "Commands:\n"
                "  login <username> [role]          Authenticate local user (+ TOTP if required)\n"
                "  logout                           Explicit logout & wipe session material\n"
                "  scan [seconds]                   Discover SecureLabBLE devices over BLE\n"
                "  select <index>                   Select a discovered device\n"
                "  connect [grant_json_path]        Establish secure BLE session\n"
                "  op <resource> <action> <grant_id> [params_json]\n"
                "                                   Send protected operation request\n"
                "  disconnect                       Terminate BLE session cleanly\n"
                "  status                           Refresh status panel\n"
                "  quit                             Disconnect, logout, and exit"
            )
        elif cmd == "login":
            if len(parts) < 2:
                print("Usage: login <username> [role]")
                continue
            username = parts[1]
            role = parts[2] if len(parts) >= 3 else None
            pw = getpass.getpass("Password: ")
            rec = store.get_user(username)
            otp = None
            if rec and (rec.totp_enabled or (role and role.lower() == Role.TECHNICIAN.value)):
                otp = getpass.getpass("TOTP code (6 digits): ")
            try:
                session = auth.authenticate(username, pw, active_role=role, totp_code=otp)
                print(f"Authenticated as {session.username} (role={session.active_role.value}).")
            except AuthenticationError as exc:
                print(f"Authentication DENIED [{exc.reason_code}]: {exc}")
        elif cmd == "logout":
            asyncio.run(ble_client.disconnect())
            if session is not None:
                auth.logout(session)
                session = None
            print("Logged out and in-memory session material cleared.")
        elif cmd == "scan":
            timeout = float(parts[1]) if len(parts) >= 2 else 5.0
            try:
                devices = asyncio.run(ble_client.discover(timeout=timeout))
            except Exception as exc:
                print(f"BLE scan failed: {exc}")
                continue
            if not devices:
                print("No SecureLabBLE devices discovered.")
            else:
                print("Discovered devices (RSSI is informational only — NOT proof of identity):")
                for idx, dev in enumerate(devices):
                    ps = dev.public_status
                    print(
                        f"  [{idx}] {dev.name} | addr={dev.address} | rssi={dev.rssi} | "
                        f"type={ps.device_type if ps else '?'} | proto={ps.protocol_version if ps else '?'}"
                    )
        elif cmd == "select":
            if len(parts) < 2 or not parts[1].isdigit():
                print("Usage: select <index>")
                continue
            idx = int(parts[1])
            if 0 <= idx < len(ble_client.discovered_devices):
                selected = ble_client.discovered_devices[idx]
                print(f"Selected device: {selected.name} ({selected.address})")
            else:
                print("Invalid device index.")
        elif cmd == "connect":
            if session is None or not session.active:
                print("Authenticate locally first ('login').")
                continue
            if selected is None:
                print("Scan and select a device first.")
                continue
            grant_data = None
            if len(parts) >= 2:
                try:
                    grant_data = json.loads(Path(parts[1]).read_text(encoding="utf-8"))
                except Exception as exc:
                    print(f"Failed to load grant file: {exc}")
                    continue
            try:
                info = asyncio.run(
                    ble_client.connect_and_establish_session(
                        selected.address, session, grant_data=grant_data
                    )
                )
                print(f"Secure session established (suite={info.cipher_suite}, id={info.session_id}).")
            except BleClientError as exc:
                print(f"Connection FAILED [{exc.reason_code}]: {exc}")
        elif cmd == "op":
            if len(parts) < 4:
                print("Usage: op <resource> <action> <grant_id> [params_json]")
                continue
            params = {}
            if len(parts) >= 5:
                try:
                    params = json.loads(" ".join(parts[4:]))
                except json.JSONDecodeError as exc:
                    print(f"Invalid params JSON: {exc}")
                    continue
            try:
                resp = asyncio.run(
                    ble_client.send_operation(
                        resource=parts[1],
                        action=parts[2],
                        grant_id=parts[3],
                        params=params,
                    )
                )
                print(
                    f"Result: decision={resp.decision.upper()} reason_code={resp.reason_code} "
                    f"request_id={resp.request_id}"
                )
                if resp.result_data is not None:
                    print(f"Data  : {json.dumps(resp.result_data)}")
            except BleClientError as exc:
                print(f"Operation FAILED [{exc.reason_code}]: {exc}")
        elif cmd == "disconnect":
            asyncio.run(ble_client.disconnect())
            print("BLE session terminated.")
        elif cmd == "status":
            continue
        elif cmd == "quit":
            asyncio.run(ble_client.disconnect())
            if session is not None:
                auth.logout(session)
            print("Goodbye.")
            return 0
        else:
            print(f"Unknown command '{cmd}'. Type 'help' for usage.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securelabble-client",
        description="SecureLabBLE User Client & local user management CLI.",
    )
    parser.add_argument(
        "--store",
        default=None,
        help="Path to local users.json store (default: ~/.securelabble/users.json).",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("interactive", help="Start interactive client CLI (default).")

    u_create = sub.add_parser("user-create", help="Create a local user with 128-bit ID.")
    u_create.add_argument("username")
    u_create.add_argument("--role", action="append", required=True, help="Role (repeatable).")
    u_create.add_argument("--user-id", default=None, help="Optional 128-bit hex ID from Authority.")
    u_create.add_argument("--enable-totp", action="store_true", help="Enable TOTP second factor.")
    u_create.add_argument("--cert", default=None, help="Path to user X.509 certificate.")

    sub.add_parser("user-list", help="List local users (sanitized).")

    u_role = sub.add_parser("user-role", help="Add or remove a user role.")
    u_role.add_argument("action", choices=("add", "remove"))
    u_role.add_argument("username")
    u_role.add_argument("role")

    u_attach = sub.add_parser("user-attach", help="Attach cert, grant, or encrypted private key.")
    u_attach.add_argument("username")
    u_attach.add_argument("--cert", default=None)
    u_attach.add_argument("--grant", default=None)
    u_attach.add_argument(
        "--key", default=None, help="Path to PEM private key (encrypted or unencrypted)."
    )
    u_attach.add_argument("--remove-source-key", action="store_true")

    u_pw = sub.add_parser("user-password", help="Rotate user password & re-encrypt secrets.")
    u_pw.add_argument("username")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = UserStore(args.store)

    if args.command in (None, "interactive"):
        return _interactive_loop(store)
    if args.command == "user-create":
        return _cmd_user_create(store, args)
    if args.command == "user-list":
        return _cmd_user_list(store)
    if args.command == "user-role":
        return _cmd_user_role(store, args)
    if args.command == "user-attach":
        return _cmd_user_attach(store, args)
    if args.command == "user-password":
        return _cmd_user_password(store, args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
