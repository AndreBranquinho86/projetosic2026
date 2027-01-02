"""Controlled Unauthorized Client attack against the group's own SecureLabBLE code.

A client presents a syntactically valid user-client certificate issued by an unrelated,
throw-away CA. The device must reject the certificate chain during the real mutual-auth
handshake and must not install a secure session.

    python attacks/unauthorized_client/run_attack.py [--mtu 20] [--out evidence.txt]
"""
from __future__ import annotations

import argparse
import asyncio
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from _lab_env import Lab, LabUser, new_id, _key_pem, _pem  # noqa: E402
from authority.pki import certificate_identity, create_ca, issue_certificate, validate_certificate  # noqa: E402
from common.handshake import SecureSessionAdapterImpl  # noqa: E402
from client.ble_client import SecureLabBleClient  # noqa: E402


def _rogue_user(lab: Lab) -> LabUser:
    """Create a valid leaf certificate, but under a CA the device does not trust."""
    rogue_ca_key, rogue_ca_cert = create_ca("Untrusted Attacker Root", validity_days=30)
    subject_id = new_id()
    key, cert = issue_certificate(
        rogue_ca_cert, rogue_ca_key, subject_id, "user-client",
        roles=("lab-operator",), validity_days=7,
    )
    return LabUser(
        name="mallory", role="lab-operator", subject_id=subject_id,
        key_pem=_key_pem(key), cert_pem=_pem(cert), totp_verified=True, cert=cert,
    )


async def run(mtu: int) -> tuple[str, bool]:
    lab = Lab(Path(tempfile.mkdtemp(prefix="slb-unauthorized-")), mtu_payload=mtu)
    attacker = _rogue_user(lab)
    grant = None  # an untrusted client must fail before grant authorization is relevant
    result = ""
    try:
        # The attacker controls its own client and bypasses local certificate preflight.
        # Device-certificate validation remains real; only the attacker's own cert is not
        # checked by the client, so the server-side trust anchor is the decisive barrier.
        def trust_peer(cert, role):
            if role == "user-client":
                return certificate_identity(cert)
            return lab.authority.trust_peer(cert, role)

        adapter = SecureSessionAdapterImpl(
            certificate_pem=attacker.cert_pem, trust_peer=trust_peer, handshake_timeout=1.0
        )
        client = SecureLabBleClient(transport=lab.transport, session_adapter=adapter)
        try:
            await client.connect_and_establish_session(
                lab.address, attacker.auth_session(), grant_data=grant,
            )
            result = "UNEXPECTED: untrusted client established a session"
        except Exception as exc:
            reason = getattr(exc, "reason_code", type(exc).__name__)
            result = f"Handshake rejected: {reason} ({exc})"
        finally:
            await client.disconnect()
    finally:
        await lab.transport.disconnect()

    blocked = lab.device.active is None and lab.device.metrics.handshakes_ok == 0
    lines = [
        "SecureLabBLE controlled attack: Unauthorized Client",
        "Attacker: Mallory, presenting a valid user-client certificate signed by an unrelated CA.",
        "Expected: certificate-chain validation rejects the client before session installation.",
        f"Observed: {result}",
        f"Device handshakes accepted: {lab.device.metrics.handshakes_ok}",
        f"Device handshakes failed:   {lab.device.metrics.handshakes_failed}",
        f"Active secure session:      {'yes' if lab.device.active else 'no'}",
        "ATTACK BLOCKED" if blocked and lab.device.metrics.handshakes_failed >= 1 else "ATTACK SUCCEEDED OR TEST INCONCLUSIVE",
    ]
    return "\n".join(lines) + "\n", blocked and lab.device.metrics.handshakes_failed >= 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mtu", type=int, default=20, help="maximum BLE fragment size")
    parser.add_argument("--out", type=Path, help="write evidence to this file")
    args = parser.parse_args(argv)
    if args.mtu <= 8:
        parser.error("--mtu must be greater than the 8-byte fragment header")
    text, ok = asyncio.run(run(args.mtu))
    print(text, end="")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
