"""Controlled Replay Attack against the group's own SecureLabBLE code.

The attacker captures one legitimate encrypted application record, lets the device process
it, then retransmits the exact same bytes in the same session. The record sequence/replay
window must reject the duplicate before a second application request is processed.

    python attacks/replay_attack/run_attack.py [--mtu 20] [--out evidence.txt]
"""
from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from _lab_env import Lab  # noqa: E402
from client.ble_client import CHAR_SECURE_RECORD_UUID  # noqa: E402


async def run(mtu: int) -> tuple[str, bool]:
    lab = Lab(Path(tempfile.mkdtemp(prefix="slb-replay-")), mtu_payload=mtu)
    user = lab.user("ana", "lab-operator")
    grant = lab.grant(user, ["status"])
    client = await lab.connect(user, grant)
    captured: list[bytes] = []
    original_send = client._send_fragmented

    async def capture_send(char_uuid: str, payload: bytes) -> None:
        if char_uuid.lower() == CHAR_SECURE_RECORD_UUID.lower() and not captured:
            captured.append(bytes(payload))
        await original_send(char_uuid, payload)

    client._send_fragmented = capture_send
    try:
        before = lab.device.metrics.records_in
        response = await client.send_operation(
            resource=lab.device_type, action="status", grant_id=grant["grant_id"], params={},
        )
        after_legitimate = lab.device.metrics.records_in
        allowed_before_replay = lab.device.metrics.requests_allowed
        if len(captured) != 1:
            raise RuntimeError(f"Expected one captured record, got {len(captured)}")

        # Inject the exact captured ciphertext again. No re-encryption and no new sequence.
        await original_send(client.secure_record_uuid, captured[0])
        replay_rejected = lab.device.metrics.replays_rejected
        after_replay = lab.device.metrics.records_in
        allowed_after_replay = lab.device.metrics.requests_allowed

        ok = (
            response.decision == "allowed"
            and after_legitimate == before + 1
            and replay_rejected >= 1
            and after_replay == after_legitimate
            and allowed_after_replay == allowed_before_replay
        )
        lines = [
            "SecureLabBLE controlled attack: Replay Attack",
            "Attacker: authenticated client captures one valid AES-GCM application record.",
            "Injected input: exact byte-for-byte retransmission of the captured record (same session and sequence number).",
            f"Legitimate request result: {response.decision} {response.reason_code}",
            f"Captured protected record: {len(captured[0])} bytes",
            f"Records processed before replay: {after_legitimate}",
            f"Records processed after replay:  {after_replay}",
            f"Replay detections:               {replay_rejected}",
            f"Allowed requests before/after:   {allowed_before_replay}/{allowed_after_replay}",
            "ATTACK BLOCKED" if ok else "ATTACK SUCCEEDED OR TEST INCONCLUSIVE",
        ]
        return "\n".join(lines) + "\n", ok
    finally:
        await client.disconnect()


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
