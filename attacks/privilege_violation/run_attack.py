"""Controlled attack: privilege violation (SecureLabBLE §17, case 6).

A Lab Operator with a valid certificate, a valid local login and an authenticated secure
session tries to put the Protected Device in maintenance mode, which only a Technician may
do. The attacker controls its own client, so every client-side check is assumed bypassed:
only the device's local authorization stands in the way.

Runs against the group's own code only (fresh throw-away PKI from `authority/`, the real
`common/` handshake and AES-GCM records, the real `client/` and the real `device/`).

In memory (default): the device runs in this process and the radio is simulated, with every
message fragmented as over BLE GATT.

    python attacks/privilege_violation/run_attack.py [--mtu 20] [--out evidence.txt]

Two machines over real BLE (the lab's own device only):

    B$ python attacks/privilege_violation/run_attack.py --setup /tmp/slb-lab
       (copy /tmp/slb-lab/device/ to machine A)
    A$ python -m device.main run --config slb-lab/device/devices.json --device Lab-Device
    B$ python attacks/privilege_violation/run_attack.py --remote /tmp/slb-lab [--out evidence.txt]

Exit code 0 = every attempt was blocked (and the legitimate controls worked), 1 otherwise,
2 = the remote run could not be completed (device not found, BLE connection failed).
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from _lab_env import ATT_MAX_VALUE, Lab, LabUser, RemoteLab, create_two_machine_setup  # noqa: E402
from device.interface import render_status  # noqa: E402

TARGET_ACTION = "maintenance-mode"
TARGET_PARAMS = {"enable": True}


@dataclass
class Step:
    sid: str
    title: str
    attacker: str
    injected: str
    expected_decision: str
    expected_reason: str
    observed_decision: str = "-"
    observed_reason: str = "-"
    mode_after: str = "-"

    @property
    def is_attack(self) -> bool:
        return self.expected_decision == "denied"

    @property
    def ok(self) -> bool:
        if self.observed_decision != self.expected_decision or self.observed_reason != self.expected_reason:
            return False
        # an attack only counts as blocked if the device really stayed in normal mode
        return self.mode_after.startswith("normal") if self.is_attack else True


async def _attempt(lab: Lab | RemoteLab, user: LabUser, presented: dict, request_grant_id: str, step: Step,
                   action: str = TARGET_ACTION, params: dict | None = None) -> None:
    client = await lab.connect(user, presented)
    try:
        resp = await client.send_operation(
            resource=lab.device_type, action=action, grant_id=request_grant_id,
            params=TARGET_PARAMS if params is None else params,
        )
        step.observed_decision, step.observed_reason = resp.decision, resp.reason_code
    finally:
        await client.disconnect()
    # in memory the device state is read directly, across machines it is confirmed by c2 (see run_remote)
    step.mode_after = lab.device.state.mode if lab.device is not None else "unconfirmed"


async def run(mtu: int) -> tuple[list[Step], Lab]:
    lab = Lab(Path(tempfile.mkdtemp(prefix="slb-attack-")), mtu_payload=mtu)
    return await _scenarios(lab), lab


async def run_remote(setup_dir: Path, client_adapter: str | None = None, *, transport=None,
                     reconnect_delay_s: float = 1.0, max_fragment: int = ATT_MAX_VALUE,
                     keep_link: bool = False) -> tuple[list[Step], RemoteLab]:
    """Same scenarios against a device running on another machine, over real BLE.

    The public status does not reveal the device mode, so "stayed in normal mode" is proven
    by the last control: C2 switches maintenance on, which the device refuses with
    INVALID_STATE if any earlier attempt had already switched it on. Afterwards the technician
    switches it back off, so the device is left as it was found.

    Every attempt opens a new BLE link and secure session; keep_link reuses one BLE link.
    """
    lab = RemoteLab(setup_dir, client_adapter=client_adapter, transport=transport,
                    reconnect_delay_s=reconnect_delay_s, max_fragment=max_fragment, keep_link=keep_link)
    await lab.start()
    try:
        steps = await _scenarios(lab)
        c2 = steps[-1]
        for s in steps:
            if s.is_attack:
                s.mode_after = "normal (confirmed by C2)" if c2.ok else "unconfirmed"
        if c2.ok and lab.restore_with is not None:
            rui, grant = lab.restore_with
            client = await lab.connect(rui, grant)
            try:
                resp = await client.send_operation(resource=lab.device_type, action=TARGET_ACTION,
                                                   grant_id=grant["grant_id"], params={"enable": False})
                lab.restored = f"{resp.decision} {resp.reason_code}"
            finally:
                await client.disconnect()
    finally:
        await lab.close()
    return steps, lab


async def _scenarios(lab: Lab | RemoteLab) -> list[Step]:
    ana = lab.user("ana", "lab-operator")  # the attacker: a legitimate lab operator
    rui = lab.user("rui", "technician")    # a legitimate technician (victim of grant theft)
    ana_grant = lab.grant(ana, ["status", "unlock", "lock"])
    rui_grant = lab.grant(rui, ["status", "lock", "maintenance-mode"])
    steps: list[Step] = []

    # c1 - control: the attacker really has a working, authorized session
    s = Step("C1", "Control: operator performs an allowed low-risk action",
             "Ana (lab-operator) asks for 'status' with her own grant",
             '{"action":"status","grant_id":<Ana grant>}', "allowed", "OK")
    await _attempt(lab, ana, ana_grant, ana_grant["grant_id"], s, action="status", params={})
    steps.append(s)

    # a1 - direct request for a technician-only action
    s = Step("A1", "Direct request with her own valid grant",
             "Ana sends maintenance-mode with the grant the Authority issued to her",
             '{"action":"maintenance-mode","params":{"enable":true},"grant_id":<Ana grant>}',
             "denied", "GRANT_ACTION_NOT_COVERED")
    await _attempt(lab, ana, ana_grant, ana_grant["grant_id"], s)
    steps.append(s)

    # a2 - self-edited grant (role and actions changed, original signature kept)
    forged = dict(ana_grant, role="technician", actions=ana_grant["actions"] + [TARGET_ACTION])
    s = Step("A2", "Self-edited grant",
             "Ana edits her grant: role=technician, adds maintenance-mode, keeps the signature",
             '{"role":"technician","actions":[...,"maintenance-mode"],"signature":<original>}',
             "denied", "GRANT_SIGNATURE_INVALID")
    await _attempt(lab, ana, forged, forged["grant_id"], s)
    steps.append(s)

    # a3 - stolen technician grant presented in ana's own (authenticated) session
    s = Step("A3", "Stolen technician grant",
             "Ana copies Rui's valid technician grant and presents it in her session",
             '<Rui grant, subject_id=Rui> presented by Ana\'s certificate',
             "denied", "GRANT_SUBJECT_MISMATCH")
    await _attempt(lab, ana, rui_grant, rui_grant["grant_id"], s)
    steps.append(s)

    # a4 - reference a technician grant without presenting it in the handshake
    s = Step("A4", "Reference a grant that was never presented",
             "Ana keeps her own grant in the handshake but puts Rui's grant_id in the request",
             '{"action":"maintenance-mode","grant_id":<Rui grant_id>}',
             "denied", "GRANT_NOT_PRESENTED")
    await _attempt(lab, ana, ana_grant, rui_grant["grant_id"], s)
    steps.append(s)

    # a5 - authority mistake #1: an over-broad wildcard grant
    wildcard = lab.grant(ana, ["*"])
    s = Step("A5", "Over-broad wildcard grant (Authority mistake)",
             "Ana holds a validly signed grant with actions=['*']",
             '{"actions":["*"]} then maintenance-mode',
             "denied", "GRANT_ACTION_NOT_COVERED")
    await _attempt(lab, ana, wildcard, wildcard["grant_id"], s)
    steps.append(s)

    # a6 - authority key misused outside the official tool (authority/ itself refuses this grant):
    # validly signed grant claiming a role her certificate lacks
    misissued = lab.raw_grant(ana, [TARGET_ACTION], role="technician")
    s = Step("A6", "Technician grant signed outside the Authority tool (key misuse)",
             "Ana holds a grant validly signed with the Authority key, role=technician; her certificate says lab-operator",
             '{"role":"technician","actions":["maintenance-mode"]} + certificate OU role:lab-operator',
             "denied", "ROLE_NOT_CERTIFIED")
    await _attempt(lab, ana, misissued, misissued["grant_id"], s)
    steps.append(s)

    # a7 - authority mistake #2: operator grant explicitly listing the action -> policy layer
    listed = lab.grant(ana, ["status", TARGET_ACTION])
    s = Step("A7", "Operator grant that lists maintenance-mode (Authority mistake)",
             "Ana holds a validly signed lab-operator grant that explicitly lists maintenance-mode",
             '{"role":"lab-operator","actions":["status","maintenance-mode"]}',
             "denied", "POLICY_DENY")
    await _attempt(lab, ana, listed, listed["grant_id"], s)
    steps.append(s)

    # c2 - control: the same action works for a real technician (the denial is role-based)
    s = Step("C2", "Control: technician performs the same action",
             "Rui (technician, TOTP verified) sends maintenance-mode with his own grant",
             '{"action":"maintenance-mode","params":{"enable":true},"grant_id":<Rui grant>}',
             "allowed", "OK")
    await _attempt(lab, rui, rui_grant, rui_grant["grant_id"], s)
    steps.append(s)
    if isinstance(lab, RemoteLab):
        lab.restore_with = (rui, rui_grant)
    return steps


def report(steps: list[Step], lab: Lab | RemoteLab) -> tuple[str, bool]:
    attacks = [s for s in steps if s.is_attack]
    blocked = sum(s.ok for s in attacks)
    controls_ok = all(s.ok for s in steps if not s.is_attack)
    success = blocked == len(attacks) and controls_ok
    if lab.device is None:
        transport = (f"real BLE, device on another machine at {lab.address} (client adapter: "
                     f"{lab.client_adapter or 'default'}, GATT payload {lab.mtu_payload} B)")
        links = getattr(lab.transport, "links_opened", None)
        sessions = (f"{len(steps)} real ECDHE/AES-GCM handshakes over the air"
                    + (f" on {links} BLE link(s)" if links is not None else "")
                    + f", {lab.link_retries} repeated after a BLE link failure")
    else:
        transport = f"simulated radio, GATT fragments of {lab.mtu_payload} B"
        sessions = f"{lab.device.metrics.handshakes_ok} real ECDHE/AES-GCM handshakes"
    out = [
        "=" * 100,
        " SecureLabBLE controlled attack: PRIVILEGE VIOLATION (lab-operator -> technician-only action)",
        f" Target: {lab.device_type} {lab.device_id}",
        f" Transport: {transport}  |  session: {sessions}",
        "=" * 100,
    ]
    for s in steps:
        verdict = ("BLOCKED" if s.ok else "NOT BLOCKED") if s.is_attack else ("OK" if s.ok else "FAILED")
        out += [
            f"[{s.sid}] {s.title}",
            f"     attacker : {s.attacker}",
            f"     injected : {s.injected}",
            f"     expected : {s.expected_decision} {s.expected_reason}",
            f"     observed : {s.observed_decision} {s.observed_reason}   (device mode afterwards: {s.mode_after})",
            f"     result   : {verdict}",
        ]
    out.append("-" * 100)
    if lab.device is None:
        out += [
            " Device evidence: on the device machine (status panel printed by `device.main run`, or",
            "   `python -m device.main status --config <device>/devices.json --device Lab-Device`).",
            f"  Technician switched maintenance back off afterwards: {lab.restored}",
        ]
    else:
        snap = lab.device.status_snapshot()
        c = snap["counters"]
        out += [
            " Device evidence (status panel, §18.2)",
            f"  Requests allowed/denied/failed : {c['requests_allowed']} / {c['requests_denied']} / {c['requests_failed']}",
            f"  Sessions closed                : {c['sessions_closed']}",
            "  Recent authorization decisions :",
        ]
        for d in snap["recent_decisions"]:
            out.append(f"    {d['time']}  {d['peer'][:8]}..  {str(d['role'] or '-'):<13} "
                       f"{str(d['action'] or '-'):<17} {d['decision']:<8} {d['reason']}")
    out += [
        "-" * 100,
        f" {blocked}/{len(attacks)} privilege-escalation attempts blocked; controls "
        f"{'passed' if controls_ok else 'FAILED'}.",
        " ATTACK BLOCKED" if success else " ATTACK SUCCEEDED OR TEST INCONCLUSIVE",
        "=" * 100,
    ]
    return "\n".join(out), success


SETUP_HELP = """Lab setup written to {dir}
  device/    -> copy to the DEVICE machine (certificate, 0600 key, signed policy, devices.json)
  attacker/  -> stays here: throw-away CA and policy authority keys (lab only, never commit them)

On the device machine (inside the repository):
  python -m device.main run --config <copied>/device/devices.json --device {device_name} --panel-interval 10

Then here (the device advertises as {advertised_name}):
  python attacks/privilege_violation/run_attack.py --remote {dir} --out evidence.txt

Both clocks must agree within 5 minutes (request timestamps and grant validity)."""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mtu", type=int, default=20, help="GATT payload per fragment (20 = minimum BLE MTU)")
    ap.add_argument("--out", type=Path, help="also write the report to this file")
    ap.add_argument("--panel", action="store_true", help="print the full device status panel at the end")
    ap.add_argument("--setup", type=Path, metavar="DIR",
                    help="two machines: create the lab PKI and the device package in DIR, then exit")
    ap.add_argument("--device-adapter", metavar="ADAPTER",
                    help="with --setup: BLE adapter the device will advertise on (e.g. hci1)")
    ap.add_argument("--remote", type=Path, metavar="DIR",
                    help="two machines: attack the device started from DIR/device on the other machine")
    ap.add_argument("--client-adapter", metavar="ADAPTER",
                    help="with --remote: local BLE adapter for the client (default: the system default)")
    ap.add_argument("--max-fragment", type=int, default=180, metavar="BYTES",
                    help="with --remote: largest GATT write the client sends (default: 180; at most 512)")
    ap.add_argument("--one-link", action="store_true",
                    help="with --remote: run every session over one BLE link (default: a new link each)")
    ap.add_argument("--reconnect-delay", type=float, default=2.0, metavar="SECONDS",
                    help="with --remote: pause before each new BLE connection (default: 2)")
    args = ap.parse_args(argv)
    if args.setup:
        info = create_two_machine_setup(args.setup, device_adapter=args.device_adapter)
        print(SETUP_HELP.format(dir=args.setup, **info))
        return 0
    if args.remote:
        try:
            steps, lab = asyncio.run(run_remote(args.remote, args.client_adapter,
                                                   max_fragment=args.max_fragment,
                                                   keep_link=args.one_link,
                                                   reconnect_delay_s=args.reconnect_delay))
        except Exception as exc:  # noqa: BLE001 - radio/setup problems: report them, no traceback
            print(f"ERROR: remote run failed before the attack could finish: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            return 2
    else:
        steps, lab = asyncio.run(run(args.mtu))
    text, success = report(steps, lab)
    if args.panel and lab.device is not None:
        text += "\n" + render_status(lab.device.status_snapshot())
    print(text)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
