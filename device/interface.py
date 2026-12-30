"""Text interface of the Protected Device (§18.2).

Shows: device identifier and certificate fingerprint, current mode, policy and revocation
versions, active session and peer identifier, record/replay counters and recent
authorization decisions. Never shows keys, grant signatures or plaintext payloads.
"""

from __future__ import annotations

from typing import Any


def _line(label: str, value: Any) -> str:
    return f"  {label:<24}{value}"


def render_status(s: dict[str, Any]) -> str:
    out = [
        "=" * 78,
        f" SecureLabBLE Protected Device — {s['name']} ({s['device_type']})",
        "=" * 78,
        _line("Device ID", s["device_id"]),
        _line("Cert SHA-256", s["cert_fingerprint"]),
        _line("Zone", s.get("zone") or "-"),
        _line("Mode", str(s["mode"]).upper()),
        _line("Policy version", f"{s['policy_version']}{'  (EXPIRED)' if s.get('policy_expired') else ''}"),
        _line("Revocation version", f"{s['revocation_version']}{'  (STALE)' if s.get('revocation_stale') else ''}"),
        _line("Session protocol", s.get("session_protocol", "?")),
        "",
        " Active session",
    ]
    a = s.get("active_session")
    if not a:
        out.append("  (none)")
    else:
        out += [
            _line("Session ID", a["session_id"]),
            _line("Peer ID", a["peer_id"]),
            _line("Peer roles (cert)", ", ".join(a["peer_roles"]) or "-"),
            _line("Peer cert SHA-256", a["peer_cert_fingerprint"][:32] + "…"),
            _line("Suite / version", f"{a['cipher_suite']} / {a['protocol_version']}"),
            _line("Key fingerprint", a["key_fingerprint"]),
            _line("Established", a["established_at"]),
            _line("Idle (s)", a["idle_s"]),
            _line("Records in/out", f"{a['records_in']} / {a['records_out']}"),
            _line("Replays rejected", a["replays_rejected"]),
            _line("Sequence counters", a.get("sequence_counters") or "-"),
        ]
        for gid, st in a["grants"].items():
            allowed = ", ".join(a["allowed_actions"].get(gid, [])) or "none"
            out.append(_line(f"Grant {gid[:8]}…", f"{st}; allowed now: {allowed}"))
    c = s["counters"]
    out += [
        "",
        " Counters",
        _line("Handshakes ok/failed", f"{c['handshakes_ok']} / {c['handshakes_failed']}"),
        _line("Records in/out/rejected", f"{c['records_in']} / {c['records_out']} / {c['records_rejected']}"),
        _line("Replays rejected", c["replays_rejected"]),
        _line("Integrity failures", c["integrity_failures"]),
        _line("Requests A/D/F", f"{c['requests_allowed']} / {c['requests_denied']} / {c['requests_failed']}"),
        _line("Bundles acc/rej", f"{c['bundles_accepted']} / {c['bundles_rejected']}"),
        _line("Framing errors", c["framing_errors"]),
        _line("Sessions closed", c["sessions_closed"] or "-"),
        "",
        " Recent authorization decisions",
    ]
    decisions = s.get("recent_decisions") or []
    if not decisions:
        out.append("  (none)")
    for d in decisions[-10:]:
        out.append(
            f"  {d['time']}  {str(d['peer'])[:8]}…  {str(d['role'] or '-'):<13} "
            f"{str(d['action'] or '-'):<21} {d['decision']:<8} {d['reason']}"
        )
    out.append("=" * 78)
    return "\n".join(out)
