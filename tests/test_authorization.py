"""Local authorization on the Protected Device: allowed/denied actions for every role (§11, §20)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from device.access_control import DeviceContext, GrantSlot, PolicyState, evaluate
from device.constants import Reason
from device.session_interface import PeerIdentity
from device.signed_objects import (
    AuthorizationGrant,
    DevicePolicy,
    RevocationList,
    SignedBundle,
    SignedObjectError,
)

from _device_testkit import ThrowawayPKI, default_policy_payload, new_id

PKI = ThrowawayPKI.create()
AUTH_PUB = PKI.authority_cert.public_key()
DEVICE_IDS = {
    "storage-cabinet": new_id(),
    "environmental-sensor": new_id(),
    "equipment-controller": new_id(),
}
ACTIONS = {
    "storage-cabinet": ["status", "unlock", "lock", "maintenance-mode"],
    "environmental-sensor": ["read-current", "read-history", "configure-thresholds", "maintenance-mode"],
    "equipment-controller": ["status", "start", "stop", "maintenance-mode"],
}

# Expected decisions of the reference policy: (role, device_type, mode) -> allowed actions.
EXPECTED = {
    ("lab-operator", "storage-cabinet", "normal"): {"status", "unlock", "lock"},
    ("lab-operator", "storage-cabinet", "maintenance"): set(),
    ("lab-operator", "environmental-sensor", "normal"): {"read-current", "read-history"},
    ("lab-operator", "environmental-sensor", "maintenance"): {"read-current", "read-history"},
    ("lab-operator", "equipment-controller", "normal"): {"status", "start", "stop"},
    ("lab-operator", "equipment-controller", "maintenance"): set(),
    ("technician", "storage-cabinet", "normal"): {"status", "lock", "maintenance-mode"},
    ("technician", "storage-cabinet", "maintenance"): {"status", "lock", "maintenance-mode"},
    ("technician", "environmental-sensor", "normal"): {"read-current", "read-history", "maintenance-mode"},
    ("technician", "environmental-sensor", "maintenance"): {"read-current", "read-history", "configure-thresholds", "maintenance-mode"},
    ("technician", "equipment-controller", "normal"): {"status", "stop", "maintenance-mode"},
    ("technician", "equipment-controller", "maintenance"): {"status", "stop", "maintenance-mode"},
    ("auditor", "storage-cabinet", "normal"): {"status"},
    ("auditor", "storage-cabinet", "maintenance"): {"status"},
    ("auditor", "environmental-sensor", "normal"): {"read-current", "read-history"},
    ("auditor", "environmental-sensor", "maintenance"): {"read-current", "read-history"},
    ("auditor", "equipment-controller", "normal"): {"status"},
    ("auditor", "equipment-controller", "maintenance"): {"status"},
    # Optional role with no rule in the reference policy: default deny everywhere.
    ("incident-responder", "storage-cabinet", "normal"): set(),
    ("incident-responder", "environmental-sensor", "normal"): set(),
    ("incident-responder", "equipment-controller", "normal"): set(),
}


def _policy(payload=None, version=1, **kw) -> DevicePolicy:
    b = SignedBundle.from_dict(PKI.bundle("policy", version, payload or default_policy_payload(), **kw))
    return DevicePolicy.from_bundle(b)


POLICY = _policy()


def _ctx(dtype: str, mode: str = "normal", zone: str | None = "lab-1") -> DeviceContext:
    return DeviceContext(
        device_id=DEVICE_IDS[dtype], device_type=dtype, zone=zone, mode=mode,
        supported_actions=frozenset(ACTIONS[dtype]),
    )


def _peer(subject: str, roles=(), fp="aa" * 32, serial="1234") -> PeerIdentity:
    return PeerIdentity(subject_id=subject, cert_fingerprint=fp, cert_serial=serial, roles=tuple(roles))


def _slot(raw) -> GrantSlot:
    try:
        return GrantSlot(AuthorizationGrant.parse_and_verify(raw, public_key=AUTH_PUB))
    except SignedObjectError as exc:
        return GrantSlot(None, exc.reason_code)


def _state(policy=POLICY, revs=None, expired=False, stale=False) -> PolicyState:
    return PolicyState(policy=policy, policy_expired=expired, revocations=revs or RevocationList(), revocation_stale=stale)


def _eval(dtype, action, raw_grant, *, peer=None, mode="normal", state=None, now=None, zone="lab-1"):
    slot = _slot(raw_grant)
    gid = raw_grant.get("grant_id", "x")
    return evaluate(
        device=_ctx(dtype, mode, zone), policy_state=state or _state(),
        peer=peer or _peer(raw_grant["subject_id"], roles=(raw_grant.get("role", ""),)), grants={gid: slot},
        action=action, grant_id=gid, now=now or datetime.now(timezone.utc),
    )


@pytest.mark.parametrize("key", sorted(EXPECTED))
def test_role_matrix(key) -> None:
    role, dtype, mode = key
    user = new_id()
    # Broadest possible grant for the role so that the *policy* is what decides.
    grant = PKI.grant(user, role, ACTIONS[dtype], device_types=[dtype])
    allowed = {a for a in ACTIONS[dtype] if _eval(dtype, a, grant, mode=mode).allowed}
    assert allowed == EXPECTED[key]


def test_privilege_violation_lab_operator_cannot_enter_maintenance() -> None:
    user = new_id()
    g = PKI.grant(user, "lab-operator", ["maintenance-mode"], device_types=["*"])
    d = _eval("equipment-controller", "maintenance-mode", g)
    assert not d.allowed and d.reason_code == Reason.POLICY_DENY


def test_grant_scope_limits_policy() -> None:
    user = new_id()
    g = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"])
    assert _eval("storage-cabinet", "status", g).allowed
    d = _eval("storage-cabinet", "unlock", g)
    assert d.reason_code == Reason.GRANT_ACTION_NOT_COVERED


def test_wildcard_never_covers_high_risk_actions() -> None:
    user = new_id()
    g = PKI.grant(user, "lab-operator", ["*"], device_types=["storage-cabinet"])
    assert _eval("storage-cabinet", "status", g).allowed
    assert _eval("storage-cabinet", "unlock", g).reason_code == Reason.GRANT_ACTION_NOT_COVERED
    wildcard_policy = _policy({"rules": [{"role": "lab-operator", "device_types": ["*"], "actions": ["*"], "modes": ["normal"]}]})
    g2 = PKI.grant(user, "lab-operator", ["unlock", "status"], device_types=["storage-cabinet"])
    st = _state(policy=wildcard_policy)
    assert _eval("storage-cabinet", "status", g2, state=st).allowed
    assert _eval("storage-cabinet", "unlock", g2, state=st).reason_code == Reason.POLICY_DENY


def test_grant_bound_to_device_id() -> None:
    user = new_id()
    g = PKI.grant(user, "lab-operator", ["status"], device_ids=[DEVICE_IDS["storage-cabinet"]])
    assert _eval("storage-cabinet", "status", g).allowed
    other = PKI.grant(user, "lab-operator", ["status"], device_ids=[new_id()])
    assert _eval("storage-cabinet", "status", other).reason_code == Reason.GRANT_DEVICE_NOT_COVERED


def test_stolen_grant_used_by_other_identity_is_denied() -> None:
    alice, mallory = new_id(), new_id()
    g = PKI.grant(alice, "lab-operator", ["unlock"], device_types=["storage-cabinet"])
    d = _eval("storage-cabinet", "unlock", g, peer=_peer(mallory))
    assert not d.allowed and d.reason_code == Reason.GRANT_SUBJECT_MISMATCH


def test_forged_and_tampered_grants() -> None:
    user = new_id()
    rogue_key = PKI.issue("rogue")[0]
    forged = PKI.grant(user, "technician", ["maintenance-mode"], device_types=["*"], key=rogue_key)
    assert _eval("storage-cabinet", "maintenance-mode", forged).reason_code == Reason.GRANT_SIGNATURE_INVALID
    g = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"])
    g["role"] = "technician"  # privilege escalation by editing a signed field
    assert _eval("storage-cabinet", "status", g).reason_code == Reason.GRANT_SIGNATURE_INVALID
    g2 = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"])
    g2["extra"] = 1
    assert _eval("storage-cabinet", "status", g2).reason_code == Reason.GRANT_INVALID


def test_grant_validity_period() -> None:
    user = new_id()
    now = datetime.now(timezone.utc)
    expired = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"],
                        not_before=now - timedelta(hours=2), not_after=now - timedelta(hours=1))
    assert _eval("storage-cabinet", "status", expired).reason_code == Reason.GRANT_EXPIRED
    future = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"],
                       not_before=now + timedelta(hours=1), not_after=now + timedelta(hours=2))
    assert _eval("storage-cabinet", "status", future).reason_code == Reason.GRANT_NOT_YET_VALID


def test_revoked_grant_and_revoked_identity() -> None:
    user = new_id()
    g = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"])
    revs = RevocationList(version=2, revoked_grant_ids=frozenset({g["grant_id"]}))
    assert _eval("storage-cabinet", "status", g, state=_state(revs=revs)).reason_code == Reason.GRANT_REVOKED
    revs = RevocationList(version=2, revoked_ids=frozenset({user}))
    assert _eval("storage-cabinet", "status", g, state=_state(revs=revs)).reason_code == Reason.PEER_REVOKED
    revs = RevocationList(version=2, revoked_cert_serials=frozenset({"1234"}))
    assert _eval("storage-cabinet", "status", g, state=_state(revs=revs)).reason_code == Reason.PEER_CERT_REVOKED


def test_role_must_match_certified_roles() -> None:
    user = new_id()
    g = PKI.grant(user, "technician", ["status"], device_types=["storage-cabinet"])
    d = _eval("storage-cabinet", "status", g, peer=_peer(user, roles=["lab-operator"]))
    assert d.reason_code == Reason.ROLE_NOT_CERTIFIED
    assert _eval("storage-cabinet", "status", g, peer=_peer(user, roles=["technician"])).allowed
    # Roles are mandatory in user certificates: a certificate without roles is denied.
    assert _eval("storage-cabinet", "status", g, peer=_peer(user, roles=[])).reason_code == Reason.ROLE_NOT_CERTIFIED


def test_policy_version_binding() -> None:
    user = new_id()
    newer = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"], policy_version=5)
    assert _eval("storage-cabinet", "status", newer).reason_code == Reason.GRANT_POLICY_VERSION_INVALID
    p3 = _policy(dict(default_policy_payload(), min_grant_policy_version=3), version=3)
    old = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"], policy_version=2)
    assert _eval("storage-cabinet", "status", old, state=_state(policy=p3)).reason_code == Reason.GRANT_POLICY_VERSION_INVALID


def test_context_zone_and_time_window() -> None:
    user = new_id()
    g = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"], context={"zone": "lab-2"})
    assert _eval("storage-cabinet", "status", g).reason_code == Reason.GRANT_CONTEXT_ZONE
    noon = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
    night = datetime(2026, 12, 21, 23, 30, tzinfo=timezone.utc)
    g = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"],
                  context={"time_window": {"start": "08:00", "end": "20:00"}},
                  not_before=noon - timedelta(days=1), not_after=noon + timedelta(days=1))
    assert _eval("storage-cabinet", "status", g, now=noon).allowed
    assert _eval("storage-cabinet", "status", g, now=night).reason_code == Reason.GRANT_CONTEXT_TIME
    tw_policy = _policy({"rules": [{"role": "lab-operator", "device_types": ["storage-cabinet"], "actions": ["status"],
                                    "modes": ["normal"], "time_window": {"start": "22:00", "end": "06:00"}}]})
    g = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"],
                  not_before=noon - timedelta(days=1), not_after=noon + timedelta(days=1))
    assert _eval("storage-cabinet", "status", g, state=_state(policy=tw_policy), now=night).allowed
    assert _eval("storage-cabinet", "status", g, state=_state(policy=tw_policy), now=noon).reason_code == Reason.POLICY_TIME_WINDOW


def test_default_deny_without_trustworthy_policy() -> None:
    user = new_id()
    g = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"])
    assert _eval("storage-cabinet", "status", g, state=_state(policy=None)).reason_code == Reason.NO_POLICY
    assert _eval("storage-cabinet", "status", g, state=_state(expired=True)).reason_code == Reason.POLICY_EXPIRED
    assert _eval("storage-cabinet", "status", g, state=_state(stale=True)).reason_code == Reason.REVOCATION_STALE


def test_unknown_action_and_missing_grant() -> None:
    user = new_id()
    g = PKI.grant(user, "lab-operator", ["status"], device_types=["storage-cabinet"])
    assert _eval("storage-cabinet", "self-destruct", g).reason_code == Reason.UNKNOWN_ACTION
    d = evaluate(device=_ctx("storage-cabinet"), policy_state=_state(), peer=_peer(user), grants={},
                 action="status", grant_id="nope", now=datetime.now(timezone.utc))
    assert d.reason_code == Reason.GRANT_NOT_PRESENTED


def test_malformed_policy_payload_rejected() -> None:
    for payload in (
        {"rules": "all"},
        {"rules": [{"role": "root", "device_types": ["*"], "actions": ["*"]}]},
        {"rules": [{"role": "auditor", "device_types": ["*"], "actions": ["status"], "modes": ["party"]}]},
        {"rules": [], "min_grant_policy_version": -1},
    ):
        with pytest.raises(SignedObjectError):
            _policy(payload)


def test_identifiers_with_trailing_newline_rejected() -> None:
    # A regex anchored with "$" would accept "…\n"; such a grant_id could dodge revocation.
    g = PKI.grant(new_id(), "lab-operator", ["status"], device_types=["storage-cabinet"],
                  grant_id=new_id() + "\n")
    with pytest.raises(SignedObjectError) as ei:
        AuthorizationGrant.parse_and_verify(g, public_key=AUTH_PUB)
    assert ei.value.reason_code == Reason.GRANT_INVALID


@pytest.mark.parametrize("window", [{"start": "08:00\n", "end": "18:00"}, {"start": "٠٨:٠٠", "end": "18:00"}])
def test_time_window_requires_plain_hh_mm(window) -> None:
    g = PKI.grant(new_id(), "lab-operator", ["status"], device_types=["storage-cabinet"],
                  context={"time_window": window})
    with pytest.raises(SignedObjectError):
        AuthorizationGrant.parse_and_verify(g, public_key=AUTH_PUB)
