"""Local Policy Decision Point of the Protected Device (§11).

Decision = RBAC (role from a verified, signed grant, cross-checked with the certificate)
           ∩ signed grant scope (subject, device, action, validity, revocation)
           ∩ signed device policy (role x device type x action)
           ∩ context (device mode, daily time window, laboratory zone).

Everything not explicitly allowed is denied. High-risk actions are never matched by a
"*" wildcard, neither in policy rules nor in grants (§12).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Mapping

from .constants import Reason
from .session_interface import PeerIdentity
from .signed_objects import AuthorizationGrant, DevicePolicy, RevocationList, normalize_serial


@dataclass(frozen=True)
class DeviceContext:
    device_id: str
    device_type: str
    zone: str | None
    mode: str
    supported_actions: frozenset[str]


@dataclass(frozen=True)
class PolicyState:
    policy: DevicePolicy | None
    policy_expired: bool
    revocations: RevocationList
    revocation_stale: bool


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason_code: str
    role: str | None = None
    grant_id: str | None = None

    @classmethod
    def deny(cls, reason: str, *, role: str | None = None, grant_id: str | None = None) -> "Decision":
        return cls(False, reason, role, grant_id)


@dataclass(frozen=True)
class GrantSlot:
    """A grant presented in the session: either verified, or the reason it was rejected."""

    grant: AuthorizationGrant | None
    rejection_reason: str | None = None


def peer_revocation_reason(peer: PeerIdentity, revs: RevocationList) -> str | None:
    if peer.subject_id.lower() in revs.revoked_ids:
        return Reason.PEER_REVOKED
    if peer.cert_fingerprint.lower() in revs.revoked_cert_fingerprints:
        return Reason.PEER_CERT_REVOKED
    if normalize_serial(peer.cert_serial) in revs.revoked_cert_serials:
        return Reason.PEER_CERT_REVOKED
    return None


def evaluate(
    *,
    device: DeviceContext,
    policy_state: PolicyState,
    peer: PeerIdentity,
    grants: Mapping[str, GrantSlot],
    action: str,
    grant_id: str,
    now: datetime,
) -> Decision:
    policy = policy_state.policy
    revs = policy_state.revocations

    # 1. Trustworthy policy and revocation state
    if policy is None:
        return Decision.deny(Reason.NO_POLICY)
    if policy_state.policy_expired:
        return Decision.deny(Reason.POLICY_EXPIRED)
    if policy_state.revocation_stale:
        return Decision.deny(Reason.REVOCATION_STALE)

    # 2. has the person been revoked
    peer_reason = peer_revocation_reason(peer, revs)
    if peer_reason is not None:
        return Decision.deny(peer_reason)

    # 3. only supported actions
    if action not in device.supported_actions:
        return Decision.deny(Reason.UNKNOWN_ACTION)

    # 4. grants
    slot = grants.get(grant_id)
    if slot is None:
        return Decision.deny(Reason.GRANT_NOT_PRESENTED, grant_id=grant_id)
    if slot.grant is None:
        return Decision.deny(slot.rejection_reason or Reason.GRANT_INVALID, grant_id=grant_id)
    g = slot.grant
    deny = lambda reason: Decision.deny(reason, role=g.role, grant_id=g.grant_id)  # noqa: E731

    if g.grant_id in revs.revoked_grant_ids:
        return deny(Reason.GRANT_REVOKED)
    if g.subject_id != peer.subject_id.lower():
        return deny(Reason.GRANT_SUBJECT_MISMATCH)
    if now < g.not_before:
        return deny(Reason.GRANT_NOT_YET_VALID)
    if now > g.not_after:
        return deny(Reason.GRANT_EXPIRED)
    # the grant's role must be in the certificate, roles are mandatory in user certificates
    # so a certificate without roles is denied (fail closed)
    if g.role not in peer.roles:
        return deny(Reason.ROLE_NOT_CERTIFIED)
    if not (policy.min_grant_policy_version <= g.policy_version <= policy.version):
        return deny(Reason.GRANT_POLICY_VERSION_INVALID)
    if not g.covers_device(device.device_id, device.device_type):
        return deny(Reason.GRANT_DEVICE_NOT_COVERED)
    if not g.covers_action(action):
        return deny(Reason.GRANT_ACTION_NOT_COVERED)
    if g.zone is not None and g.zone != device.zone:
        return deny(Reason.GRANT_CONTEXT_ZONE)
    if g.time_window is not None and not g.time_window.contains(now):
        return deny(Reason.GRANT_CONTEXT_TIME)

    # 5. device policy (RBAC + contextual attributes)
    candidates = [
        r for r in policy.rules
        if r.role == g.role and r.matches_device_type(device.device_type) and r.matches_action(action)
    ]
    if not candidates:
        return deny(Reason.POLICY_DENY)
    in_mode = [r for r in candidates if device.mode in r.modes]
    if not in_mode:
        return deny(Reason.POLICY_MODE)
    if not any(r.time_window is None or r.time_window.contains(now) for r in in_mode):
        return deny(Reason.POLICY_TIME_WINDOW)

    return Decision(True, Reason.OK, role=g.role, grant_id=g.grant_id)


def allowed_actions(
    *,
    device: DeviceContext,
    policy_state: PolicyState,
    peer: PeerIdentity,
    grants: Mapping[str, GrantSlot],
    now: datetime,
) -> dict[str, list[str]]:
    """actions each presented grant currently permits"""
    out: dict[str, list[str]] = {}
    for gid in grants:
        out[gid] = sorted(
            a for a in device.supported_actions
            if evaluate(device=device, policy_state=policy_state, peer=peer, grants=grants,
                        action=a, grant_id=gid, now=now).allowed
        )
    return out
