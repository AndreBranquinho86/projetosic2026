"""Protected Device core: session lifecycle, request handling, management, metrics.

This module is *sans-IO*: every entry point takes the bytes of one complete (reassembled)
GATT message and returns a list of `(characteristic_uuid, message_bytes)` to send back.
`device/ble_server.py` adapts it to real BLE (bless/BlueZ); tests drive it in memory.

Security invariants enforced here:
  * No application command is processed without an established secure session (§10).
  * Every request is authorized locally by `access_control.evaluate` (default deny, §11.2).
  * Request freshness + device-wide request-id cache complement record sequence numbers
    (defense in depth for replay within and across sessions, §6.3).
  * Revoked peers never keep a session; revoked grants are denied immediately (§7.4).
  * Integrity failures terminate the session (fail-closed); replays are dropped and counted.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import logging
import time
from typing import Any, Callable

from cryptography import x509

from .access_control import (
    Decision,
    DeviceContext,
    GrantSlot,
    PolicyState,
    allowed_actions,
    evaluate,
    peer_revocation_reason,
)
from .constants import (
    ACTION_MAINTENANCE_MODE,
    CHAR_HANDSHAKE_UUID,
    CHAR_MANAGEMENT_UUID,
    CHAR_SECURE_RECORD_UUID,
    DECISION_ALLOWED,
    DECISION_DENIED,
    DECISION_FAILED,
    DEFAULT_HANDSHAKE_TIMEOUT_S,
    DEFAULT_IDLE_TIMEOUT_S,
    DEFAULT_MAX_SESSION_LIFETIME_S,
    MAX_ID_FIELD_LEN,
    MAX_PARAMS,
    MAX_PUBLIC_STATUS,
    MAX_REQUEST_PLAINTEXT,
    MODE_MAINTENANCE,
    MODE_NORMAL,
    PROTOCOL_VERSION,
    RECENT_DECISIONS_KEPT,
    REQUEST_FRESHNESS_WINDOW_S,
    REQUEST_ID_CACHE_SIZE,
    Reason,
)
from .resources import Resource, ResourceError
from .session_interface import (
    DeviceSessionProtocol,
    HandshakeContext,
    HandshakeError,
    RecordError,
    SecureSession,
    ServerHandshake,
    SessionClosedByPeer,
)
from .signed_objects import (
    AuthorizationGrant,
    SignedObjectError,
    cert_fingerprint,
    is_hex128,
    normalize_serial,
    parse_iso_utc,
)
from .state_manager import DeviceStateManager

log = logging.getLogger("securelabble.device")

Outgoing = list[tuple[str, bytes]]
REQUEST_FIELDS = {"resource", "action", "request_id", "grant_id", "params", "timestamp"}
REPLAY_REASONS = {"REPLAY_DETECTED", "SEQUENCE_REPLAY", "DUPLICATE_SEQUENCE", "STALE_SEQUENCE"}


def _is_safe_text(value: Any) -> bool:
    """Bounded, printable-ASCII identifier: client-supplied strings end up in logs and in the
    device UI, so control characters (e.g. terminal escape sequences) are never accepted"""
    return (
        isinstance(value, str)
        and 0 < len(value) <= MAX_ID_FIELD_LEN
        and value.isascii()
        and value.isprintable()
    )


@dataclass
class DeviceIdentity:
    device_id: str
    name: str
    device_type: str
    zone: str | None
    certificate: x509.Certificate
    chain: list[x509.Certificate]  # device cert first 
    private_key: Any
    trust_anchor: x509.Certificate
    authority_cert: x509.Certificate

    @property
    def fingerprint(self) -> str:
        return cert_fingerprint(self.certificate)


@dataclass
class SessionLimits:
    idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S
    max_lifetime_s: float = DEFAULT_MAX_SESSION_LIFETIME_S
    handshake_timeout_s: float = DEFAULT_HANDSHAKE_TIMEOUT_S


@dataclass
class ActiveSession:
    session: SecureSession
    grants: dict[str, GrantSlot]
    established_mono: float
    established_wall: str
    last_activity_mono: float
    records_in: int = 0
    records_out: int = 0
    replays_rejected: int = 0


@dataclass
class Metrics:
    handshakes_ok: int = 0
    handshakes_failed: int = 0
    records_in: int = 0
    records_out: int = 0
    records_rejected: int = 0
    replays_rejected: int = 0
    integrity_failures: int = 0
    requests_allowed: int = 0
    requests_denied: int = 0
    requests_failed: int = 0
    bundles_accepted: int = 0
    bundles_rejected: int = 0
    framing_errors: int = 0
    sessions_closed: dict[str, int] = field(default_factory=dict)

    def closed(self, reason: str) -> None:
        self.sessions_closed[reason] = self.sessions_closed.get(reason, 0) + 1


class ProtectedDevice:
    def __init__(
        self,
        *,
        identity: DeviceIdentity,
        state: DeviceStateManager,
        resource: Resource,
        session_protocol: DeviceSessionProtocol | None,
        limits: SessionLimits | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        mono_clock: Callable[[], float] = time.monotonic,
        on_event: Callable[[str], None] | None = None,
    ) -> None:
        if resource.device_type != identity.device_type:
            raise ValueError("Resource type does not match device type.")
        self.identity = identity
        self.state = state
        self.resource = resource
        self.session_protocol = session_protocol
        self.limits = limits or SessionLimits()
        self._wall = wall_clock
        self._mono = mono_clock
        self._on_event = on_event
        self.metrics = Metrics()
        self.active: ActiveSession | None = None
        self._handshake: ServerHandshake | None = None
        self._handshake_started: float = 0.0
        self._request_ids: OrderedDict[str, float] = OrderedDict()
        self.recent_decisions: deque[dict[str, Any]] = deque(maxlen=RECENT_DECISIONS_KEPT)
        self.started_at = self._wall().isoformat()
        self.resource.restore(self.state.resource_state)

    # ------------------------------------------------------------------ helpers

    def _event(self, msg: str) -> None:
        log.info(msg)
        if self._on_event is not None:
            self._on_event(msg)

    @property
    def supported_actions(self) -> frozenset[str]:
        return frozenset(self.resource.actions) | {ACTION_MAINTENANCE_MODE}

    def _device_ctx(self) -> DeviceContext:
        return DeviceContext(
            device_id=self.identity.device_id,
            device_type=self.identity.device_type,
            zone=self.identity.zone,
            mode=self.state.mode,
            supported_actions=self.supported_actions,
        )

    def _policy_state(self) -> PolicyState:
        return PolicyState(
            policy=self.state.policy,
            policy_expired=self.state.policy_expired(),
            revocations=self.state.revocations,
            revocation_stale=self.state.revocation_stale(),
        )

    def is_certificate_revoked(self, cert: x509.Certificate) -> str | None:
        """Callback handed to the handshake (§10.2.6)."""
        revs = self.state.revocations
        if cert_fingerprint(cert) in revs.revoked_cert_fingerprints:
            return Reason.PEER_CERT_REVOKED
        if normalize_serial(f"{cert.serial_number:x}") in revs.revoked_cert_serials:
            return Reason.PEER_CERT_REVOKED
        return None

    # ------------------------------------------------------------------ public status

    def public_status(self) -> bytes:
        """status that anyone can read"""
        body = json.dumps(
            {
                "protocol_version": PROTOCOL_VERSION,
                "device_type": self.identity.device_type,
                "truncated_id": self.identity.device_id[:8],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        assert len(body) <= MAX_PUBLIC_STATUS
        return body

    # ------------------------------------------------------------------ handshake

    def on_handshake_message(self, message: bytes) -> Outgoing:
        if self.session_protocol is None:
            self.metrics.handshakes_failed += 1
            self._event("Handshake refused: secure session protocol not configured (fail-closed).")
            return []

        now = self._mono()
        if self._handshake is not None and now - self._handshake_started > self.limits.handshake_timeout_s:
            self._handshake = None
        fresh = self._handshake is None
        if fresh:
            self._handshake = self._new_handshake()
            self._handshake_started = now
        try:
            assert self._handshake is not None
            result = self._handshake.receive(message)
        except HandshakeError as exc:
            self._handshake = None
            if not fresh:
                # The peer may have restarted its handshake: retry once with fresh state.
                return self.on_handshake_message(message)
            self.metrics.handshakes_failed += 1
            self._event(f"Handshake failed: {exc.reason_code}")
            return [(CHAR_HANDSHAKE_UUID, exc.alert)] if exc.alert else []
        except Exception as exc:  # noqa: BLE001 - never let a protocol bug open the device
            self._handshake = None
            self.metrics.handshakes_failed += 1
            self._event(f"Handshake failed (internal error): {type(exc).__name__}")
            return []

        out: Outgoing = [(CHAR_HANDSHAKE_UUID, m) for m in result.outgoing]
        if result.session is not None:
            self._handshake = None
            self._install_session(result.session)
        return out

    def _new_handshake(self) -> ServerHandshake:
        assert self.session_protocol is not None
        ctx = HandshakeContext(
            device_id=self.identity.device_id,
            device_type=self.identity.device_type,
            certificate_chain=list(self.identity.chain),
            private_key=self.identity.private_key,
            trust_anchor=self.identity.trust_anchor,
            is_certificate_revoked=self.is_certificate_revoked,
        )
        return self.session_protocol.new_handshake(ctx)

    def _install_session(self, session: SecureSession) -> None:
        if self.active is not None:
            # Single-central design: a newly *authenticated* session replaces the old one.
            self._end_session("REPLACED", send_close=False)
        grants: dict[str, GrantSlot] = {}
        authority_key = self.identity.authority_cert.public_key()
        for raw in list(session.presented_grants or [])[:16]:
            gid = raw.get("grant_id") if isinstance(raw, dict) else None
            key = gid if is_hex128(gid) else f"invalid-{len(grants)}"
            try:
                grants[key] = GrantSlot(AuthorizationGrant.parse_and_verify(raw, public_key=authority_key))
            except SignedObjectError as exc:
                grants[key] = GrantSlot(None, exc.reason_code)
        now = self._mono()
        self.active = ActiveSession(
            session=session,
            grants=grants,
            established_mono=now,
            established_wall=self._wall().isoformat(),
            last_activity_mono=now,
        )
        self.metrics.handshakes_ok += 1
        peer = session.peer
        self._event(
            f"Session {session.session_id} established with {peer.subject_id} "
            f"(suite={session.cipher_suite}, key_fp={session.key_fingerprint}, grants={len(grants)})"
        )
        reason = peer_revocation_reason(peer, self.state.revocations)
        if reason is not None:
            self._end_session(reason, send_close=False)

    # ------------------------------------------------------------------ records

    def on_record_message(self, record: bytes) -> Outgoing:
        act = self.active
        if act is not None:
            expiry = self._expiry_reason(act)
            if expiry is not None:
                # Do not wait for the next tick: an expired session never processes records.
                self._end_session(expiry, send_close=False)
                act = None
        if act is None:
            self.metrics.records_rejected += 1
            return []
        try:
            plaintext = act.session.unprotect(record)
        except SessionClosedByPeer:
            self._end_session("PEER_CLOSED", send_close=False)
            return []
        except RecordError as exc:
            self.metrics.records_rejected += 1
            if exc.reason_code in REPLAY_REASONS:
                self.metrics.replays_rejected += 1
                act.replays_rejected += 1
                self._event(f"Replayed record rejected ({exc.reason_code}).")
                return []
            self.metrics.integrity_failures += 1
            self._event(f"Record rejected ({exc.reason_code}); terminating session.")
            self._end_session(exc.reason_code, send_close=False)
            return []
        except Exception as exc:  # noqa: BLE001
            self.metrics.records_rejected += 1
            self.metrics.integrity_failures += 1
            self._end_session(f"INTERNAL_{type(exc).__name__}", send_close=False)
            return []

        act.records_in += 1
        self.metrics.records_in += 1
        act.last_activity_mono = self._mono()

        response = self._handle_request(act, plaintext)
        if self.active is not act:  # session ended while handling (should not happen)
            return []
        body = json.dumps(response, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            out: Outgoing = [(CHAR_SECURE_RECORD_UUID, act.session.protect(body))]
        except Exception as exc:  # noqa: BLE001 - cannot answer securely: fail closed
            self._end_session(f"INTERNAL_{type(exc).__name__}", send_close=False)
            return []
        act.records_out += 1
        self.metrics.records_out += 1
        if act.session.needs_rekey():
            out += self._end_session("REKEY_REQUIRED", send_close=True)
        return out

    def _respond(self, request_id: str, decision: str, reason: str, result: dict[str, Any] | None = None) -> dict[str, Any]:
        resp: dict[str, Any] = {"request_id": request_id, "decision": decision, "reason_code": reason}
        if decision == DECISION_ALLOWED and result is not None:
            resp["result_data"] = result
        return resp

    def _handle_request(self, act: ActiveSession, plaintext: bytes) -> dict[str, Any]:
        req, request_id, err = self._parse_request(plaintext)
        if err is not None:
            return self._record_decision(act, None, request_id, DECISION_DENIED, err)
        assert req is not None

        resource, action, grant_id, params = req["resource"], req["action"], req["grant_id"], req["params"]
        if resource not in (self.identity.device_type, self.identity.device_id):
            return self._record_decision(act, req, request_id, DECISION_DENIED, Reason.RESOURCE_MISMATCH)

        decision = evaluate(
            device=self._device_ctx(),
            policy_state=self._policy_state(),
            peer=act.session.peer,
            grants=act.grants,
            action=action,
            grant_id=grant_id,
            now=self._wall(),
        )
        if not decision.allowed:
            return self._record_decision(act, req, request_id, DECISION_DENIED, decision.reason_code, decision)

        try:
            result = self._execute(action, params)
        except ResourceError as exc:
            return self._record_decision(act, req, request_id, DECISION_FAILED, exc.reason_code, decision)
        except Exception:  # noqa: BLE001
            log.exception("Resource execution error")
            return self._record_decision(act, req, request_id, DECISION_FAILED, Reason.RESOURCE_ERROR, decision)
        return self._record_decision(act, req, request_id, DECISION_ALLOWED, Reason.OK, decision, result)

    def _parse_request(self, plaintext: bytes) -> tuple[dict[str, Any] | None, str, str | None]:
        if len(plaintext) > MAX_REQUEST_PLAINTEXT:
            return None, "invalid", Reason.REQUEST_TOO_LARGE
        try:
            req = json.loads(plaintext.decode("utf-8"))
        except (ValueError, RecursionError):  # includes UnicodeDecodeError / JSONDecodeError
            return None, "invalid", Reason.MALFORMED_REQUEST
        if not isinstance(req, dict):
            return None, "invalid", Reason.MALFORMED_REQUEST
        rid = req.get("request_id")
        request_id = rid if _is_safe_text(rid) else "invalid"
        if request_id == "invalid" or set(req) - REQUEST_FIELDS:
            return None, request_id, Reason.MALFORMED_REQUEST
        for key in ("resource", "action", "grant_id"):
            if not _is_safe_text(req.get(key)):
                return None, request_id, Reason.MALFORMED_REQUEST
        params = req.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict) or len(params) > MAX_PARAMS:
            return None, request_id, Reason.INVALID_PARAMS
        req["params"] = params

        # Freshness: client timestamp within the window (wall clock).
        try:
            ts = parse_iso_utc(req.get("timestamp"))
        except ValueError:
            return None, request_id, Reason.MALFORMED_REQUEST
        now = self._wall()
        if abs((now - ts).total_seconds()) > REQUEST_FRESHNESS_WINDOW_S:
            return None, request_id, Reason.REQUEST_STALE

        # Device-wide request-id cache (covers the freshness window, bounded).
        mono = self._mono()
        horizon = 2 * REQUEST_FRESHNESS_WINDOW_S
        while self._request_ids and next(iter(self._request_ids.values())) < mono - horizon:
            self._request_ids.popitem(last=False)
        if request_id in self._request_ids:
            self.metrics.replays_rejected += 1
            return None, request_id, Reason.REQUEST_REPLAYED
        self._request_ids[request_id] = mono
        while len(self._request_ids) > REQUEST_ID_CACHE_SIZE:
            self._request_ids.popitem(last=False)
        return req, request_id, None

    def _execute(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        mono = self._mono()
        if action == ACTION_MAINTENANCE_MODE:
            Resource.only_keys(params, {"enable"})
            enable = params.get("enable")
            if not isinstance(enable, bool):
                raise ResourceError("Parameter 'enable' (bool) is required.", Reason.INVALID_PARAMS)
            target = MODE_MAINTENANCE if enable else MODE_NORMAL
            if target == self.state.mode:
                raise ResourceError(f"Device already in {target} mode.", Reason.INVALID_STATE)
            self.resource.on_mode_change(target, now=mono)
            self.state.resource_state = self.resource.snapshot()
            self.state.set_mode(target)  # persists
            self._event(f"Mode changed to {target}.")
            return {"mode": target}
        result = self.resource.execute(action, params, mode=self.state.mode, now=mono)
        snap = self.resource.snapshot()
        if snap != self.state.resource_state:
            self.state.resource_state = snap
            self.state.save()
        return result

    def _record_decision(
        self,
        act: ActiveSession,
        req: dict[str, Any] | None,
        request_id: str,
        decision: str,
        reason: str,
        pdp: Decision | None = None,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if decision == DECISION_ALLOWED:
            self.metrics.requests_allowed += 1
        elif decision == DECISION_DENIED:
            self.metrics.requests_denied += 1
        else:
            self.metrics.requests_failed += 1
        entry = {
            "time": self._wall().isoformat(timespec="seconds"),
            "peer": act.session.peer.subject_id,
            "role": pdp.role if pdp else None,
            "action": req.get("action") if req else None,
            "grant_id": req.get("grant_id") if req else None,
            "request_id": request_id,
            "decision": decision,
            "reason": reason,
        }
        self.recent_decisions.append(entry)
        self._event(
            f"Request {entry['action']} by {entry['peer'][:8]}.. ({entry['role']}): {decision} [{reason}]"
        )
        return self._respond(request_id, decision, reason, result)

    # ------------------------------------------------------------------ management

    def on_management_message(self, message: bytes) -> Outgoing:
        """Signed policy/revocation update (§9.1). Authorization = Authority signature."""
        try:
            raw = json.loads(message.decode("utf-8"))
        except (ValueError, RecursionError):  # includes UnicodeDecodeError / JSONDecodeError
            raw = None
        result = self.state.apply_bundle(raw)
        if result.accepted:
            self.metrics.bundles_accepted += 1
            self._event(f"{result.bundle_type} bundle v{result.version} installed.")
        else:
            self.metrics.bundles_rejected += 1
            self._event(f"Management update rejected: {result.reason_code}")
        out: Outgoing = [
            (CHAR_MANAGEMENT_UUID, json.dumps(result.to_ack(), sort_keys=True, separators=(",", ":")).encode())
        ]
        if result.accepted and result.bundle_type == "revocation" and self.active is not None:
            reason = peer_revocation_reason(self.active.session.peer, self.state.revocations)
            if reason is not None:
                out += self._end_session(reason, send_close=True)
        return out

    # ------------------------------------------------------------------ lifecycle

    def _end_session(self, reason: str, *, send_close: bool) -> Outgoing:
        act = self.active
        if act is None:
            return []
        self.active = None
        out: Outgoing = []
        try:
            close_record = act.session.close()
            if send_close and close_record:
                out.append((CHAR_SECURE_RECORD_UUID, close_record))
        except Exception:  # noqa: BLE001
            pass
        act.grants.clear()
        self.metrics.closed(reason)
        self._event(f"Session {act.session.session_id} closed ({reason}).")
        return out

    def _expiry_reason(self, act: ActiveSession) -> str | None:
        now = self._mono()
        if now - act.last_activity_mono > self.limits.idle_timeout_s:
            return "IDLE_TIMEOUT"
        if now - act.established_mono > self.limits.max_lifetime_s:
            return "MAX_LIFETIME"
        return None

    def on_disconnect(self) -> None:
        self._handshake = None
        self._end_session("BLE_DISCONNECTED", send_close=False)

    def tick(self) -> Outgoing:
        """Periodic housekeeping: idle timeout, max lifetime, resource timers."""
        now = self._mono()
        out: Outgoing = []
        act = self.active
        if act is not None:
            expiry = self._expiry_reason(act)
            if expiry is not None:
                out += self._end_session(expiry, send_close=True)
        if self._handshake is not None and now - self._handshake_started > self.limits.handshake_timeout_s:
            self._handshake = None
            self.metrics.handshakes_failed += 1
            self._event("Handshake timed out.")
        if self.resource.tick(now):
            self.state.resource_state = self.resource.snapshot()
            self._event("Resource state changed (timer).")
        return out

    # ------------------------------------------------------------------ UI snapshot (§18.2)

    def status_snapshot(self) -> dict[str, Any]:
        act = self.active
        session_info = None
        if act is not None:
            s = act.session
            try:
                seq = dict(s.counters())
            except Exception:  # noqa: BLE001
                seq = {}
            session_info = {
                "session_id": s.session_id,
                "peer_id": s.peer.subject_id,
                "peer_roles": list(s.peer.roles),
                "peer_cert_fingerprint": s.peer.cert_fingerprint,
                "cipher_suite": s.cipher_suite,
                "protocol_version": s.protocol_version,
                "key_fingerprint": s.key_fingerprint,
                "established_at": act.established_wall,
                "idle_s": round(self._mono() - act.last_activity_mono, 1),
                "records_in": act.records_in,
                "records_out": act.records_out,
                "replays_rejected": act.replays_rejected,
                "sequence_counters": seq,
                "grants": {
                    gid: ("valid" if slot.grant else f"rejected:{slot.rejection_reason}")
                    for gid, slot in act.grants.items()
                },
                "allowed_actions": allowed_actions(
                    device=self._device_ctx(), policy_state=self._policy_state(),
                    peer=s.peer, grants=act.grants, now=self._wall(),
                ),
            }
        m = self.metrics
        return {
            "device_id": self.identity.device_id,
            "name": self.identity.name,
            "device_type": self.identity.device_type,
            "zone": self.identity.zone,
            "cert_fingerprint": self.identity.fingerprint,
            "mode": self.state.mode,
            "policy_version": self.state.policy_version,
            "policy_expired": self.state.policy_expired(),
            "revocation_version": self.state.revocation_version,
            "revocation_stale": self.state.revocation_stale(),
            "session_protocol": "configured" if self.session_protocol else "NOT CONFIGURED (fail-closed)",
            "active_session": session_info,
            "counters": {
                "handshakes_ok": m.handshakes_ok,
                "handshakes_failed": m.handshakes_failed,
                "records_in": m.records_in,
                "records_out": m.records_out,
                "records_rejected": m.records_rejected,
                "replays_rejected": m.replays_rejected,
                "integrity_failures": m.integrity_failures,
                "requests_allowed": m.requests_allowed,
                "requests_denied": m.requests_denied,
                "requests_failed": m.requests_failed,
                "bundles_accepted": m.bundles_accepted,
                "bundles_rejected": m.bundles_rejected,
                "framing_errors": m.framing_errors,
                "sessions_closed": dict(m.sessions_closed),
            },
            "recent_decisions": list(self.recent_decisions),
        }
