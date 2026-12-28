"""Local verification of authority-signed objects on the Protected Device.

The device never trusts the gateway or the client to have verified anything: every signed
policy bundle, revocation bundle and authorization grant is verified locally (§7.4, §11.1).

Signature scheme (shared with `gateway/` and expected from `authority/`):
    ECDSA P-256 + SHA-256, DER signature, Base64 encoded, computed over
    json.dumps(obj_without_signature, sort_keys=True, separators=(",", ":"),
               ensure_ascii=True).encode("utf-8")
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .constants import KNOWN_ROLES, WILDCARD, HIGH_RISK_ACTIONS, Reason

HEX128_RE = re.compile(r"[0-9a-f]{32}")
MAX_LIST_ITEMS = 64
CLOCK_SKEW_S = 60


class SignedObjectError(Exception):
    """raised when a signed object is malformed or fails verification (fail-closed)"""

    def __init__(self, message: str, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


# --------------------------------------------------------------------------- helpers


def canonical_json_bytes(obj: Any) -> bytes:            # to canonical json bytes
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def parse_iso_utc(value: Any) -> datetime:              # to utc to compare the dates
    if not isinstance(value, str) or not value or len(value) > 64:
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)        # assumes utc
    return dt.astimezone(timezone.utc)


def normalize_serial(value: str) -> str:
    return value.strip().lower().removeprefix("0x").lstrip("0") or "0"


def is_hex128(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX128_RE.fullmatch(value))


def verify_ecdsa_b64(
    public_key: ec.EllipticCurvePublicKey,
    signature_b64: Any,
    message: bytes,
    *,
    reason_code: str,
) -> None:
    if not isinstance(signature_b64, str) or not signature_b64 or len(signature_b64) > 256:
        raise SignedObjectError("Missing or malformed signature.", reason_code)
    try:
        sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise SignedObjectError("Malformed Base64 signature.", reason_code) from exc
    try:
        public_key.verify(sig, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise SignedObjectError("Signature verification failed.", reason_code) from exc


def _str_list(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise ValueError(f"'{name}' must be a list of at most {MAX_LIST_ITEMS} strings")
    out = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 64:
            raise ValueError(f"'{name}' contains an invalid entry")
        out.append(item)
    return tuple(out)


# --------------------------------------------------------------------------- certificates


def load_certificate(path: str | Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise SignedObjectError(f"Cannot load certificate '{path}': {exc}", "CERT_INVALID") from exc


def cert_fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def verify_issued_by(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    *,
    now: datetime | None = None,
) -> None:
    """Full certificate-profile validation (EKU/identity profile) is defined by `authority/`;
    this is the minimum the device needs to trust its pinned signing certificates.
    """
    ref = now or datetime.now(timezone.utc)
    for c in (cert, issuer):
        if not (c.not_valid_before_utc <= ref <= c.not_valid_after_utc):
            raise SignedObjectError("Certificate outside its validity period.", "CERT_EXPIRED")
    if cert.issuer != issuer.subject:
        raise SignedObjectError("Certificate issuer mismatch.", "CERT_CHAIN_INVALID")
    try:
        bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not bc.ca:
            raise SignedObjectError("Issuer is not a CA.", "CERT_CHAIN_INVALID")
    except x509.ExtensionNotFound as exc:
        raise SignedObjectError("Issuer lacks BasicConstraints.", "CERT_CHAIN_INVALID") from exc
    pub = issuer.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise SignedObjectError("Unsupported issuer key type.", "CERT_CHAIN_INVALID")
    try:
        pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    except InvalidSignature as exc:
        raise SignedObjectError("Certificate signature invalid.", "CERT_CHAIN_INVALID") from exc


def p256_public_key(cert: x509.Certificate) -> ec.EllipticCurvePublicKey:
    pub = cert.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise SignedObjectError("Signing key must be ECDSA P-256.", "INVALID_KEY_TYPE")
    return pub


# --------------------------------------------------------------------------- bundles


@dataclass(frozen=True)
class SignedBundle:
    """policy or revocation bundle, same envelope as `gateway/models.py::SignedBundle`."""

    bundle_type: str
    version: int
    issued_at: str
    issuer_id: str
    payload: dict[str, Any]
    signature: str
    expires_at: str | None = None

    def unsigned_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "bundle_type": self.bundle_type,
            "version": self.version,
            "issued_at": self.issued_at,
            "issuer_id": self.issuer_id,
            "payload": self.payload,
        }
        if self.expires_at is not None:
            body["expires_at"] = self.expires_at
        return body

    def to_dict(self) -> dict[str, Any]:
        d = self.unsigned_body()
        d["signature"] = self.signature
        return d

    def is_expired(self, now: datetime) -> bool:
        return self.expires_at is not None and now > parse_iso_utc(self.expires_at)

    @classmethod
    def from_dict(cls, data: Any) -> "SignedBundle":
        if not isinstance(data, dict):
            raise SignedObjectError("Bundle must be a JSON object.", Reason.BUNDLE_MALFORMED)
        allowed = {"bundle_type", "version", "issued_at", "issuer_id", "payload", "signature", "expires_at"}
        if set(data) - allowed:
            raise SignedObjectError("Bundle contains unknown fields.", Reason.BUNDLE_MALFORMED)
        btype = data.get("bundle_type")
        if btype not in ("policy", "revocation"):
            raise SignedObjectError("Unsupported bundle type.", Reason.BUNDLE_TYPE_UNSUPPORTED)
        version = data.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version <= 0:
            raise SignedObjectError("Bundle version must be a positive integer.", Reason.BUNDLE_MALFORMED)
        payload = data.get("payload")
        issuer = data.get("issuer_id")
        if not isinstance(payload, dict) or not isinstance(issuer, str) or not issuer:
            raise SignedObjectError("Bundle missing payload or issuer.", Reason.BUNDLE_MALFORMED)
        try:
            parse_iso_utc(data.get("issued_at"))
            if data.get("expires_at") is not None:
                parse_iso_utc(data.get("expires_at"))
        except ValueError as exc:
            raise SignedObjectError("Bundle timestamps malformed.", Reason.BUNDLE_MALFORMED) from exc
        return cls(
            bundle_type=btype,
            version=version,
            issued_at=data["issued_at"],
            issuer_id=issuer,
            payload=payload,
            signature=data.get("signature", ""),
            expires_at=data.get("expires_at"),
        )


def verify_bundle(
    bundle: SignedBundle,
    *,
    public_key: ec.EllipticCurvePublicKey,
    current_version: int,
    now: datetime | None = None,
) -> None:
    """Signature, freshness and strict anti-rollback (§7.4). Signature is checked first
    so that unauthenticated input can never influence version bookkeeping."""
    ref = now or datetime.now(timezone.utc)
    verify_ecdsa_b64(
        public_key,
        bundle.signature,
        canonical_json_bytes(bundle.unsigned_body()),
        reason_code=Reason.BUNDLE_SIGNATURE_INVALID,
    )
    if bundle.version <= current_version:
        raise SignedObjectError(
            f"{bundle.bundle_type} version {bundle.version} <= installed {current_version}.",
            Reason.BUNDLE_ROLLBACK_REJECTED,
        )
    if (parse_iso_utc(bundle.issued_at) - ref).total_seconds() > CLOCK_SKEW_S:
        raise SignedObjectError("Bundle issued in the future.", Reason.BUNDLE_NOT_YET_VALID)
    if bundle.is_expired(ref):
        raise SignedObjectError("Bundle expired.", Reason.BUNDLE_EXPIRED)


# --------------------------------------------------------------------------- policy payload


@dataclass(frozen=True)
class TimeWindow:
    """Daily UTC window "HH:MM"-"HH:MM"; may wrap midnight (e.g. 22:00-06:00)."""

    start_min: int
    end_min: int

    @classmethod
    def parse(cls, value: Any) -> "TimeWindow | None":
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("time_window must be an object")

        def _m(s: Any) -> int:
            if not isinstance(s, str) or not re.fullmatch(r"[0-9]{2}:[0-9]{2}", s):
                raise ValueError("time must be HH:MM")
            h, m = int(s[:2]), int(s[3:])
            if h > 23 or m > 59:
                raise ValueError("time out of range")
            return h * 60 + m

        return cls(_m(value.get("start")), _m(value.get("end")))

    def contains(self, now: datetime) -> bool:
        minute = now.hour * 60 + now.minute
        if self.start_min <= self.end_min:
            return self.start_min <= minute < self.end_min
        return minute >= self.start_min or minute < self.end_min


@dataclass(frozen=True)
class PolicyRule:
    role: str
    device_types: tuple[str, ...]
    actions: tuple[str, ...]
    modes: tuple[str, ...]
    time_window: TimeWindow | None = None

    def matches_action(self, action: str) -> bool:
        if action in self.actions:
            return True
        # Wildcards never cover high-risk operations (§12).
        return WILDCARD in self.actions and action not in HIGH_RISK_ACTIONS

    def matches_device_type(self, device_type: str) -> bool:
        return device_type in self.device_types or WILDCARD in self.device_types


@dataclass(frozen=True)
class DevicePolicy:
    version: int
    rules: tuple[PolicyRule, ...]
    min_grant_policy_version: int = 1

    @classmethod
    def from_bundle(cls, bundle: SignedBundle) -> "DevicePolicy":
        p = bundle.payload
        try:
            raw_rules = p.get("rules")
            if not isinstance(raw_rules, list) or len(raw_rules) > 256:
                raise ValueError("'rules' must be a list (max 256)")
            rules = []
            for r in raw_rules:
                if not isinstance(r, dict):
                    raise ValueError("rule must be an object")
                role = r.get("role")
                if role not in KNOWN_ROLES:
                    raise ValueError(f"unknown role in rule: {role!r}")
                modes = _str_list(r.get("modes", ["normal"]), "modes")
                if not modes or any(m not in ("normal", "maintenance") for m in modes):
                    raise ValueError("invalid modes")
                rules.append(
                    PolicyRule(
                        role=role,
                        device_types=_str_list(r.get("device_types"), "device_types"),
                        actions=_str_list(r.get("actions"), "actions"),
                        modes=modes,
                        time_window=TimeWindow.parse(r.get("time_window")),
                    )
                )
            mgv = p.get("min_grant_policy_version", 1)
            if not isinstance(mgv, int) or isinstance(mgv, bool) or mgv < 0:
                raise ValueError("min_grant_policy_version must be a non-negative integer")
        except ValueError as exc:
            raise SignedObjectError(f"Malformed policy payload: {exc}", Reason.BUNDLE_MALFORMED) from exc
        return cls(version=bundle.version, rules=tuple(rules), min_grant_policy_version=mgv)


@dataclass(frozen=True)
class RevocationList:
    version: int = 0
    revoked_ids: frozenset[str] = frozenset()
    revoked_cert_fingerprints: frozenset[str] = frozenset()
    revoked_cert_serials: frozenset[str] = frozenset()
    revoked_grant_ids: frozenset[str] = frozenset()

    @classmethod
    def from_bundle(cls, bundle: SignedBundle) -> "RevocationList":
        p = bundle.payload

        def _set(key: str) -> frozenset[str]:
            v = p.get(key, [])
            if not isinstance(v, list) or len(v) > 10_000 or not all(isinstance(i, str) for i in v):
                raise SignedObjectError(f"Malformed revocation field '{key}'.", Reason.BUNDLE_MALFORMED)
            return frozenset(i.strip().lower() for i in v)

        return cls(
            version=bundle.version,
            revoked_ids=_set("revoked_ids"),
            revoked_cert_fingerprints=_set("revoked_cert_fingerprints"),
            revoked_cert_serials=frozenset(normalize_serial(x) for x in _set("revoked_cert_serials")),
            revoked_grant_ids=_set("revoked_grant_ids"),
        )


# --------------------------------------------------------------------------- grants


GRANT_FIELDS = {
    "grant_id", "subject_id", "issuer_id", "role", "device_types", "device_ids",
    "actions", "not_before", "not_after", "policy_version", "context", "signature",
    "grant_format",
}


@dataclass(frozen=True)
class AuthorizationGrant:
    """signed authorization grant (§11.1)"""

    grant_id: str
    subject_id: str
    issuer_id: str
    role: str
    device_types: tuple[str, ...]
    device_ids: tuple[str, ...]
    actions: tuple[str, ...]
    not_before: datetime
    not_after: datetime
    policy_version: int
    zone: str | None = None
    time_window: TimeWindow | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def covers_device(self, device_id: str, device_type: str) -> bool:
        return device_id in self.device_ids or device_type in self.device_types or (
            WILDCARD in self.device_types
        )

    def covers_action(self, action: str) -> bool:
        if action in self.actions:
            return True
        return WILDCARD in self.actions and action not in HIGH_RISK_ACTIONS

    @classmethod
    def parse_and_verify(
        cls,
        data: Any,
        *,
        public_key: ec.EllipticCurvePublicKey,
    ) -> "AuthorizationGrant":
        """Structural validation + signature check. Time, revocation and subject binding are
        evaluated per request by the access-control engine (they can change mid-session)."""
        if not isinstance(data, dict):
            raise SignedObjectError("Grant must be a JSON object.", Reason.GRANT_INVALID)
        if set(data) - GRANT_FIELDS:
            raise SignedObjectError("Grant contains unknown fields.", Reason.GRANT_INVALID)
        unsigned = {k: v for k, v in data.items() if k != "signature"}
        verify_ecdsa_b64(
            public_key,
            data.get("signature"),
            canonical_json_bytes(unsigned),
            reason_code=Reason.GRANT_SIGNATURE_INVALID,
        )
        try:
            grant_id = data.get("grant_id")
            subject = data.get("subject_id")
            if not is_hex128(grant_id) or not is_hex128(subject):
                raise ValueError("grant_id/subject_id must be lowercase 128-bit hex")
            role = data.get("role")
            if role not in KNOWN_ROLES:
                raise ValueError("unknown role")
            issuer = data.get("issuer_id")
            if not isinstance(issuer, str) or not issuer:
                raise ValueError("missing issuer_id")
            pv = data.get("policy_version")
            if not isinstance(pv, int) or isinstance(pv, bool) or pv <= 0:
                raise ValueError("policy_version must be a positive integer")
            nbf = parse_iso_utc(data.get("not_before"))
            naf = parse_iso_utc(data.get("not_after"))
            if naf <= nbf:
                raise ValueError("not_after must be after not_before")
            ctx = data.get("context") or {}
            if not isinstance(ctx, dict):
                raise ValueError("context must be an object")
            zone = ctx.get("zone")
            if zone is not None and (not isinstance(zone, str) or len(zone) > 64):
                raise ValueError("invalid zone")
            device_ids = tuple(d.lower() for d in _str_list(data.get("device_ids"), "device_ids"))
            if not all(is_hex128(d) for d in device_ids):
                raise ValueError("device_ids must be 128-bit hex")
            grant = cls(
                grant_id=grant_id,
                subject_id=subject,
                issuer_id=issuer,
                role=role,
                device_types=_str_list(data.get("device_types"), "device_types"),
                device_ids=device_ids,
                actions=_str_list(data.get("actions"), "actions"),
                not_before=nbf,
                not_after=naf,
                policy_version=pv,
                zone=zone,
                time_window=TimeWindow.parse(ctx.get("time_window")),
                raw=dict(data),
            )
        except ValueError as exc:
            raise SignedObjectError(f"Malformed grant: {exc}", Reason.GRANT_INVALID) from exc
        if not grant.actions or not (grant.device_ids or grant.device_types):
            raise SignedObjectError("Grant must name actions and devices.", Reason.GRANT_INVALID)
        return grant
