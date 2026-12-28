"""Persistent Protected-Device state: mode, policy, revocation, resource snapshot.

* Stored outside the repository (configurable `state_dir`), written atomically, mode 0600.
* Policy and revocation bundles are stored *signed* and re-verified on every load, so a
  tampered state file is rejected instead of silently trusted (fail-closed).
* Anti-rollback (§7.4): a bundle is accepted only if its version is strictly greater than
  the installed one; versions persist across restarts.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import tempfile
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric import ec

from .constants import DEVICE_MODES, MODE_NORMAL, Reason
from .signed_objects import (
    DevicePolicy,
    RevocationList,
    SignedBundle,
    SignedObjectError,
    canonical_json_bytes,
    verify_bundle,
    verify_ecdsa_b64,
)

STATE_FORMAT = 1
STATE_FILE = "device_state.json"

log = logging.getLogger("securelabble.device.state")


class StateError(Exception):
    def __init__(self, message: str, reason_code: str = "STATE_INVALID") -> None:
        super().__init__(message)
        self.reason_code = reason_code


def atomic_write_private_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".json")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


@dataclass
class BundleUpdateResult:
    accepted: bool
    reason_code: str
    bundle_type: str | None = None
    version: int | None = None

    def to_ack(self) -> dict[str, Any]:
        ack: dict[str, Any] = {"accepted": self.accepted, "reason_code": self.reason_code}
        if self.bundle_type is not None:
            ack["bundle_type"] = self.bundle_type
        if self.version is not None:
            ack["version"] = self.version
        return ack


class DeviceStateManager:
    def __init__(
        self,
        state_dir: str | Path,
        *,
        authority_key: ec.EllipticCurvePublicKey,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / STATE_FILE
        self._authority_key = authority_key
        self._clock = clock
        self.mode: str = MODE_NORMAL
        self.mode_changed_at: str | None = None
        self.policy_bundle: SignedBundle | None = None
        self.policy: DevicePolicy | None = None
        self.revocation_bundle: SignedBundle | None = None
        self.revocations: RevocationList = RevocationList()
        self.resource_state: dict[str, Any] = {}

    # ------------------------------------------------------------------ persistence

    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as exc:  # ValueError covers JSONDecodeError
            raise StateError(f"Cannot read device state: {exc}") from exc
        if not isinstance(data, dict) or data.get("format") != STATE_FORMAT:
            raise StateError("Unsupported device state format.")
        mode = data.get("mode", MODE_NORMAL)
        if mode not in DEVICE_MODES:
            raise StateError("Invalid persisted mode.")
        changed_at = data.get("mode_changed_at")
        resource_state = data.get("resource_state") or {}
        if not isinstance(changed_at, (str, type(None))) or not isinstance(resource_state, dict):
            raise StateError("Invalid persisted mode timestamp or resource state.")
        self.mode = mode
        self.mode_changed_at = changed_at
        self.resource_state = resource_state
        try:
            if data.get("policy_bundle"):
                b = self._reverify_stored(data["policy_bundle"], "policy")
                self.policy = DevicePolicy.from_bundle(b)
                self.policy_bundle = b
            if data.get("revocation_bundle"):
                b = self._reverify_stored(data["revocation_bundle"], "revocation")
                self.revocations = RevocationList.from_bundle(b)
                self.revocation_bundle = b
        except SignedObjectError as exc:
            raise StateError(f"Persisted bundle failed verification: {exc}", exc.reason_code) from exc

    def _reverify_stored(self, raw: Any, expected_type: str) -> SignedBundle:
        b = SignedBundle.from_dict(raw)
        if b.bundle_type != expected_type:
            raise SignedObjectError("Stored bundle type mismatch.", Reason.BUNDLE_MALFORMED)
        # Signature only: an installed bundle that has since expired is kept (so its version
        # still blocks rollback) but access control treats it as expired (fail-closed).
        verify_ecdsa_b64(
            self._authority_key,
            b.signature,
            canonical_json_bytes(b.unsigned_body()),
            reason_code=Reason.BUNDLE_SIGNATURE_INVALID,
        )
        return b

    def save(self) -> None:
        atomic_write_private_json(
            self.path,
            {
                "format": STATE_FORMAT,
                "mode": self.mode,
                "mode_changed_at": self.mode_changed_at,
                "policy_bundle": self.policy_bundle.to_dict() if self.policy_bundle else None,
                "revocation_bundle": self.revocation_bundle.to_dict() if self.revocation_bundle else None,
                "resource_state": self.resource_state,
                "saved_at": self._clock().isoformat(),
            },
        )

    # ------------------------------------------------------------------ queries

    @property
    def policy_version(self) -> int:
        return self.policy.version if self.policy else 0

    @property
    def revocation_version(self) -> int:
        return self.revocations.version

    def policy_expired(self) -> bool:
        return self.policy_bundle is not None and self.policy_bundle.is_expired(self._clock())

    def revocation_stale(self) -> bool:
        return self.revocation_bundle is not None and self.revocation_bundle.is_expired(self._clock())

    # ------------------------------------------------------------------ updates

    def set_mode(self, mode: str) -> None:
        if mode not in DEVICE_MODES:
            raise StateError("Unknown mode.")
        self.mode = mode
        self.mode_changed_at = self._clock().isoformat()
        self.save()

    def apply_bundle(self, raw: Any) -> BundleUpdateResult:
        """Verify and install a signed policy/revocation bundle. Never raises on bad input."""
        try:
            bundle = SignedBundle.from_dict(raw)
        except SignedObjectError as exc:
            return BundleUpdateResult(False, exc.reason_code)
        current = self.policy_version if bundle.bundle_type == "policy" else self.revocation_version
        try:
            verify_bundle(bundle, public_key=self._authority_key, current_version=current, now=self._clock())
            if bundle.bundle_type == "policy":
                policy = DevicePolicy.from_bundle(bundle)
                self.policy, self.policy_bundle = policy, bundle
            else:
                revs = RevocationList.from_bundle(bundle)
                self.revocations, self.revocation_bundle = revs, bundle
        except SignedObjectError as exc:
            return BundleUpdateResult(False, exc.reason_code, bundle.bundle_type, bundle.version)
        try:
            self.save()
        except OSError as exc:
            # The newer bundle stays active in memory (safer than reverting to the older one);
            # only its persistence across a restart is lost.
            log.error("Bundle installed but device state could not be saved: %s", exc)
        return BundleUpdateResult(True, Reason.BUNDLE_ACCEPTED, bundle.bundle_type, bundle.version)
