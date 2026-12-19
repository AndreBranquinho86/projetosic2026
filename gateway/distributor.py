"""Minimal signed policy and revocation distribution service for SecureLabBLE Gateway.

Responsibilities (§5, §7.4, §18.3):
- Verify signatures (ECDSA P-256 + SHA-256) and enforce strict anti-rollback before publishing.
- Persist the latest policy and revocation bundles and version history.
- Propagate revocations into `GatewayRegistry` credential statuses.
- Serve a minimal stdlib HTTP/JSON endpoint (default 127.0.0.1) for online sync without
  replacing local enforcement on protected devices.
- Provide a push helper compatible with BLE Management characteristic updates.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any, Awaitable, Callable

from cryptography.hazmat.primitives.asymmetric import ec

from .models import SignedBundle, utc_now_iso
from .registry import DEFAULT_GATEWAY_DIR, GatewayRegistry, _atomic_write_json, require_admin_role
from .verifier import VerificationError, verify_signed_bundle


STATE_VERSION = 1


class DistributionService:
    """Manages verified policy/revocation bundle state and distribution."""

    def __init__(
        self,
        registry: GatewayRegistry,
        *,
        authority_public_key: ec.EllipticCurvePublicKey | None = None,
        state_path: str | Path | None = None,
    ) -> None:
        self.registry = registry
        self.authority_public_key = authority_public_key
        self.state_path = (
            Path(state_path)
            if state_path is not None
            else DEFAULT_GATEWAY_DIR / "distribution_state.json"
        )
        self.latest_policy: SignedBundle | None = None
        self.latest_revocation: SignedBundle | None = None
        self.history: list[dict[str, Any]] = []
        self.load()

    def load(self) -> None:
        if not self.state_path.exists():
            return
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        if data.get("version") != STATE_VERSION:
            raise VerificationError("Unsupported distribution state version.", "STATE_VERSION_INVALID")
        if data.get("latest_policy"):
            self.latest_policy = SignedBundle.from_dict(data["latest_policy"])
        if data.get("latest_revocation"):
            self.latest_revocation = SignedBundle.from_dict(data["latest_revocation"])
        self.history = list(data.get("history", []))

    def save(self) -> None:
        payload = {
            "version": STATE_VERSION,
            "updated_at": utc_now_iso(),
            "latest_policy": self.latest_policy.to_dict() if self.latest_policy else None,
            "latest_revocation": self.latest_revocation.to_dict() if self.latest_revocation else None,
            "history": self.history[-100:],
        }
        _atomic_write_json(self.state_path, payload)

    @property
    def current_policy_version(self) -> int:
        return self.latest_policy.version if self.latest_policy else 0

    @property
    def current_revocation_version(self) -> int:
        return self.latest_revocation.version if self.latest_revocation else 0

    def publish_bundle(
        self,
        bundle_data: dict[str, Any] | SignedBundle,
        *,
        actor_role: str = "gateway-admin",
        expected_type: str | None = None,
        now: datetime | None = None,
    ) -> SignedBundle:
        """Verify and publish a signed policy or revocation bundle (anti-rollback enforced)."""
        require_admin_role(actor_role)
        if self.authority_public_key is None:
            raise VerificationError(
                "Authority public key is not configured; refusing unverified bundle (fail-closed).",
                "AUTHORITY_KEY_MISSING",
            )

        bundle = (
            bundle_data
            if isinstance(bundle_data, SignedBundle)
            else SignedBundle.from_dict(bundle_data)
        )
        current_ver = (
            self.current_policy_version
            if bundle.bundle_type == "policy"
            else self.current_revocation_version
        )
        verify_signed_bundle(
            bundle,
            authority_public_key=self.authority_public_key,
            expected_type=expected_type,
            current_version=current_ver,
            now=now,
        )

        if bundle.bundle_type == "policy":
            self.latest_policy = bundle
        else:
            self.latest_revocation = bundle
            payload = bundle.payload
            self.registry.apply_revocations(
                revoked_ids=set(payload.get("revoked_ids", [])),
                revoked_fingerprints=set(payload.get("revoked_cert_fingerprints", [])),
                revoked_serials=set(payload.get("revoked_cert_serials", [])),
            )

        self.history.append(
            {
                "bundle_type": bundle.bundle_type,
                "version": bundle.version,
                "issuer_id": bundle.issuer_id,
                "digest": bundle.payload_digest(),
                "published_at": utc_now_iso(),
            }
        )
        self.save()
        return bundle

    def status_summary(self) -> dict[str, Any]:
        """Return the mandatory §18.3 Gateway status overview."""
        devices = self.registry.list_devices()
        users = self.registry.list_users()
        revoked_grants: list[str] = []
        if self.latest_revocation is not None:
            revoked_grants = list(self.latest_revocation.payload.get("revoked_grant_ids", []))
        return {
            "policy_version": self.current_policy_version,
            "revocation_version": self.current_revocation_version,
            "policy_digest": self.latest_policy.payload_digest() if self.latest_policy else None,
            "revocation_digest": (
                self.latest_revocation.payload_digest() if self.latest_revocation else None
            ),
            "revoked_grant_count": len(revoked_grants),
            "device_count": len(devices),
            "user_count": len(users),
            "devices": [d.to_dict() for d in devices],
            "users": [u.to_dict() for u in users],
        }

    async def distribute_to_devices(
        self,
        bundle_type: str,
        push_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> list[dict[str, Any]]:
        """Push the latest verified policy or revocation bundle to registered BLE devices."""
        bundle = self.latest_policy if bundle_type == "policy" else self.latest_revocation
        if bundle is None:
            raise VerificationError(
                f"No verified '{bundle_type}' bundle is available to distribute.",
                "BUNDLE_NOT_FOUND",
            )
        envelope = bundle.to_dict()
        results: list[dict[str, Any]] = []
        for dev in self.registry.list_devices():
            if not dev.ble_address:
                results.append(
                    {"device_id": dev.device_id, "status": "skipped", "reason": "NO_BLE_ADDRESS"}
                )
                continue
            try:
                ack = await push_fn(dev.ble_address, envelope)
                accepted = bool(ack.get("accepted", False))
                if accepted:
                    if bundle_type == "policy":
                        self.registry.update_device_sync_versions(
                            dev.device_id, policy_version=bundle.version
                        )
                    else:
                        self.registry.update_device_sync_versions(
                            dev.device_id, revocation_version=bundle.version
                        )
                results.append(
                    {
                        "device_id": dev.device_id,
                        "status": "accepted" if accepted else "rejected",
                        "reason": ack.get("reason_code", "UNKNOWN"),
                    }
                )
            except Exception as exc:
                results.append(
                    {"device_id": dev.device_id, "status": "error", "reason": str(exc)}
                )
        return results

    def distribute_sync(
        self,
        bundle_type: str,
        push_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> list[dict[str, Any]]:
        return asyncio.run(self.distribute_to_devices(bundle_type, push_fn))


def build_http_server(
    distributor: DistributionService,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> ThreadingHTTPServer:
    """Create a minimal read-only HTTP/JSON distribution server (stdlib only).

    Note: serves only signed, public policy/revocation bundles and non-secret registry status.
    Protected devices MUST still verify signatures and enforce policies locally (§3, §11.2).
    """

    class _Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"status": "ok"})
                return
            if self.path == "/status":
                self._send_json(200, distributor.status_summary())
                return
            if self.path == "/policy/latest":
                if distributor.latest_policy is None:
                    self._send_json(404, {"error": "no policy published"})
                else:
                    self._send_json(200, distributor.latest_policy.to_dict())
                return
            if self.path == "/revocation/latest":
                if distributor.latest_revocation is None:
                    self._send_json(404, {"error": "no revocation bundle published"})
                else:
                    self._send_json(200, distributor.latest_revocation.to_dict())
                return
            if self.path == "/devices":
                self._send_json(
                    200,
                    {"devices": [d.to_dict() for d in distributor.registry.list_devices()]},
                )
                return
            self._send_json(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence default stderr request logging.
            return

    return ThreadingHTTPServer((host, port), _Handler)
