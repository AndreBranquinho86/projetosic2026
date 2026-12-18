"""Persistent device and user registry for the SecureLabBLE Security Gateway (§5, §18.3)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import Any

from .models import (
    AUTHORIZED_GATEWAY_ADMIN_ROLES,
    VALID_DEVICE_TYPES,
    CredentialStatus,
    DeviceOperationalStatus,
    RegisteredDevice,
    RegisteredUser,
    utc_now_iso,
    validate_128bit_id,
)
from .verifier import inspect_x509_certificate


REGISTRY_VERSION = 1
DEFAULT_GATEWAY_DIR = Path.home() / ".securelabble" / "gateway"


class RegistryError(Exception):
    """Raised on invalid registry operations or unauthorized admin actions."""

    def __init__(self, message: str, reason_code: str = "REGISTRY_ERROR") -> None:
        super().__init__(message)
        self.reason_code = reason_code


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def require_admin_role(actor_role: str) -> None:
    """Enforce least-privilege access on gateway administrative actions."""
    normalized = actor_role.strip().lower().replace("_", "-")
    if normalized not in AUTHORIZED_GATEWAY_ADMIN_ROLES:
        raise RegistryError(
            f"Role '{actor_role}' is not authorized to perform gateway administrative changes.",
            "GATEWAY_ADMIN_UNAUTHORIZED",
        )


class GatewayRegistry:
    """Stores known protected devices, users, credential statuses, and sync versions."""

    def __init__(self, store_path: str | Path | None = None) -> None:
        self.store_path = (
            Path(store_path) if store_path is not None else DEFAULT_GATEWAY_DIR / "registry.json"
        )
        self._devices: dict[str, RegisteredDevice] = {}
        self._users: dict[str, RegisteredUser] = {}
        self.load()

    def load(self) -> None:
        if not self.store_path.exists():
            self._devices = {}
            self._users = {}
            return
        data = json.loads(self.store_path.read_text(encoding="utf-8"))
        if data.get("version") != REGISTRY_VERSION:
            raise RegistryError("Unsupported gateway registry version.")
        self._devices = {
            dev_id: RegisteredDevice.from_dict(dev_data)
            for dev_id, dev_data in data.get("devices", {}).items()
        }
        self._users = {
            uid: RegisteredUser.from_dict(user_data)
            for uid, user_data in data.get("users", {}).items()
        }

    def save(self) -> None:
        payload = {
            "version": REGISTRY_VERSION,
            "updated_at": utc_now_iso(),
            "devices": {k: v.to_dict() for k, v in self._devices.items()},
            "users": {k: v.to_dict() for k, v in self._users.items()},
        }
        _atomic_write_json(self.store_path, payload)

    def register_device(
        self,
        *,
        device_id: str,
        name: str,
        device_type: str,
        actor_role: str = "gateway-admin",
        cert_path: str | Path | None = None,
        cert_fingerprint: str | None = None,
        ca_cert_path: str | Path | None = None,
        ble_address: str | None = None,
        notes: str = "",
    ) -> RegisteredDevice:
        """Register a protected laboratory device with its verified identity metadata."""
        require_admin_role(actor_role)
        clean_id = validate_128bit_id(device_id)
        if clean_id in self._devices:
            raise RegistryError(f"Device '{clean_id}' is already registered.", "DEVICE_EXISTS")
        clean_type = device_type.strip().lower()
        if clean_type not in VALID_DEVICE_TYPES:
            valid = ", ".join(sorted(VALID_DEVICE_TYPES))
            raise RegistryError(
                f"Unknown device type '{device_type}'. Valid types: {valid}.",
                "INVALID_DEVICE_TYPE",
            )

        cert_serial = None
        not_before = None
        not_after = None
        cred_status = CredentialStatus.UNKNOWN.value
        fp = (cert_fingerprint or "").strip().lower()

        if cert_path is not None:
            info = inspect_x509_certificate(cert_path, ca_cert_path=ca_cert_path)
            fp = info["fingerprint"]
            cert_serial = info["serial"]
            not_before = info["not_before"]
            not_after = info["not_after"]
            cred_status = info["credential_status"]
        elif fp:
            if len(fp) != 64 or not all(c in "0123456789abcdef" for c in fp):
                raise RegistryError(
                    "Certificate fingerprint must be a 64-char SHA-256 hex string.",
                    "INVALID_FINGERPRINT",
                )
            cred_status = CredentialStatus.VALID.value
        else:
            raise RegistryError(
                "Either cert_path or cert_fingerprint must be provided.",
                "MISSING_CERTIFICATE",
            )

        device = RegisteredDevice(
            device_id=clean_id,
            name=name.strip(),
            device_type=clean_type,
            cert_fingerprint=fp,
            ble_address=ble_address,
            cert_serial=cert_serial,
            not_before=not_before,
            not_after=not_after,
            credential_status=cred_status,
            status=DeviceOperationalStatus.ACTIVE.value,
            notes=notes,
        )
        self._devices[clean_id] = device
        self.save()
        return device

    def register_user(
        self,
        *,
        user_id: str,
        username: str,
        roles: list[str],
        actor_role: str = "gateway-admin",
        cert_path: str | Path | None = None,
        cert_fingerprint: str | None = None,
        ca_cert_path: str | Path | None = None,
    ) -> RegisteredUser:
        """Register a known user identity in the Gateway."""
        require_admin_role(actor_role)
        clean_id = validate_128bit_id(user_id)
        if clean_id in self._users:
            raise RegistryError(f"User '{clean_id}' is already registered.", "USER_EXISTS")
        if not roles:
            raise RegistryError("At least one role is required.", "INVALID_ROLE")

        cert_serial = None
        not_before = None
        not_after = None
        cred_status = CredentialStatus.UNKNOWN.value
        fp = (cert_fingerprint or "").strip().lower()

        if cert_path is not None:
            info = inspect_x509_certificate(cert_path, ca_cert_path=ca_cert_path)
            fp = info["fingerprint"]
            cert_serial = info["serial"]
            not_before = info["not_before"]
            not_after = info["not_after"]
            cred_status = info["credential_status"]
        elif fp:
            cred_status = CredentialStatus.VALID.value
        else:
            raise RegistryError(
                "Either cert_path or cert_fingerprint must be provided.",
                "MISSING_CERTIFICATE",
            )

        user = RegisteredUser(
            user_id=clean_id,
            username=username.strip(),
            roles=[r.strip().lower() for r in roles],
            cert_fingerprint=fp,
            cert_serial=cert_serial,
            not_before=not_before,
            not_after=not_after,
            credential_status=cred_status,
        )
        self._users[clean_id] = user
        self.save()
        return user

    def get_device(self, device_id: str) -> RegisteredDevice | None:
        return self._devices.get(validate_128bit_id(device_id))

    def list_devices(self) -> list[RegisteredDevice]:
        return [self._devices[k] for k in sorted(self._devices)]

    def get_user(self, user_id: str) -> RegisteredUser | None:
        return self._users.get(validate_128bit_id(user_id))

    def list_users(self) -> list[RegisteredUser]:
        return [self._users[k] for k in sorted(self._users)]

    def update_device_sync_versions(
        self,
        device_id: str,
        *,
        policy_version: int | None = None,
        revocation_version: int | None = None,
    ) -> RegisteredDevice:
        clean_id = validate_128bit_id(device_id)
        dev = self._devices.get(clean_id)
        if dev is None:
            raise RegistryError(f"Device '{clean_id}' not found.", "DEVICE_NOT_FOUND")
        if policy_version is not None and policy_version > dev.applied_policy_version:
            dev.applied_policy_version = int(policy_version)
        if revocation_version is not None and revocation_version > dev.applied_revocation_version:
            dev.applied_revocation_version = int(revocation_version)
        dev.last_sync_at = utc_now_iso()
        self.save()
        return dev

    def apply_revocations(
        self,
        *,
        revoked_ids: set[str],
        revoked_fingerprints: set[str],
        revoked_serials: set[str],
    ) -> int:
        """Mark matching devices and users as revoked in the Gateway registry."""
        changed = 0
        norm_ids = {i.lower() for i in revoked_ids}
        norm_fps = {f.lower() for f in revoked_fingerprints}
        norm_serials = {s.lower() for s in revoked_serials}

        for dev in self._devices.values():
            matched = (
                dev.device_id.lower() in norm_ids
                or dev.cert_fingerprint.lower() in norm_fps
                or (dev.cert_serial is not None and dev.cert_serial.lower() in norm_serials)
            )
            if matched and dev.credential_status != CredentialStatus.REVOKED.value:
                dev.credential_status = CredentialStatus.REVOKED.value
                dev.status = DeviceOperationalStatus.REVOKED.value
                changed += 1

        for user in self._users.values():
            matched = (
                user.user_id.lower() in norm_ids
                or user.cert_fingerprint.lower() in norm_fps
                or (user.cert_serial is not None and user.cert_serial.lower() in norm_serials)
            )
            if matched and user.credential_status != CredentialStatus.REVOKED.value:
                user.credential_status = CredentialStatus.REVOKED.value
                changed += 1

        if changed:
            self.save()
        return changed
