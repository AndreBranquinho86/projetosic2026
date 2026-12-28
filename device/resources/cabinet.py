"""Emulated BLE storage cabinet: status / unlock / lock (§3)."""

from __future__ import annotations

from typing import Any

from ..constants import DEVICE_TYPE_CABINET, MODE_MAINTENANCE, Reason
from .base import Resource, ResourceError


class StorageCabinet(Resource):
    device_type = DEVICE_TYPE_CABINET
    actions = ("status", "unlock", "lock")

    def __init__(self, *, auto_relock_s: float = 30.0) -> None:
        self.locked = True
        self.unlocked_at: float | None = None
        self.auto_relock_s = auto_relock_s
        self.unlock_count = 0

    def execute(self, action: str, params: dict[str, Any], *, mode: str, now: float) -> dict[str, Any]:
        if action == "status":
            self.require_no_params(params)
            return self._status(now)
        if action == "unlock":
            self.require_no_params(params)
            if mode == MODE_MAINTENANCE:
                raise ResourceError("Cabinet cannot be unlocked in maintenance mode.", Reason.INVALID_STATE)
            if not self.locked:
                raise ResourceError("Cabinet is already unlocked.", Reason.INVALID_STATE)
            self.locked = False
            self.unlocked_at = now
            self.unlock_count += 1
            return self._status(now)
        if action == "lock":
            self.require_no_params(params)
            self.locked = True
            self.unlocked_at = None
            return self._status(now)
        raise ResourceError(f"Unsupported action '{action}'.", Reason.UNKNOWN_ACTION)

    def _status(self, now: float) -> dict[str, Any]:
        out: dict[str, Any] = {"locked": self.locked}
        if not self.locked and self.unlocked_at is not None:
            out["auto_relock_in_s"] = max(0, round(self.auto_relock_s - (now - self.unlocked_at)))
        return out

    def tick(self, now: float) -> bool:
        if not self.locked and self.unlocked_at is not None and now - self.unlocked_at >= self.auto_relock_s:
            self.locked = True
            self.unlocked_at = None
            return True
        return False

    def on_mode_change(self, new_mode: str, *, now: float) -> None:
        if new_mode == MODE_MAINTENANCE:
            self.locked = True
            self.unlocked_at = None

    def snapshot(self) -> dict[str, Any]:
        # Fail-safe across restarts: an unlocked cabinet is persisted as locked.
        return {"locked": True, "unlock_count": self.unlock_count}

    def restore(self, state: dict[str, Any]) -> None:
        self.locked = True
        self.unlocked_at = None
        count = state.get("unlock_count", 0)
        self.unlock_count = count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else 0
