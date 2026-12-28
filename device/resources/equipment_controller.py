"""Emulated equipment controller: status / start / stop (§3).

`maintenance-mode` is handled at device level (every device type supports the
normal/maintenance states); this resource reacts to the mode change by stopping.
"""

from __future__ import annotations

from typing import Any

from ..constants import DEVICE_TYPE_CONTROLLER, MODE_MAINTENANCE, Reason
from .base import Resource, ResourceError


class EquipmentController(Resource):
    device_type = DEVICE_TYPE_CONTROLLER
    actions = ("status", "start", "stop")

    def __init__(self) -> None:
        self.running = False
        self.started_at: float | None = None
        self.speed_pct = 50.0

    def execute(self, action: str, params: dict[str, Any], *, mode: str, now: float) -> dict[str, Any]:
        if action == "status":
            self.require_no_params(params)
            return self._status(now)
        if action == "start":
            self.only_keys(params, {"speed_pct"})
            if mode == MODE_MAINTENANCE:
                raise ResourceError("Equipment cannot start in maintenance mode.", Reason.INVALID_STATE)
            if self.running:
                raise ResourceError("Equipment already running.", Reason.INVALID_STATE)
            speed = self.number(params, "speed_pct", 10, 100, required=False)
            if speed is not None:
                self.speed_pct = speed
            self.running = True
            self.started_at = now
            return self._status(now)
        if action == "stop":
            self.require_no_params(params)
            self.running = False
            self.started_at = None
            return self._status(now)
        raise ResourceError(f"Unsupported action '{action}'.", Reason.UNKNOWN_ACTION)

    def _status(self, now: float) -> dict[str, Any]:
        out: dict[str, Any] = {"running": self.running, "speed_pct": self.speed_pct}
        if self.running and self.started_at is not None:
            out["uptime_s"] = round(now - self.started_at)
        return out

    def on_mode_change(self, new_mode: str, *, now: float) -> None:
        if new_mode == MODE_MAINTENANCE:
            self.running = False
            self.started_at = None

    def snapshot(self) -> dict[str, Any]:
        # Fail-safe: equipment is never auto-restarted after a reboot.
        return {"speed_pct": self.speed_pct}

    def restore(self, state: dict[str, Any]) -> None:
        self.running = False
        sp = state.get("speed_pct")
        if isinstance(sp, (int, float)) and not isinstance(sp, bool) and 10 <= sp <= 100:
            self.speed_pct = float(sp)
