"""Emulated environmental sensor: read-current / read-history / configure-thresholds (§3)."""

from __future__ import annotations

from collections import deque
import math
import random
from typing import Any

from ..constants import DEVICE_TYPE_SENSOR, Reason
from .base import Resource, ResourceError

HISTORY_LEN = 120
SAMPLE_PERIOD_S = 5.0


class EnvironmentalSensor(Resource):
    device_type = DEVICE_TYPE_SENSOR
    actions = ("read-current", "read-history", "configure-thresholds")

    def __init__(self, *, seed: int | None = None) -> None:
        self._rng = random.Random(seed)
        self.thresholds = {"temp_min_c": 15.0, "temp_max_c": 27.0, "humidity_max_pct": 60.0}
        self.history: deque[dict[str, Any]] = deque(maxlen=HISTORY_LEN)
        self._last_sample: float | None = None

    def _sample(self, now: float) -> dict[str, Any]:
        # Smooth synthetic signal + noise; emulation only.
        temp = 21.5 + 2.0 * math.sin(now / 600.0) + self._rng.uniform(-0.3, 0.3)
        hum = 45.0 + 8.0 * math.sin(now / 900.0 + 1.0) + self._rng.uniform(-1.0, 1.0)
        reading = {"t": round(now, 1), "temp_c": round(temp, 2), "humidity_pct": round(hum, 1)}
        reading["alarms"] = self._alarms(reading)
        return reading

    def _alarms(self, r: dict[str, Any]) -> list[str]:
        alarms = []
        if r["temp_c"] < self.thresholds["temp_min_c"]:
            alarms.append("TEMP_LOW")
        if r["temp_c"] > self.thresholds["temp_max_c"]:
            alarms.append("TEMP_HIGH")
        if r["humidity_pct"] > self.thresholds["humidity_max_pct"]:
            alarms.append("HUMIDITY_HIGH")
        return alarms

    def tick(self, now: float) -> bool:
        if self._last_sample is None or now - self._last_sample >= SAMPLE_PERIOD_S:
            self.history.append(self._sample(now))
            self._last_sample = now
        return False  # sampling is not a state change worth persisting

    def execute(self, action: str, params: dict[str, Any], *, mode: str, now: float) -> dict[str, Any]:
        if action == "read-current":
            self.require_no_params(params)
            reading = self._sample(now)
            self.history.append(reading)
            self._last_sample = now
            return {"reading": reading, "thresholds": dict(self.thresholds)}
        if action == "read-history":
            self.only_keys(params, {"limit"})
            # Bounded so the response fits 256 fragments even at the minimum ATT MTU (23).
            limit = int(self.number(params, "limit", 1, 20, required=False) or 10)
            return {"readings": list(self.history)[-limit:]}
        if action == "configure-thresholds":
            self.only_keys(params, {"temp_min_c", "temp_max_c", "humidity_max_pct"})
            if not params:
                raise ResourceError("No thresholds supplied.", Reason.INVALID_PARAMS)
            new = dict(self.thresholds)
            for key, lo, hi in (("temp_min_c", -40, 85), ("temp_max_c", -40, 85), ("humidity_max_pct", 0, 100)):
                v = self.number(params, key, lo, hi, required=False)
                if v is not None:
                    new[key] = v
            if new["temp_min_c"] >= new["temp_max_c"]:
                raise ResourceError("temp_min_c must be below temp_max_c.", Reason.INVALID_PARAMS)
            old = self.thresholds
            self.thresholds = new
            return {"previous": old, "thresholds": dict(new)}
        raise ResourceError(f"Unsupported action '{action}'.", Reason.UNKNOWN_ACTION)

    def snapshot(self) -> dict[str, Any]:
        return {"thresholds": dict(self.thresholds)}

    def restore(self, state: dict[str, Any]) -> None:
        # The state file is local and unsigned: anything invalid keeps the safe defaults.
        t = state.get("thresholds")
        if not isinstance(t, dict) or set(t) != set(self.thresholds):
            return
        limits = {"temp_min_c": (-40, 85), "temp_max_c": (-40, 85), "humidity_max_pct": (0, 100)}
        vals: dict[str, float] = {}
        for key, (lo, hi) in limits.items():
            v = t[key]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
                return
            if not lo <= v <= hi:
                return
            vals[key] = float(v)
        if vals["temp_min_c"] < vals["temp_max_c"]:
            self.thresholds = vals
