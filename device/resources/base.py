"""Base class for emulated protected laboratory resources (§3, §12)."""

from __future__ import annotations

from abc import ABC, abstractmethod
import math
from typing import Any

from ..constants import Reason


class ResourceError(Exception):
    """Operation could not be executed (decision "failed" with a stable reason code)."""

    def __init__(self, message: str, reason_code: str = Reason.RESOURCE_ERROR) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class Resource(ABC):
    device_type: str = ""
    actions: tuple[str, ...] = ()

    @abstractmethod
    def execute(self, action: str, params: dict[str, Any], *, mode: str, now: float) -> dict[str, Any]:
        """Run an *already authorized* action. Must validate params and current state."""

    @abstractmethod
    def snapshot(self) -> dict[str, Any]:
        """Persistable, non-secret state."""

    @abstractmethod
    def restore(self, state: dict[str, Any]) -> None:
        ...

    def on_mode_change(self, new_mode: str, *, now: float) -> None:  # noqa: B027
        """Hook: called when the device switches normal <-> maintenance."""

    def tick(self, now: float) -> bool:  # noqa: B027
        """Periodic hook (e.g. auto-relock). Return True if state changed."""
        return False

    # Param helpers -----------------------------------------------------------------

    @staticmethod
    def require_no_params(params: dict[str, Any]) -> None:
        if params:
            raise ResourceError("This action takes no parameters.", Reason.INVALID_PARAMS)

    @staticmethod
    def number(params: dict[str, Any], key: str, lo: float, hi: float, *, required: bool = True) -> float | None:
        if key not in params:
            if required:
                raise ResourceError(f"Missing parameter '{key}'.", Reason.INVALID_PARAMS)
            return None
        v = params[key]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            raise ResourceError(f"Parameter '{key}' must be a finite number.", Reason.INVALID_PARAMS)
        if not lo <= v <= hi:
            raise ResourceError(f"Parameter '{key}' out of range [{lo}, {hi}].", Reason.INVALID_PARAMS)
        return float(v)

    @staticmethod
    def only_keys(params: dict[str, Any], allowed: set[str]) -> None:
        extra = set(params) - allowed
        if extra:
            raise ResourceError(f"Unknown parameters: {sorted(extra)}.", Reason.INVALID_PARAMS)
