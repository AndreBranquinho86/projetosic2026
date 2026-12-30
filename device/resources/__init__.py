"""Emulated protected resources."""

from __future__ import annotations

from .base import Resource, ResourceError
from .cabinet import StorageCabinet
from .environmental_sensor import EnvironmentalSensor
from .equipment_controller import EquipmentController

RESOURCE_CLASSES: dict[str, type[Resource]] = {
    StorageCabinet.device_type: StorageCabinet,
    EnvironmentalSensor.device_type: EnvironmentalSensor,
    EquipmentController.device_type: EquipmentController,
}


def create_resource(device_type: str) -> Resource:
    try:
        return RESOURCE_CLASSES[device_type]()
    except KeyError as exc:
        raise ValueError(f"Unknown device type '{device_type}'.") from exc


__all__ = [
    "Resource",
    "ResourceError",
    "StorageCabinet",
    "EnvironmentalSensor",
    "EquipmentController",
    "RESOURCE_CLASSES",
    "create_resource",
]
