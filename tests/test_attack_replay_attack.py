"""A byte-for-byte replay of a valid protected record must be rejected."""
from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
import sys

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "attacks" / "replay_attack" / "run_attack.py"


def _load():
    spec = importlib.util.spec_from_file_location("attack_replay_attack", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("mtu", [20, 185])
def test_replayed_secure_record_is_rejected(mtu: int) -> None:
    attack = _load()
    text, success = asyncio.run(attack.run(mtu))
    assert success, text
    assert "ATTACK BLOCKED" in text
    assert "Replay detections:               1" in text
    assert "Records processed before replay: 1" in text
    assert "Records processed after replay:  1" in text
    assert "Allowed requests before/after:   1/1" in text
