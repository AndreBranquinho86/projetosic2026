"""The Unauthorized Client attack must be blocked by server-side PKI validation."""
from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
import sys


SCRIPT = Path(__file__).resolve().parent.parent / "attacks" / "unauthorized_client" / "run_attack.py"


def _load():
    spec = importlib.util.spec_from_file_location("attack_unauthorized_client", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_untrusted_client_certificate_is_rejected() -> None:
    attack = _load()
    text, success = asyncio.run(attack.run(20))
    assert success, text
    assert "ATTACK BLOCKED" in text
    assert "Device handshakes accepted: 0" in text
    assert "Device handshakes failed:   1" in text
    assert "Active secure session:      no" in text
