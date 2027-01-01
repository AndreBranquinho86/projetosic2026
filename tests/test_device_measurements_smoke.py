"""The §20 measurement script must keep running and produce every required figure."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "measure_device_performance.py"


def test_measurement_script_reports_required_figures(tmp_path) -> None:
    spec = importlib.util.spec_from_file_location("measure_device_performance", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # needed for @dataclass in a file-loaded module
    spec.loader.exec_module(mod)
    out = tmp_path / "m.md"
    assert mod.main(["--runs", "3", "--out", str(out)]) == 0
    text = out.read_text()
    for needle in ("Handshake seguro completo", "Tempo de CPU do device num comando",
                   "Ida e volta de um comando protegido", "Overhead do record", "Memória do estado da sessão",
                   "3 impressões digitais de chave diferentes"):
        assert needle in text, needle
