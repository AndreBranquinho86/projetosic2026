"""Measurements required by §20, seen from the Protected Device.

In-memory mode (default) runs the real client, the real `common/` protocol and the real
device with every message fragmented as over BLE GATT, and reports:
  * secure-handshake time and protected-command round trip (processing only, no radio);
  * device CPU time for one handshake and one protected command;
  * record overhead for one representative command (AES-GCM record + GATT framing);
  * memory retained by the device's session state.

BLE mode (`--ble`) measures discovery, connection and a Public Status read against a
device already running with `python -m device.main run` (real radio, no secrets needed).

    python tests/measure_device_performance.py [--runs 30] [--out docs/member2_measurements.md]
    python tests/measure_device_performance.py --ble [--adapter hci1] [--runs 5]
"""

from __future__ import annotations

import argparse
import asyncio
import gc
import json
import math
import platform
from pathlib import Path
import statistics
import sys
import tempfile
import time
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from device.constants import (  # noqa: E402
    CHAR_HANDSHAKE_UUID, CHAR_PUBLIC_STATUS_UUID, CHAR_SECURE_RECORD_UUID, SERVICE_UUID,
)
from device.framing import FRAG_HEADER_SIZE  # noqa: E402


# ----------------------------------------------------------------------------- helpers


def _stats(values: list[float], unit: float = 1000.0) -> str:
    """median / p95 / min-max, in ms by default."""
    v = sorted(x * unit for x in values)
    p95 = v[min(len(v) - 1, math.ceil(0.95 * len(v)) - 1)]
    return f"{statistics.median(v):.2f} (p95 {p95:.2f}, mín. {v[0]:.2f}, máx. {v[-1]:.2f})"


def _deep_size(obj: Any) -> int:
    """Approximate bytes reachable from obj (skips classes, modules and functions)."""
    import types
    skip = (type, types.ModuleType, types.FunctionType, types.BuiltinFunctionType, types.MethodType)
    seen: set[int] = set()
    stack = [obj]
    total = 0
    while stack:
        o = stack.pop()
        if id(o) in seen or isinstance(o, skip):
            continue
        seen.add(id(o))
        total += sys.getsizeof(o)
        stack.extend(gc.get_referents(o))
    return total


class _Meter:
    """Times the device side: every GATT write the device processes, per characteristic."""

    def __init__(self, gatt: Any) -> None:
        self.wall: dict[str, float] = {}
        self.cpu: dict[str, float] = {}
        original: Callable = gatt.handle_write

        def timed(uuid: str, data: bytes):
            w0, c0 = time.perf_counter(), time.process_time()
            try:
                return original(uuid, data)
            finally:
                key = str(uuid).lower()
                self.wall[key] = self.wall.get(key, 0.0) + time.perf_counter() - w0
                self.cpu[key] = self.cpu.get(key, 0.0) + time.process_time() - c0

        gatt.handle_write = timed

    def take(self, uuid: str) -> tuple[float, float]:
        return self.wall.pop(uuid, 0.0), self.cpu.pop(uuid, 0.0)


# ----------------------------------------------------------------------------- in-memory


async def _in_memory(runs: int, mtu: int) -> dict[str, Any]:
    from _lab_env import Lab

    lab = Lab(Path(tempfile.mkdtemp(prefix="slb-measure-")), mtu_payload=mtu)
    meter = _Meter(lab.gatt)
    user = lab.user("ana", "lab-operator")
    grant = lab.grant(user, ["status", "unlock", "lock"])

    hs_total, hs_dev_wall, hs_dev_cpu = [], [], []
    cmd_total, cmd_dev_wall, cmd_dev_cpu = [], [], []
    session_bytes: list[int] = []
    sizes: dict[str, int] = {}
    fingerprints: set[str] = set()

    for _ in range(runs):
        client = lab.client(user)
        t0 = time.perf_counter()
        info = await client.connect_and_establish_session(lab.ADDRESS, user.auth_session(), grant_data=grant)
        hs_total.append(time.perf_counter() - t0)
        w, c = meter.take(CHAR_HANDSHAKE_UUID)
        hs_dev_wall.append(w)
        hs_dev_cpu.append(c)
        fingerprints.add(info.key_fingerprint)
        session_bytes.append(_deep_size(lab.device.active))

        adapter = client.session_adapter
        orig_protect, orig_unprotect = adapter.protect_record, adapter.unprotect_record

        def protect(session, plaintext, _o=orig_protect):
            record = _o(session, plaintext)
            sizes.update(req_plain=len(plaintext), req_record=len(record))
            return record

        def unprotect(session, record, _o=orig_unprotect):
            plaintext = _o(session, record)
            sizes.update(resp_plain=len(plaintext), resp_record=len(record))
            return plaintext

        adapter.protect_record, adapter.unprotect_record = protect, unprotect
        t0 = time.perf_counter()
        resp = await client.send_operation(resource=lab.device_type, action="status", grant_id=grant["grant_id"])
        cmd_total.append(time.perf_counter() - t0)
        assert resp.decision == "allowed", resp
        w, c = meter.take(CHAR_SECURE_RECORD_UUID)
        cmd_dev_wall.append(w)
        cmd_dev_cpu.append(c)
        await client.disconnect()
        meter.take(CHAR_SECURE_RECORD_UUID)  # discard the close record

    return {
        "runs": runs, "mtu": mtu, "hs_total": hs_total, "hs_dev_wall": hs_dev_wall, "hs_dev_cpu": hs_dev_cpu,
        "cmd_total": cmd_total, "cmd_dev_wall": cmd_dev_wall, "cmd_dev_cpu": cmd_dev_cpu,
        "session_bytes": session_bytes, "sizes": sizes, "distinct_fingerprints": len(fingerprints),
        "suite": lab.device.status_snapshot()["active_session"] if lab.device.active else None,
    }


def _frag(n: int, mtu: int) -> tuple[int, int]:
    per = mtu - FRAG_HEADER_SIZE
    frags = max(1, math.ceil(n / per))
    return frags, n + frags * FRAG_HEADER_SIZE


def _report_in_memory(r: dict[str, Any]) -> str:
    import cryptography
    s = r["sizes"]
    req_ovh = s["req_record"] - s["req_plain"]
    lines = [
        "# Medições do Protected Device (Membro 2)",
        "",
        f"Geradas por `tests/measure_device_performance.py` em {time.strftime('%Y-%m-%d %H:%M')}.",
        f"Ambiente: {platform.processor() or platform.machine()}, {_cpu_model()}, Python {platform.python_version()}, "
        f"cryptography {cryptography.__version__}. {r['runs']} repetições; valores em ms: mediana (p95, mín., máx.).",
        "",
        "Cliente, protocolo (`common/`) e device reais na mesma máquina, com fragmentação GATT "
        f"de {r['mtu']} B por fragmento mas **sem rádio**: os tempos medem só processamento. "
        "O tempo real por BLE soma a latência do rádio (ver a secção BLE).",
        "",
        "## Tempos (processamento)",
        "",
        "| Medição | Valor (ms) |",
        "|---|---|",
        f"| Handshake seguro completo (cliente + device, 5 mensagens) | {_stats(r['hs_total'])} |",
        f"| Tempo de CPU do device num handshake | {_stats(r['hs_dev_cpu'])} |",
        f"| Tempo de relógio do device num handshake | {_stats(r['hs_dev_wall'])} |",
        f"| Ida e volta de um comando protegido (`status`) | {_stats(r['cmd_total'])} |",
        f"| Tempo de CPU do device num comando (decifrar, validar, autorizar, executar, cifrar) | {_stats(r['cmd_dev_cpu'])} |",
        "",
        f"Sessões repetidas: {r['runs']} handshakes deram **{r['distinct_fingerprints']} impressões digitais de "
        "chave diferentes** (chaves novas em cada sessão).",
        "",
        "## Overhead de um comando representativo (`status` no armário)",
        "",
        "| | Texto claro | Record AES-GCM | Overhead do record |",
        "|---|---|---|---|",
        f"| Pedido | {s['req_plain']} B | {s['req_record']} B | {req_ovh} B (cabeçalho 30 B + tag 16 B) |",
        f"| Resposta | {s['resp_plain']} B | {s['resp_record']} B | {s['resp_record'] - s['resp_plain']} B |",
        "",
        "Com a fragmentação GATT (cabeçalho de 8 B por fragmento):",
        "",
        "| Payload por fragmento | Fragmentos do pedido | Bytes do pedido no ar | Overhead total vs texto claro |",
        "|---|---|---|---|",
    ]
    for mtu in (20, 64, 182, 244):
        n, total = _frag(s["req_record"], mtu)
        lines.append(f"| {mtu} B | {n} | {total} B | {total - s['req_plain']} B "
                     f"({100 * (total - s['req_plain']) / s['req_plain']:.0f} %) |")
    sb = r["session_bytes"]
    lines += [
        "",
        "## Memória do estado da sessão no device",
        "",
        f"Estimativa (soma de `sys.getsizeof` sobre tudo o que é alcançável a partir da sessão ativa: chaves, "
        f"estado do record layer, identidade do peer e grant verificado): **~{statistics.median(sb) / 1024:.1f} KiB** "
        f"por sessão (mín. {min(sb) / 1024:.1f}, máx. {max(sb) / 1024:.1f}). O device tem no máximo uma sessão de cada vez; "
        "a cache de `request_id` é limitada a 4096 entradas.",
    ]
    return "\n".join(lines)


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "CPU desconhecido"


# ----------------------------------------------------------------------------- real BLE


async def _ble(runs: int, adapter: str | None, timeout: float) -> str:
    from bleak import BleakClient, BleakScanner

    kw = {"adapter": adapter} if adapter else {}
    disc, conn, read = [], [], []
    name = status = None
    for _ in range(runs):
        t0 = time.perf_counter()
        dev = await BleakScanner.find_device_by_filter(
            lambda d, adv: SERVICE_UUID in [u.lower() for u in (adv.service_uuids or [])]
            or (d.name or "").startswith("SLB1-"),
            timeout=timeout, **kw,
        )
        if dev is None:
            raise SystemExit("No SecureLabBLE device found. Is `python -m device.main run` advertising?")
        disc.append(time.perf_counter() - t0)
        name = dev.name
        client = BleakClient(dev, **kw)
        t0 = time.perf_counter()
        await client.connect()
        conn.append(time.perf_counter() - t0)
        try:
            t0 = time.perf_counter()
            status = bytes(await client.read_gatt_char(CHAR_PUBLIC_STATUS_UUID))
            read.append(time.perf_counter() - t0)
        finally:
            await client.disconnect()
        await asyncio.sleep(1.0)
    return "\n".join([
        "## BLE real (descoberta e ligação)",
        "",
        f"Device `{name}`, {runs} repetições, adaptador {adapter or 'por omissão'}; valores em ms: mediana (p95, mín., máx.).",
        "",
        "| Medição | Valor (ms) |",
        "|---|---|",
        f"| Descoberta (scan até encontrar o serviço) | {_stats(disc)} |",
        f"| Ligação GATT | {_stats(conn)} |",
        f"| Leitura da Public Status | {_stats(read)} |",
        "",
        f"Public Status lida: `{status.decode(errors='replace') if status else '-'}`",
    ])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SecureLabBLE device measurements (§20)")
    ap.add_argument("--runs", type=int, default=None, help="repetitions (default 30 in memory, 5 over BLE)")
    ap.add_argument("--mtu", type=int, default=20, help="GATT payload per fragment in memory mode")
    ap.add_argument("--ble", action="store_true", help="measure discovery/connection over real BLE")
    ap.add_argument("--adapter", help="BlueZ adapter for --ble (e.g. hci1)")
    ap.add_argument("--timeout", type=float, default=15.0, help="scan timeout for --ble")
    ap.add_argument("--out", type=Path, help="write the Markdown report to this file (appends with --ble)")
    ap.add_argument("--json", type=Path, help="also dump the raw in-memory samples as JSON")
    args = ap.parse_args(argv)

    if args.ble:
        text = asyncio.run(_ble(args.runs or 5, args.adapter, args.timeout))
        if args.out:
            with args.out.open("a", encoding="utf-8") as f:
                f.write("\n\n" + text + "\n")
    else:
        result = asyncio.run(_in_memory(args.runs or 30, args.mtu))
        text = _report_in_memory(result)
        if args.out:
            args.out.write_text(text + "\n", encoding="utf-8")
        if args.json:
            raw = {k: v for k, v in result.items() if k != "suite"}
            args.json.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
