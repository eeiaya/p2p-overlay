"""Пилотная сеть из отдельных процессов: E2-7 (bootstrap без центра) и E2-8.

    python scripts/run_pilot.py --scheme star --nodes 5
    python scripts/run_pilot.py --scheme ring --nodes 5

Схемы bootstrap (это НЕ физическая топология, а список адресов для знакомства):
  star — все узлы знакомятся через узел 1;
  ring — узел i знакомится с узлом i-1, а узел 1 — с последним узлом.

Сценарий: запуск по порядку -> ожидание -> выгрузка таблиц (JSON/CSV) ->
остановка seed (узел 1) -> новый узел присоединяется через узел 2 и выполняет
контрольный поиск последнего узла. Результаты: runs/<scheme>_<время>/.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from overlay.config import load_config
from overlay.security.pki import LabCA


def toml_for(name: str, port: int, state: Path, seeds: list[str], k: int) -> str:
    seeds_s = ", ".join(f'"{s}"' for s in seeds)
    return f"""[node]
name = "{name}"
host = "127.0.0.1"
port = {port}
state_dir = "{state.as_posix()}"

[dht]
k_bucket_size = {k}
find_node_limit = {k}

[bootstrap]
seeds = [{seeds_s}]
retries = 20
retry_delay = 0.5
"""


def bootstrap_plan(scheme: str, n: int, port) -> dict[int, list[str]]:
    plan: dict[int, list[str]] = {1: []}
    for i in range(2, n + 1):
        plan[i] = [f"127.0.0.1:{port(1 if scheme == 'star' else i - 1)}"]
    if scheme == "ring":
        plan[1] = [f"127.0.0.1:{port(n)}"]       # замыкаем кольцо
    return plan


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scheme", choices=["star", "ring"], default="star")
    ap.add_argument("--nodes", type=int, default=5)
    ap.add_argument("--k", type=int, default=4)
    ap.add_argument("--base-port", type=int, default=9100)
    ap.add_argument("--settle", type=float, default=4.0)
    args = ap.parse_args()
    if args.nodes < 4:
        ap.error("--nodes must be >= 4")

    n = args.nodes
    port = lambda i: args.base_port + i - 1                       # noqa: E731
    out = ROOT / "runs" / f"{args.scheme}_{time.strftime('%Y%m%d_%H%M%S')}"
    out.mkdir(parents=True)
    ca = LabCA()
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    plan = bootstrap_plan(args.scheme, n, port)

    def launch(stack, name, i, seeds, extra=()):
        d = out / name
        (d / "state").mkdir(parents=True)
        cfg = d / "node.toml"
        cfg.write_text(toml_for(name, port(i), d / "state", seeds, args.k))
        ca.issue(load_config(cfg))
        log = stack.enter_context(open(d / "node.log", "w", encoding="utf-8"))
        return subprocess.Popen(
            [sys.executable, "-m", "overlay.cli", "--config", str(cfg), *extra],
            cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)

    summary: dict = {"scheme": args.scheme, "nodes": n, "k": args.k,
                     "bootstrap": {f"node{i}": s for i, s in plan.items()}}
    with ExitStack() as stack:
        procs = {}
        for i in range(1, n + 1):                                 # порядок запуска
            procs[i] = launch(stack, f"node{i}", i, plan[i])
            time.sleep(0.4)
        time.sleep(args.settle)

        tables = {}
        for i in range(1, n + 1):
            p = out / f"node{i}" / "state" / "routing_table.json"
            tables[f"node{i}"] = json.loads(p.read_text()) if p.exists() else None
        (out / "tables.json").write_text(json.dumps(tables, indent=2))
        with open(out / "tables.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["node", "bucket", "capacity", "size", "contacts"])
            for name, t in tables.items():
                for b in (t or {}).get("buckets", []):
                    w.writerow([name, b["index"], b["capacity"], b["size"],
                                ";".join(c["id"][:8] for c in b["contacts"])])
        summary["contacts_per_node"] = {k: (t or {}).get("total") for k, t in tables.items()}

        # --- контрольный сценарий: остановка seed -------------------------
        procs[1].terminate()
        procs[1].wait(timeout=10)
        time.sleep(0.3)
        summary["seed_stopped"] = not port_open(port(1))
        target = tables[f"node{n}"]["node_id"]
        probe = launch(stack, "probe", n + 1, [f"127.0.0.1:{port(2)}"],
                       ["--lookup", target])
        rc = probe.wait(timeout=60)
        lines = (out / "probe" / "state" / "lookups.jsonl").read_text().splitlines()
        trace = next((t for t in map(json.loads, lines) if t["target"] == target), None)
        summary["control_lookup"] = {
            "target": f"node{n}", "exit_code": rc,
            "found": bool(trace and trace["result"]["found"]),
            "rpc_count": trace and trace["rpc_count"],
            "iterations": trace and trace["iteration_count"],
            "timeouts": trace and trace["timeouts"],
            "errors": trace and trace["errors"]}
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
        for p in procs.values():
            p.wait(timeout=10)

    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    print(f"\nрезультаты: {out}")
    return 0 if summary["seed_stopped"] and summary["control_lookup"]["found"] else 1


if __name__ == "__main__":
    sys.exit(main())
