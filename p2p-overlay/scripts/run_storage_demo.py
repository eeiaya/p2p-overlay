"""Сценарий этапа 3 на отдельных процессах (E3-4, E3-5, E3-6, E3-7, E3-8).

    python scripts/run_storage_demo.py                 # без ожидания истечения TTL
    python scripts/run_storage_demo.py --expiry        # + остановка владельца и истечение TTL

Шаги:
  1. запуск seed и узлов 2..5, затем узла 6, который публикует свою запись (+ псевдоним);
  2. выгрузка локальных хранилищ: запись должна лежать ровно на R = 3 узлах;
  3. остановка одного хранителя (не владельца);
  4. новый узел присоединяется и находит запись по NodeID и по псевдониму;
  5. ожидание переопубликования: sequence растёт, реплик снова 3 (на живых узлах);
  6. (--expiry) остановка владельца: запись перестаёт выдаваться и очищается по TTL.

Результаты: runs/storage_<время>/ (summary.json, holders.json, lifecycle.log, журналы).
Для наглядности TTL записи 20 с, переопубликование каждые 10 с.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from overlay.config import load_config
from overlay.security.pki import LabCA
from overlay.dht.ids import dht_key_for_alias, dht_key_for_node  # noqa: E402

TTL = 20
ALIAS = "demo-owner"


def toml_for(name, port, state: Path, seeds, publish=False):
    seeds_s = ", ".join(f'"{s}"' for s in seeds)
    return f"""[node]
name = "{name}"
host = "127.0.0.1"
port = {port}
state_dir = "{state.as_posix()}"

[bootstrap]
seeds = [{seeds_s}]
retries = 10
retry_delay = 0.5

[records]
ttl = {TTL}
maintenance_interval = 1.0
publish_self = {"true" if publish else "false"}
alias = "{ALIAS if publish else ''}"
"""


def read_store(state: Path) -> dict:
    p = state / "store.json"
    try:
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    except (OSError, ValueError):
        return {}


def holders_of(key_hex: str, states: dict[str, Path], alive: set[str]):
    """-> {имя узла: sequence} для живых узлов, у которых лежит запись по ключу."""
    out = {}
    for name, st in states.items():
        if name in alive:
            rec = read_store(st).get(key_hex)
            if rec:
                out[name] = rec["sequence"]
    return out


def wait_for(cond, timeout, step=0.3):
    end = time.time() + timeout
    while time.time() < end:
        v = cond()
        if v:
            return v
        time.sleep(step)
    return cond()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-port", type=int, default=9300)
    ap.add_argument("--expiry", action="store_true", help="проверить истечение TTL")
    args = ap.parse_args()

    out = ROOT / "runs" / f"storage_{time.strftime('%Y%m%d_%H%M%S')}"
    out.mkdir(parents=True)
    ca = LabCA()
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    port = lambda i: args.base_port + i - 1                        # noqa: E731
    py = [sys.executable, "-m", "overlay.cli"]
    summary: dict = {"ttl": TTL, "alias": ALIAS}
    procs: dict[str, subprocess.Popen] = {}
    states: dict[str, Path] = {}

    def prepare(name, i, seeds, publish=False):
        d = out / name
        (d / "state").mkdir(parents=True)
        cfg = d / "node.toml"
        cfg.write_text(toml_for(name, port(i), d / "state", seeds, publish))
        ca.issue(load_config(cfg))
        states[name] = d / "state"
        return cfg, d

    with ExitStack() as stack:
        def launch(name, i, seeds, publish=False):
            cfg, d = prepare(name, i, seeds, publish)
            log = stack.enter_context(open(d / "node.log", "w", encoding="utf-8"))
            procs[name] = subprocess.Popen(py + ["--config", str(cfg)], cwd=ROOT,
                                           env=env, stdout=log, stderr=subprocess.STDOUT)

        # 1. запуск сети
        launch("node1", 1, [])
        time.sleep(0.5)
        for i in range(2, 6):
            launch(f"node{i}", i, [f"127.0.0.1:{port(1)}"])
            time.sleep(0.4)
        time.sleep(2.0)
        launch("node6", 6, [f"127.0.0.1:{port(1)}"], publish=True)       # владелец
        names = [f"node{i}" for i in range(1, 7)]
        alive = set(names)

        rt = states["node6"] / "routing_table.json"
        owner_id = wait_for(lambda: rt.exists() and json.loads(rt.read_text())["node_id"], 15)
        if not owner_id:
            print("владелец не запустился"); return 1
        node_key = dht_key_for_node(bytes.fromhex(owner_id)).hex()
        alias_key = dht_key_for_alias(ALIAS).hex()
        summary.update(owner="node6", owner_id=owner_id, node_key=node_key,
                       alias_key=alias_key)

        # 2. три локальных хранилища
        wait_for(lambda: len(holders_of(node_key, states, alive)) >= 3, 20)
        h1 = holders_of(node_key, states, alive)
        a1 = holders_of(alias_key, states, alive)
        summary["initial"] = {"node_key_holders": h1, "alias_key_holders": a1,
                              "replicas": len(h1)}
        (out / "holders.json").write_text(json.dumps(summary["initial"], indent=2))
        seq1 = max(h1.values(), default=0)

        # 3. отказ хранителя (не владельца)
        victim = next((n for n in h1 if n != "node6"), None)
        if victim is None:
            print("нет хранителя кроме владельца"); return 1
        procs[victim].terminate(); procs[victim].wait(timeout=10)
        alive.discard(victim)
        summary["failed_holder"] = victim

        # 4. новый узел находит запись по NodeID и по псевдониму
        survivor = next(n for n in alive if n not in ("node6", "node1"))
        probe_i = 7
        results = {}
        for label, flag, value in (("by_node_id", "--find-record", owner_id),
                                   ("by_alias", "--find-alias", ALIAS)):
            cfg, d = prepare(f"probe_{label}", probe_i, [f"127.0.0.1:{port(int(survivor[4:]))}"])
            r = subprocess.run(py + ["--config", str(cfg), flag, value], cwd=ROOT, env=env,
                               capture_output=True, text=True, timeout=60)
            (d / "node.log").write_text(r.stderr, encoding="utf-8")
            data = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
            results[label] = {
                "found": data.get("found", False), "exit_code": r.returncode,
                "sequence": (data.get("record") or {}).get("sequence"),
                "returned_by": [h[:8] for h in data.get("holders", [])],
                "errors": data.get("lookup", {}).get("errors"),
                "timeouts": data.get("lookup", {}).get("timeouts"),
                "rpc_count": data.get("lookup", {}).get("rpc_count")}
            probe_i += 1
        summary["after_failure"] = results

        # 5. переопубликование: sequence растёт, реплик снова 3
        def republished():
            h = holders_of(node_key, states, alive)
            return len(h) >= 3 and min(h.values()) > seq1 and h
        h2 = wait_for(republished, TTL + 5) or holders_of(node_key, states, alive)
        summary["after_republish"] = {"holders": h2, "replicas": len(h2),
                                      "sequence_before": seq1,
                                      "sequence_after": max(h2.values(), default=0)}

        # 6. истечение TTL (остановка владельца)
        if args.expiry:
            procs["node6"].terminate(); procs["node6"].wait(timeout=10)
            alive.discard("node6")
            time.sleep(TTL + 4)
            left = holders_of(node_key, states, alive)
            summary["after_expiry"] = {"waited_s": TTL + 4, "remaining_replicas": len(left)}

        for p in procs.values():
            if p.poll() is None:
                p.terminate()
        for p in procs.values():
            p.wait(timeout=10)

    # журнал жизненного цикла записи
    lines = []
    for d in sorted(out.iterdir()):
        lg = d / "node.log"
        if lg.exists():
            lines += [f"{d.name}: {ln}" for ln in lg.read_text(encoding="utf-8").splitlines()
                      if any(t in ln for t in ("RECORD", "PUBLISH", "RPC STORE"))]
    (out / "lifecycle.log").write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok = (summary["initial"]["replicas"] == 3
          and all(v["found"] for v in summary["after_failure"].values())
          and summary["after_republish"]["replicas"] >= 3
          and summary["after_republish"]["sequence_after"] > summary["after_republish"]["sequence_before"]
          and (not args.expiry or summary["after_expiry"]["remaining_replicas"] == 0))
    summary["ok"] = ok
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    print(f"\nрезультаты: {out}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
