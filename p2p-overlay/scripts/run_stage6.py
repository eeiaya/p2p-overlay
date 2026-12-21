"""Этап 6. Холодные запуски, две схемы bootstrap и реальные отказы процессов."""
from __future__ import annotations

import argparse
import asyncio
import dataclasses
import hashlib
import json
import logging
import math
import os
import platform
import shutil
import ssl
import sys
import tempfile
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from overlay.config import load_config
from overlay.identity.identity import KEY_FILE, Identity
from scripts import run_security_demo
from scripts.experiment.network import Network, require
from scripts.experiment.trials import execute
from scripts.verify_capture import verify as check_capture


def stamp():
    return datetime.now(timezone.utc).isoformat()


def version():
    """Версия кода воспроизводится в ZIP и в Git с LF или CRLF."""
    sha = hashlib.sha256()
    for folder in ("src", "scripts"):
        for path in sorted((ROOT / folder).rglob("*")):
            if path.suffix not in (".py", ".html"):
                continue
            sha.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
            sha.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return sha.hexdigest()


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":"),
                              allow_nan=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def parameters(path, mode):
    config = path.read_text(encoding="utf-8-sig")
    raw = tomllib.loads(config)
    cfg = raw["experiment"].copy()
    if "node" in raw or "bootstrap" in raw:
        raise ValueError("the runner supplies node and bootstrap settings")
    base = load_config(path)
    if mode == "small":
        cfg.update(nodes=6, controls=0, warm_messages=0)
    if mode != "full":
        cfg.update(repetitions=1)
    if mode != "small" and not 12 <= cfg["nodes"] <= 21:
        raise ValueError("choose 12..21 nodes or --small")
    if mode == "full" and cfg["repetitions"] < 5:
        raise ValueError("full requires at least five independent pairs")
    if mode != "small" and (cfg["controls"] < 30 or not 30 <= cfg["warm_messages"] <= 998):
        raise ValueError("need >=30 control lookups and 30..998 warm messages")
    for option in ("nodes", "seed", "rounds_limit", "repetitions", "controls", "warm_messages"):
        if type(cfg[option]) is not int:
            raise ValueError(option)
    if (cfg["rounds_limit"] < 2 or not all(math.isfinite(cfg[k]) and cfg[k] > 0
            for k in ("window", "detection_limit"))):
        raise ValueError("invalid round or timing options")
    if base.node_id_bits != 256 or base.alpha != 3 or base.replication_factor != 3:
        raise ValueError("stage 6 expects 256-bit IDs, alpha=3 and R=3")
    if not base.trace_lookups or base.publish_self:
        raise ValueError("measurements require lookup traces and controlled STORE")
    params = dataclasses.asdict(base)
    for k in ("name", "state_dir", "port", "seeds"):
        del params[k]
    return config, cfg, params


async def security(output):
    """Фиксируем воспроизводимые отрицательные тесты отдельно от времени сходимости."""
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "unittest", "discover", "-s", "tests",
        "-p", "test_security.py", "-v", cwd=ROOT, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8",
             "PYTHON_COLORS": "0"})
    try:
        log, _ = await asyncio.wait_for(proc.communicate(), 120)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    (output / "security-tests.txt").write_bytes(log)
    require(proc.returncode == 0, "negative TLS tests failed, see security-tests.txt")
    await run_security_demo.run(output / "security")
    return check_capture(output / "security")


async def collect(output, path, mode):
    config, options, params = parameters(path, mode)
    output.mkdir(parents=True, exist_ok=False)
    print(f"Каталог {output}", flush=True)
    (output / "stage6.toml").write_text(config, encoding="utf-8")
    meta = dict(format=1, mode=mode, start_utc=stamp(), code_sha256=version(),
                python=platform.python_version(), openssl=ssl.OPENSSL_VERSION,
                platform=platform.system(), time_base="time.perf_counter_ns on one host",
                underlay="TCP 127.0.0.1", netem=None, parameters=params, options=options)
    save(output / "manifest.json", meta)
    if mode != "small":
        await security(output)
        print("Проверки сертификатов, шифротекста и повторов пройдены.", flush=True)
    for i in range(options["repetitions"]):
        cfg = dict(options, seed=options["seed"] + i)
        with tempfile.TemporaryDirectory() as temp:
            names = [f"n{k:02d}" for k in range(cfg["nodes"])]
            for name in names:
                Identity.load_or_create(Path(temp) / "identities" / name)
            # У парных опытов совпадают NodeID и план. Ключи никогда не берутся
            # из открытого seed. В следующей независимой паре другая группа.
            order = ["star", "ring"] if i % 2 == 0 else ["ring", "star"]
            for scheme in order:
                root = Path(temp) / scheme
                for name in names:
                    (root / name).mkdir(parents=True)
                    shutil.copy2(Path(temp) / "identities" / name / KEY_FILE, root / name)
                net = Network(root, config, cfg["nodes"], scheme)
                label = f"{scheme}-{i+1:02d}"
                record = dict(scheme=scheme, repetition=i+1, seed=cfg["seed"],
                              start_utc=stamp(), code_sha256=meta["code_sha256"])
                print(f"{label} | узлов {cfg['nodes']} | холодный старт", flush=True)
                try:
                    await execute(net, cfg, record, mode == "small")
                except BaseException as exc:
                    record["failure"] = f"{type(exc).__name__}: {exc}"
                    raise
                finally:
                    record["finished_ns"] = time.perf_counter_ns()
                    await net.stop()
                    record.update(net.export())
                    save(output / (label + ".json"), record)
                seconds = (record["rounds"][-1]["at_ns"] - record["started_ns"]) / 1e9
                failed = (record["small_failure"] if mode == "small"
                          else record["storage"]["seed"])
                ms = max(o["removed_ns"] - failed["sent_ns"]
                         for o in failed["observers"].values()) / 1e6
                print(f"  Сходимость {seconds:.3f} с. Отказ n00 обнаружили "
                      f"{len(failed['observers'])} узлов за {ms:.1f} мс.", flush=True)
                if mode != "small":
                    relay = record["chat"]["relay"]
                    delay = (relay["ack_ns"] - relay["sent_ns"]) / 1e6
                    print(f"  Поисков {len(record['controls'])}. Хранитель и участник поиска "
                          f"отключены по очереди. После смены пути APP_ACK за {delay:.1f} мс.",
                          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--full", action="store_true", help="полная серия, по 5 запусков на схему")
    mode.add_argument("--small", action="store_true", help="показ отказа seed на 6 узлах")
    parser.add_argument("--config", type=Path, default=ROOT / "config/stage6.toml")
    parser.add_argument("--out", type=Path, help="новый каталог результатов")
    args = parser.parse_args()
    output = args.out or ROOT / "runs" / datetime.now().strftime("stage6_%Y%m%d_%H%M%S_%f")
    selected = "full" if args.full else "small" if args.small else "demo"
    from scripts.verify_stage6 import verify
    asyncio.run(collect(output, args.config, selected))
    report = verify(output, write=True)
    from scripts.plot_stage6 import render
    render(output)
    print(f"OK | проверены обе схемы, прогонов {report['runs']}. Результаты {output}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    main()
