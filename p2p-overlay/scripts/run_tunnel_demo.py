"""Этап 5. Отдельные процессы, поиск в DHT, сквозной TLS, отказ и повторная доставка."""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import platform
import ssl
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from overlay.config import load_config
from overlay.security.pki import LabCA
from scripts.tls_capture import Record, write_pcap
from scripts.verify_tunnel import verify


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


class Process:
    def __init__(self, name, directory):
        self.name = name
        self.directory = directory / name
        self.state = self.directory / "state"
        self.process = None

    async def launch(self, ca, seed, relays):
        self.directory.mkdir()
        config = self.directory / "node.toml"
        seeds = [f"127.0.0.1:{seed}"] if seed else []
        config.write_text(f'''[node]
name = "{self.name}"
host = "127.0.0.1"
port = 0
state_dir = {json.dumps(self.state.as_posix(), ensure_ascii=False)}
[records]
alias = "{self.name}"
[bootstrap]
seeds = {json.dumps(seeds)}
[tunnel]
relay_count = {relays}
max_hops = {max(5, relays+1)}
heartbeat_interval = 2.0
''', encoding="utf-8")
        ca.issue(load_config(config))
        self.process = await asyncio.create_subprocess_exec(
            sys.executable, "-u", str(ROOT / "scripts/tunnel_worker.py"), str(config),
            cwd=str(ROOT), env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, limit=8 * 1024**2)
        ready = await self.read()
        self.node_id = ready["node_id"]
        self.port = ready["port"]

    async def read(self):
        line = await asyncio.wait_for(self.process.stdout.readline(), 45)
        require(line, f"{self.name} terminated")
        result = json.loads(line)
        if isinstance(result, dict) and "error" in result:
            raise RuntimeError(f"{self.name}: {result['error']}")
        return result

    async def ask(self, line):
        self.process.stdin.write((line + "\n").encode())
        await self.process.stdin.drain()
        return await self.read()

    async def stop(self, kill=False):
        proc = self.process
        if proc is None or proc.returncode is not None:
            return
        if not kill:
            try:
                proc.stdin.write(b"quit\n")
                await proc.stdin.drain()
                await asyncio.wait_for(proc.wait(), 4)
                return
            except (OSError, TimeoutError):
                pass
        if proc.returncode is None:
            proc.kill()
        await proc.wait()

    def rows(self, filename):
        path = self.state / filename
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                yield json.loads(line)


def export_capture(out, group, receipt, marker, filename):
    # Один файл на один внутренний TLS-поток. Адреса и порты логические.
    first = group[receipt["route"][1]]
    packets = []
    for row in first.rows("inner.jsonl"):
        if row["tunnel_id"] != receipt["tunnel_id"]:
            continue
        data = base64.b64decode(row["data"], validate=True)
        while data:
            length = 5 + int.from_bytes(data[3:5], "big")
            require(5 <= length <= len(data) and data[0] in (20, 21, 22, 23), "invalid TLS record")
            packets.append(Record(row["ns"], *row["ports"], data[:length]))
            data = data[length:]
    require(packets and packets[0].data[0] == 22 and any(p.data[0] == 23 for p in packets),
            "missing handshake or application data")
    path = out / filename
    write_pcap(path, packets)
    blob = path.read_bytes()
    require(marker.encode() not in blob, "cleartext in TLS export")
    return dict(file=filename, records=len(packets), tunnel_id=receipt["tunnel_id"],
                sha256=hashlib.sha256(blob).hexdigest(), plaintext_found=False)


def path_text(group, receipt):
    return " -> ".join(group[n].name for n in receipt["route"])


def evidence(group, original, restored, out):
    events = sorted((row for n in group.values() for row in n.rows("tunnels.jsonl")),
                    key=lambda row: row["time_ns"])
    for receipt in (original, restored):
        route = receipt["route"]
        require(receipt["confirmed"] == route and len(set(route)) == len(route)
                and len(route) >= 4 and receipt["tls"] == "TLSv1.3", "invalid route")
        by_hop = []
        for i, peer in enumerate(route[1:-1], 1):
            digests = [r["tls_sha256"] for r in events if r["event"] == "FORWARD"
                       and r["tunnel_id"] == receipt["tunnel_id"]
                       and r["index"] == i and r["node"] == peer]
            require(len(digests) >= 3, "missing relay evidence")
            by_hop.append(digests)
        # На старом маршруте допускается незавершённая попытка до места отказа.
        require(all(h[:3] == by_hop[0][:3] for h in by_hop), "inconsistent TLS transcript")
    with (out / "events.jsonl").open("w", encoding="utf-8") as f:
        for row in events:
            f.write(json.dumps(row) + "\n")
    return events


async def chat(alice, bob, group):
    print("Введите текст от alice. Команды /reply текст, /history, /quit")
    while True:
        try:
            line = await asyncio.to_thread(input, "> ")
        except EOFError:
            return
        if line == "/quit":
            return
        if not line.strip():
            continue
        if line == "/history":
            for entry in await alice.ask("history"):
                print(entry["direction"], entry["status"], repr(entry["text"]))
            continue
        sender, target = (bob, alice) if line.startswith("/reply ") else (alice, bob)
        text = line[7:] if sender is bob else line
        try:
            receipt = await sender.ask(f"send {target.name} {text}")
            inbox = await target.ask("history")
            delivered = next(r for r in inbox if r["message_id"] == receipt["message_id"])
            print(path_text(group, receipt), receipt["ack"], repr(delivered["text"]))
        except RuntimeError as exc:
            print(exc)


async def run(out: Path, count: int, relays: int, interactive: bool = False):
    out.mkdir(parents=True, exist_ok=False)
    started = datetime.now(timezone.utc).isoformat()
    texts = ["STAGE5_FIRST_6a451b", "Проверка UTF-8 по NodeID", "STAGE5_REBUILT_7cd921"]
    with tempfile.TemporaryDirectory() as tmp:
        names = [f"node{i}" for i in range(1, count - 1)] + ["bob", "alice"]
        processes = [Process(name, Path(tmp)) for name in names]
        bob, alice = processes[-2:]
        ca = LabCA()
        try:
            seed = None
            for n in processes:
                await n.launch(ca, seed, relays)
                if seed is None:
                    seed = n.port
            group = {p.node_id: p for p in processes}
            require(len(group) == count, "identity collision")
            print(f"Сеть готова. Процессов {count}, ретрансляторов в маршруте {relays}.")
            publications = {}
            for n in (bob, alice):
                publications[n.name] = await n.ask("publish")
                require(all(x["success"] for x in publications[n.name]), "STORE failed")
            first = await alice.ask("send bob " + texts[0])
            print("По псевдониму    ", path_text(group, first), first["ack"])
            second = await alice.ask(f"send {bob.node_id} {texts[1]}")
            require(second["tunnel_id"] == first["tunnel_id"], "tunnel not reused")
            print("По NodeID        ", path_text(group, second), second["ack"])
            victim = group[first["route"][-2]]
            before = time.perf_counter()
            await victim.stop(kill=True)
            print("Остановлен процесс", victim.name)
            restored = await alice.ask("send bob " + texts[2])
            recovery = (time.perf_counter() - before) * 1000
            print("После отказа     ", path_text(group, restored), restored["ack"])
            require(restored["tunnel_id"] != first["tunnel_id"]
                    and victim.node_id not in restored["route"], "route not replaced")
            history = await bob.ask("history")
            receipts = [first, second, restored]
            require([h["text"] for h in history] == texts and
                    [h["message_id"] for h in history] == [r["message_id"] for r in receipts]
                    and all(r["ack"] == "APP_ACK" for r in receipts), "wrong deliveries")
            captures = [export_capture(out, group, first, texts[0], "initial.pcap"),
                        export_capture(out, group, restored, texts[2], "restored.pcap")]
            await alice.ask("close")
            events = evidence(group, first, restored, out)
            require(any(e["event"] == "REBUILT" and e["previous"] == first["tunnel_id"]
                        for e in events), "no automatic rebuild event")
            summary = dict(ok=True, started_utc=started, python=platform.python_version(),
                           openssl=ssl.OPENSSL_VERSION, nodes=count, k=load_config(
                               alice.directory / "node.toml").k_bucket_size,
                           bootstrap="star", underlay="localhost", relay_count=relays,
                           names={k: v.name for k, v in group.items()},
                           test_messages=texts, publications=publications,
                           receipts=receipts, deliveries=len(history),
                           stopped=victim.name, recovery_ms=round(recovery, 3), captures=captures)
            (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
            verify(out)
            print(f"Доставлено {len(history)}/3. От остановки до APP_ACK {recovery:.2f} мс.")
            print("Сквозной TLS 1.3. Открытый маркер в захватах отсутствует. OK")
            print(f"Результаты {out}")
            if interactive:
                await chat(alice, bob, group)
            return summary
        finally:
            await asyncio.gather(*(n.stop() for n in processes))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", type=int, default=6)
    parser.add_argument("--relays", type=int, default=2)
    parser.add_argument("--chat", action="store_true")
    args = parser.parse_args()
    if not 2 <= args.relays <= 4 or not args.relays + 3 <= args.nodes <= 21:
        parser.error("2 <= relays <= 4, relays + 3 <= nodes <= 21")
    output = ROOT / "runs" / datetime.now().strftime("tunnel_%Y%m%d_%H%M%S_%f")
    asyncio.run(run(output, args.nodes, args.relays, args.chat))
