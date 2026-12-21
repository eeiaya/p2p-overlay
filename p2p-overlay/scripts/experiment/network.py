"""Запуск отдельных процессов, сбор журналов и управляемое завершение."""
from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from overlay.config import load_config
from overlay.security.pki import LabCA

WORKER = Path(__file__).with_name("worker.py").resolve()


def require(condition, explanation):
    if not condition:
        raise RuntimeError(explanation)


def bootstrap(scheme, count):
    if scheme == "star":
        return [None] + [0] * (count - 1)
    if scheme == "ring":
        return [(i - 1) % count for i in range(count)]
    raise ValueError(scheme)


def free_ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in sockets]


class Worker:
    def __init__(self, base, index, config, port, authority):
        self.name = f"n{index:02d}"
        self.port = port
        self.directory = base / self.name
        self.directory.mkdir(exist_ok=True)
        self.path = self.directory / "node.toml"
        self.path.write_text(config + f'''
[node]
name = "{self.name}"
host = "127.0.0.1"
port = {port}
state_dir = {json.dumps(self.directory.as_posix())}
''', encoding="utf-8")
        self.node_id = authority.issue(load_config(self.path)).node_id.hex()
        self.proc = None
        self.worker_pid = None
        self.starts = []
        self.lock = asyncio.Lock()

    @property
    def alive(self):
        return self.proc is not None and self.proc.returncode is None

    async def start(self):
        require(not self.alive, f"{self.name} already running")
        self.worker_pid = None
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable, "-u", str(WORKER), str(self.path),
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, limit=8 << 20)
        hello = await self.read()
        # В Windows venv запускатель и сам узел могут быть разными процессами.
        # Проверяем NodeID и порт по ответу из выделенного канала этого узла.
        require(hello.get("node_id") == self.node_id,
                f"{self.name} NodeID mismatch: expected {self.node_id}, got {hello.get('node_id')!r}")
        require(type(hello.get("port")) is int and hello["port"] == self.port,
                f"{self.name} port mismatch: expected {self.port}, got {hello.get('port')!r}")
        pid = hello.get("pid")
        require(type(pid) is int and pid > 0, f"{self.name} invalid worker PID: {pid!r}")
        self.worker_pid = pid
        self.starts.append(dict(pid=pid, launcher_pid=self.proc.pid, node_id=self.node_id,
                                port=self.port, ready_ns=time.perf_counter_ns()))

    async def read(self):
        try:
            line = await asyncio.wait_for(self.proc.stdout.readline(), 30)
        except TimeoutError as exc:
            raise TimeoutError(f"{self.name} pid={self.proc.pid} did not respond") from exc
        require(line, f"{self.name} terminated before reply")
        reply = json.loads(line)
        if "error" in reply:
            raise RuntimeError(f"{self.name}: {reply['error']}")
        return reply

    async def ask(self, op, *args):
        async with self.lock:
            self.proc.stdin.write((json.dumps([op, *args]) + "\n").encode())
            await self.proc.stdin.drain()
            return (await self.read())["result"]

    async def kill(self):
        require(self.alive, f"{self.name} already stopped")
        require(self.worker_pid is not None, f"{self.name} has not reported its PID")
        before = time.perf_counter_ns()
        if self.worker_pid == self.proc.pid:
            self.proc.kill()
        else:
            # Аварийно завершаем сам узел через его stdin. По сообщённому
            # числовому PID сигналов не отправляем. Запускатель дождётся узла.
            self.proc.stdin.write(b'["crash"]\n')
            await self.proc.stdin.drain()
        rc = await asyncio.wait_for(self.proc.wait(), 10)
        require(rc != 0, f"{self.name} unexpectedly exited normally")
        return dict(node=self.node_id, pid=self.worker_pid, launcher_pid=self.proc.pid, sent_ns=before,
                    exited_ns=time.perf_counter_ns(), exit_code=rc)

    async def stop(self):
        if not self.alive:
            return
        try:
            self.proc.stdin.write(b'["quit"]\n')
            await self.proc.stdin.drain()
            await asyncio.wait_for(self.proc.wait(), 6)
        except (OSError, TimeoutError, RuntimeError):
            if self.alive:
                # Очистка после ошибки возможна и до получения первого ответа.
                self.proc.kill()
                await asyncio.wait_for(self.proc.wait(), 10)

    def logs(self, filename):
        path = self.directory / filename
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()]


class Network:
    def __init__(self, root, config, count, scheme):
        self.plan = bootstrap(scheme, count)
        authority = LabCA()
        self.nodes = [Worker(root, i, config, port, authority)
                      for i, port in enumerate(free_ports(count))]
        self.by_id = {n.node_id: n for n in self.nodes}
        require(len(self.by_id) == count, "identity collision")

    async def all(self, command):
        live = [n for n in self.nodes if n.alive]
        values = await asyncio.gather(*(n.ask(command) for n in live))
        return {n.node_id: v for n, v in zip(live, values)}

    async def launch(self):
        # Равный порядок запуска и join для обеих схем. В ring последний
        # запрос от n00 к n19 замыкает цикл. Все порты к этому моменту открыты.
        async with asyncio.TaskGroup() as group:
            for n in self.nodes:
                group.create_task(n.start())
        for i in [*range(1, len(self.nodes)), 0]:
            reference = self.plan[i]
            if reference is not None:
                await self.nodes[i].ask("join", self.nodes[reference].port)
        await self.all("start_background")

    async def restart(self, n):
        i = self.nodes.index(n)
        reference = self.plan[i]
        # При возврате центра звезды в качестве точки входа служит n01.
        seed = self.nodes[1 if reference is None else reference]
        await n.start()
        await n.ask("join", seed.port)
        await n.ask("start_background")
        return dict(seed=seed.node_id, pid=n.worker_pid, launcher_pid=n.proc.pid,
                    joined_ns=time.perf_counter_ns())

    async def stop(self):
        await asyncio.gather(*(n.stop() for n in self.nodes))

    def export(self):
        return dict(nodes=[dict(id=n.node_id, name=n.name, port=n.port,
                                starts=n.starts, seed=self.plan[i])
                           for i, n in enumerate(self.nodes)],
                    lookups=[row for n in self.nodes for row in n.logs("lookups.jsonl")],
                    tunnel_events=sorted((e for n in self.nodes for e in n.logs("tunnels.jsonl")),
                                         key=lambda e: e["time_ns"]))
