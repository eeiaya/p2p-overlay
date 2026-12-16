"""Один процесс демонстрации. Вход — локальные команды, выход — JSON по строкам."""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from overlay.app.console import command, status
from overlay.config import load_config
from overlay.node import Node
from overlay.tunnel.route import TunnelError


async def serve():
    cfg = load_config(sys.argv[1])
    node = Node(cfg)

    def capture(s, data, reverse):
        # TLS виден первому ретранслятору после снятия внешнего шифрования.
        if s.index == 1:
            ports = [s.plan.route[0].port, s.plan.route[-1].port]
            row = dict(tunnel_id=s.tid, ns=time.time_ns(), ports=ports[::-1] if reverse else ports,
                       data=base64.b64encode(data).decode())
            with (node.state_path / "inner.jsonl").open("a", encoding="ascii") as f:
                f.write(json.dumps(row) + "\n")

    node.tunnels.observe_tls = capture
    await node.start()
    try:
        if cfg.seeds:
            await node.bootstrap()
        node.start_background()
        print(json.dumps(status(node)), flush=True)
        while True:
            line = await asyncio.to_thread(sys.stdin.readline)
            if not line or line.strip() == "quit":
                return
            try:
                result = await command(node, line)
            except (ValueError, TunnelError, OSError) as exc:
                result = {"error": str(exc)}
            print(json.dumps(result), flush=True)
    finally:
        await node.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    asyncio.run(serve())
