"""Локальный интерфейс узла. Команды доступны только через терминал процесса."""
from __future__ import annotations

import asyncio
import dataclasses
import json
import sys

from ..tunnel.route import TunnelError


def status(node):
    active = node.tunnels.active
    return dict(name=node.cfg.name, node_id=node.identity.node_id.hex(), port=node.port,
                contacts=len(node.table), tunnel=active.info() if active else None)


async def command(node, line: str):
    verb, _, rest = line.rstrip("\r\n").partition(" ")
    if verb == "status":
        return status(node)
    if verb == "history":
        return node.message_history()
    if verb == "publish":
        entries = await node.publish_self()
        node.cfg = dataclasses.replace(node.cfg, publish_self=True)
        return [r.to_dict() for r in entries]
    if verb == "build":
        return await node.build_tunnel(rest)
    if verb == "send":
        peer, _, text = rest.partition(" ")
        return await node.send_message(peer, text)
    if verb == "say" and node.tunnels.active:
        return await node.send_via_tunnel(node.tunnels.active.tid, rest)
    if verb == "close" and node.tunnels.active:
        await node.close_tunnel(node.tunnels.active.tid)
        return status(node)
    raise ValueError("unknown command or no active tunnel")


async def console(node):
    print("send <NodeID|alias> <текст>, build <NodeID|alias>, say <текст>, "
          "history, status, publish, close, quit", flush=True)
    while True:
        line = await asyncio.to_thread(sys.stdin.readline)
        if not line or line.strip() == "quit":
            return
        try:
            result = await command(node, line)
            print(json.dumps(result, indent=2, ensure_ascii=False), flush=True)
        except (TunnelError, ValueError, OSError) as exc:
            print(f"Ошибка отправки или команды — {exc}", flush=True)
