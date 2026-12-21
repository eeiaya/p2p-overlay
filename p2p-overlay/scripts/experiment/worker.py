"""Один процесс стенда. Локальные команды приходят только по stdin родителя."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from overlay.config import load_config
from overlay.node import Node
from overlay.protocol.messages import MsgType
from overlay.protocol.wire import decode_body


def emit(data):
    print(json.dumps(data, separators=(",", ":")), flush=True)


class LabNode(Node):
    # Контрольная точка только в стенде. Срабатывает при уже принятом
    # реальном RPC. Останавливает процесс родитель, без имитации ответа.
    armed = None

    async def _handle(self, conn, frame):
        if self.armed and frame.type == MsgType.FIND_NODE_REQUEST:
            sender, target = self.armed
            if (conn.session.peer.node_id.hex() == sender
                    and decode_body(frame.payload).get("target") == target):
                self.armed = None
                emit(dict(event="in_flight", at_ns=time.perf_counter_ns(), source=sender,
                          target=target, request=frame.request_id.hex()))
                await asyncio.sleep(10)
                return None
        return await super()._handle(conn, frame)

    async def command(self, op, *args):
        if op == "join":
            return await self.bootstrap([("127.0.0.1", args[0])]) if args else 0
        if op == "start_background":
            self.start_background()
            return True
        if op == "snapshot":
            await self.settle()
            return self.table.export()
        if op == "events":
            return dict(events=list(self.routing.events),
                        contacts=[c.node_id.hex() for c in self.table.all_contacts()])
        if op == "lookup":
            target = bytes.fromhex(args[0])
            absent = target not in self.table
            if args[1] and not absent:
                return None
            result = await self.lookup(target)
            return dict(lookup_id=result.trace["lookup_id"], absent=absent,
                        found=result.found, via=result.trace["found_via"])
        if op == "arm":
            self.armed = tuple(args)
            return True
        if op == "publish":
            return (await self.publish_self())[0].to_dict()
        if op == "read":
            result = await self.find_node_record(bytes.fromhex(args[0]))
            return dict(record=result.record.to_wire() if result.record else None,
                        lookup_id=result.trace["lookup_id"],
                        holders=[h.hex() for h in result.holders])
        if op == "build":
            return await self.build_tunnel(args[0])
        if op == "send":
            return await self.send_via_tunnel(*args)
        if op == "history":
            return self.message_history(1000)
        if op == "close":
            await self.close_tunnel(args[0])
            return True
        raise ValueError(f"unknown command {op}")


async def main():
    node = LabNode(load_config(sys.argv[1]))
    await node.start()
    try:
        emit(dict(pid=os.getpid(), node_id=node.identity.node_id.hex(), port=node.port))
        while True:
            line = await asyncio.to_thread(sys.stdin.readline)
            if not line:
                break
            op, *args = json.loads(line)
            if op == "quit":
                break
            if op == "crash":
                # Инъекция отказа только через stdin локального стенда.
                # Никакого штатного закрытия соединений или оповещения соседей.
                os._exit(73)
            try:
                result = await node.command(op, *args)
                emit({"result": result})
            except Exception as exc:
                emit({"error": f"{type(exc).__name__}: {exc}"})
    finally:
        await node.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    asyncio.run(main())
