"""Запуск узла.

    python -m overlay.cli --config config/node1.toml
    python -m overlay.cli --config config/node2.toml --bootstrap 127.0.0.1:9001
    python -m overlay.cli --config config/node2.toml --ping 127.0.0.1:9001 --count 5
    python -m overlay.cli --config config/node2.toml --bootstrap H:P --lookup <NodeID hex>
"""
from __future__ import annotations

import argparse
import asyncio
import dataclasses
import json
import logging
import sys

from .config import load_config, parse_addr
from .dht.ids import check_bits
from .node import BootstrapError, Node

log = logging.getLogger("overlay.cli")


async def amain(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.bootstrap:
        cfg = dataclasses.replace(
            cfg, seeds=tuple(parse_addr(a) for a in args.bootstrap))
    node = Node(cfg)
    await node.start()
    code = 0
    acted = False
    try:
        if cfg.seeds:
            try:
                await node.bootstrap()
            except BootstrapError as exc:
                log.warning("[%s] bootstrap failed: %s", cfg.name, exc)
                code = 1 if (args.lookup or args.ping) else 0
        if args.ping:
            acted = True
            host, port = parse_addr(args.ping)
            for _ in range(args.count):
                res = await node.ping(host, port)
                log.info("[%s] PING %s -> PONG rtt=%.3f ms", cfg.name,
                         res.contact.short(), res.rtt * 1000)
        if args.lookup:
            acted = True
            check_bits(cfg.node_id_bits)
            target = bytes.fromhex(args.lookup)
            result = await node.lookup(target)
            print(json.dumps(result.trace))
            code = code or (0 if result.found else 2)
        if args.run_for is not None:
            await asyncio.sleep(args.run_for)
        elif not acted:
            await asyncio.Event().wait()  # работаем до Ctrl-C
    finally:
        await node.stop()
    return code


def main() -> None:
    p = argparse.ArgumentParser(prog="overlay")
    p.add_argument("--config", required=True)
    p.add_argument("--bootstrap", action="append", metavar="HOST:PORT",
                   help="адрес seed-узла (можно несколько раз)")
    p.add_argument("--ping", metavar="HOST:PORT")
    p.add_argument("--count", type=int, default=3)
    p.add_argument("--lookup", metavar="NODEID_HEX")
    p.add_argument("--run-for", type=float, default=None, metavar="SECONDS")
    p.add_argument("--log-level", default="INFO")
    args = p.parse_args()
    logging.basicConfig(level=args.log_level,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        sys.exit(asyncio.run(amain(args)))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
