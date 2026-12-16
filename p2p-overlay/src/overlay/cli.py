"""Запуск узла.

    python -m overlay.cli --config config/node1.toml
    python -m overlay.cli --config config/node2.toml --bootstrap 127.0.0.1:9001
    python -m overlay.cli --config config/node2.toml --ping 127.0.0.1:9001 --count 5
    python -m overlay.cli --config config/node2.toml --bootstrap H:P --lookup <NodeID hex>
    python -m overlay.cli --config config/node2.toml --bootstrap H:P --publish --alias alice
    python -m overlay.cli --config config/node3.toml --bootstrap H:P --find-record <NodeID hex>
    python -m overlay.cli --config config/node3.toml --bootstrap H:P --find-alias alice
"""
from __future__ import annotations

import argparse
import asyncio
import dataclasses
import json
import logging
import sys
from pathlib import Path

from .config import load_config, parse_addr
from .app.console import console
from .app.messages import History
from .tunnel.route import TunnelError
from .dht.ids import check_bits
from .node import BootstrapError, Node
from .security.tls import AuthenticationError

log = logging.getLogger("overlay.cli")


async def amain(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if getattr(args, "history", False):
        print(json.dumps(History(Path(cfg.state_dir)).read(), indent=2, ensure_ascii=False))
        return 0
    if args.bootstrap:
        cfg = dataclasses.replace(
            cfg, seeds=tuple(parse_addr(a) for a in args.bootstrap))
    if args.publish or args.alias:
        cfg = dataclasses.replace(cfg, publish_self=True,
                                  alias=args.alias if args.alias else cfg.alias)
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
        if args.find_record or args.find_alias:
            acted = True
            if args.find_record:
                res = await node.find_node_record(bytes.fromhex(args.find_record))
            else:
                res = await node.resolve_alias(args.find_alias)
            print(json.dumps({
                "found": res.record is not None,
                "holders": [h.hex() for h in res.holders],
                "record": res.record.to_wire() if res.record else None,
                "lookup": {k: res.trace[k] for k in
                           ("lookup_id", "rpc_count", "iteration_count",
                            "timeouts", "errors")}}))
            code = code or (0 if res.record else 2)
        if getattr(args, "send_to", None):
            try:
                result = await node.send_message(args.send_to, args.message)
                print(json.dumps(result, indent=2))
                return 0
            except (TunnelError, ValueError) as exc:
                log.error("send failed: %s", exc)
                return 2
        if getattr(args, "console", False):
            if cfg.publish_self:
                await node.publish_self()
            node.start_background()
            await console(node)
            return 0
        # Очистка по TTL нужна КАЖДОМУ узлу-хранителю, а не только публикующему;
        # переопубликование внутри включается только при publish_self.
        node.start_background()
        if args.run_for is not None:
            await asyncio.sleep(args.run_for)
        elif not acted or cfg.publish_self:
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
    p.add_argument("--publish", action="store_true",
                   help="публиковать и периодически обновлять собственную запись")
    p.add_argument("--alias", metavar="NAME", help="псевдоним (включает --publish)")
    p.add_argument("--find-record", metavar="NODEID_HEX")
    p.add_argument("--find-alias", metavar="NAME")
    p.add_argument("--run-for", type=float, default=None, metavar="SECONDS")
    p.add_argument("--log-level", default="INFO")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--console", action="store_true", help="интерактивная консоль")
    mode.add_argument("--history", action="store_true", help="прочитать историю без запуска сети")
    mode.add_argument("--send-to", metavar="NODEID_OR_ALIAS")
    p.add_argument("--message", metavar="TEXT")
    args = p.parse_args()
    if (args.send_to is None) != (args.message is None):
        p.error("--send-to и --message используются вместе")
    logging.basicConfig(level=args.log_level,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        sys.exit(asyncio.run(amain(args)))
    except AuthenticationError as exc:
        log.error("TLS: %s", exc)
        sys.exit(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
