"""Узел этапа 2: идентичность, таблица маршрутизации, PING/FIND_NODE, lookup, bootstrap."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import replace
from pathlib import Path
from typing import NamedTuple

from .config import Config
from .dht.contact import Contact
from .dht.ids import bucket_index
from .dht.lookup import LookupResult, QueryResponse, iterative_find_node
from .dht.routing import ObserveStatus, RoutingTable
from .identity.identity import Identity
from .protocol.messages import Flags, MsgType
from .protocol.wire import (
    WireError, contact_to_wire, decode_body, encode_body, parse_contact, parse_target,
)
from .transport.connection import Connection, ConnectionClosed, RequestTimeout
from .transport.endpoint import Endpoint
from .transport.framing import Frame

log = logging.getLogger("overlay.node")


class RpcError(Exception):
    pass


class RpcTimeout(RpcError):
    pass


class BootstrapError(Exception):
    pass


class PingResult(NamedTuple):
    contact: Contact
    rtt: float


class Node:
    def __init__(self, cfg: Config, identity: Identity | None = None) -> None:
        self.cfg = cfg
        if identity is None:
            identity = Identity.load_or_create(cfg.state_dir, cfg.node_id_bits)
        elif identity.id_bits != cfg.node_id_bits:
            raise ValueError("identity id_bits differs from config")
        self.identity = identity
        self.table = RoutingTable(identity.node_id, cfg.k_bucket_size, cfg.node_id_bits)
        self._endpoint = Endpoint(cfg, self._handle, name=cfg.name)
        self._pool: dict[tuple[str, int], Connection] = {}
        self._pool_locks: dict[tuple[str, int], asyncio.Lock] = {}
        self._tasks: set[asyncio.Task] = set()
        self._evicting: set[int] = set()
        self._dump_task: asyncio.Task | None = None
        self.lookup_traces: list[dict] = []
        self.metrics = {"rpc_sent": 0, "rpc_ok": 0, "rpc_failed": 0, "rpc_received": 0}

    # --- свойства ---------------------------------------------------------
    @property
    def port(self) -> int:
        return self._endpoint.port

    @property
    def self_contact(self) -> Contact:
        return Contact(self.identity.node_id, self.identity.public_key,
                       self.cfg.advertise_host or self.cfg.host, self.port)

    @property
    def state_path(self) -> Path:
        return Path(self.cfg.state_dir)

    # --- жизненный цикл ---------------------------------------------------
    async def start(self) -> None:
        await self._endpoint.start()
        log.info("[%s] node_id=%s", self.cfg.name, self.identity.node_id.hex()[:16])
        self._schedule_dump()

    async def stop(self) -> None:
        tasks = list(self._tasks)
        if self._dump_task:
            tasks.append(self._dump_task)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        self.dump_routing_table()
        await self._endpoint.stop()
        self._pool.clear()

    async def settle(self) -> None:
        """Дождаться фоновых обновлений таблицы (нужно тестам)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    # --- обработка входящих запросов ---------------------------------------
    async def _handle(self, conn: Connection, frame: Frame) -> Frame | None:
        self.metrics["rpc_received"] += 1
        try:
            if frame.type == MsgType.PING:
                return self._on_ping(conn, frame)
            if frame.type == MsgType.FIND_NODE_REQUEST:
                return self._on_find_node(conn, frame)
        except WireError as exc:
            log.warning("[%s] bad %s from %s: %s", self.cfg.name,
                        MsgType(frame.type).name, conn.label, exc)
            return self._error(frame, f"bad request: {exc}")
        return self._error(frame, "not implemented")

    def _sender(self, conn: Connection, body: dict) -> Contact:
        c = parse_contact(body.get("sender"), self.cfg.node_id_bits)
        # Адрес берём из реального соединения; порт — заявленный порт сервера.
        return replace(c, host=conn.peer_host or c.host)

    def _on_ping(self, conn: Connection, frame: Frame) -> Frame:
        sender = self._sender(conn, decode_body(frame.payload))
        self._observe_soon(sender)
        log.info("[%s] RPC PING <- %s", self.cfg.name, sender.short())
        return self._response(frame, MsgType.PONG,
                              {"sender": contact_to_wire(self.self_contact)})

    def _on_find_node(self, conn: Connection, frame: Frame) -> Frame:
        body = decode_body(frame.payload)
        target = parse_target(body.get("target"), self.cfg.node_id_bits)
        sender = self._sender(conn, body)
        self._observe_soon(sender)
        contacts = self._contacts_for_response(target, sender.node_id)
        log.info("[%s] RPC FIND_NODE <- %s target=%s returned=%d", self.cfg.name,
                 sender.short(), target.hex()[:8], len(contacts))
        return self._response(frame, MsgType.FIND_NODE_RESPONSE, {
            "sender": contact_to_wire(self.self_contact),
            "contacts": [contact_to_wire(c) for c in contacts],
        })

    def _contacts_for_response(self, target: bytes, requester_id: bytes) -> list[Contact]:
        return self.table.closest(target, self.cfg.find_limit, exclude={requester_id})

    def _response(self, req: Frame, msg_type: MsgType, body: dict) -> Frame:
        return Frame(type=msg_type, payload=encode_body(body),
                     request_id=req.request_id, flags=Flags.RESPONSE,
                     version=self.cfg.version)

    def _error(self, req: Frame, message: str) -> Frame:
        return Frame(type=MsgType.ERROR, payload=message.encode()[:1024],
                     request_id=req.request_id,
                     flags=Flags.RESPONSE | Flags.ERROR, version=self.cfg.version)

    # --- исходящие RPC -------------------------------------------------------
    async def _connection_to(self, host: str, port: int) -> Connection:
        key = (host, port)
        lock = self._pool_locks.setdefault(key, asyncio.Lock())
        async with lock:
            conn = self._pool.get(key)
            if conn is None or conn.closed:
                conn = await self._endpoint.connect(host, port)
                self._pool[key] = conn
            return conn

    async def _rpc(self, host: str, port: int, msg_type: MsgType, body: dict,
                   expect: MsgType) -> tuple[dict, float]:
        name = msg_type.name.replace("_REQUEST", "")
        t0 = time.perf_counter()
        self.metrics["rpc_sent"] += 1
        try:
            conn = await self._connection_to(host, port)
            frame = await conn.request(msg_type, encode_body(body))
            if frame.flags & Flags.ERROR:
                raise RpcError(f"peer error: {frame.payload[:80]!r}")
            if frame.type != expect:
                raise RpcError(f"unexpected response type {frame.type}")
            resp = decode_body(frame.payload)
        except (RequestTimeout, asyncio.TimeoutError) as exc:
            self._rpc_failed(name, host, port, "timeout")
            raise RpcTimeout(f"{name} to {host}:{port} timed out") from exc
        except RpcError as exc:
            self._rpc_failed(name, host, port, "peer error")
            raise exc
        except (OSError, ConnectionClosed, WireError) as exc:
            self._rpc_failed(name, host, port, type(exc).__name__)
            raise RpcError(
                f"{name} to {host}:{port}: {type(exc).__name__}: {exc}") from exc
        rtt = time.perf_counter() - t0
        self.metrics["rpc_ok"] += 1
        log.info("[%s] RPC %s -> %s:%d ok %.2f ms", self.cfg.name, name, host, port,
                 rtt * 1000)
        return resp, rtt

    def _rpc_failed(self, name: str, host: str, port: int, why: str) -> None:
        self.metrics["rpc_failed"] += 1
        log.warning("[%s] RPC %s -> %s:%d FAILED (%s)", self.cfg.name, name, host,
                    port, why)

    def _remote_contact(self, resp: dict, host: str, port: int,
                        expected_id: bytes | None = None) -> Contact:
        try:
            c = parse_contact(resp.get("sender"), self.cfg.node_id_bits)
        except WireError as exc:
            raise RpcError(f"bad sender in response: {exc}") from exc
        if expected_id is not None and c.node_id != expected_id:
            raise RpcError("responder identity differs from expected NodeID")
        return Contact(c.node_id, c.public_key, host, port)

    # --- публичные операции ----------------------------------------------------
    async def ping(self, host: str, port: int) -> PingResult:
        body = {"sender": contact_to_wire(self.self_contact)}
        resp, rtt = await self._rpc(host, port, MsgType.PING, body, MsgType.PONG)
        contact = self._remote_contact(resp, host, port)
        await self.observe(contact)
        return PingResult(contact, rtt)

    async def find_node(self, contact: Contact, target: bytes) -> QueryResponse:
        """Один RPC FIND_NODE к конкретному контакту."""
        body = {"sender": contact_to_wire(self.self_contact), "target": target.hex()}
        resp, _ = await self._rpc(contact.host, contact.port,
                                  MsgType.FIND_NODE_REQUEST, body,
                                  MsgType.FIND_NODE_RESPONSE)
        self._remote_contact(resp, contact.host, contact.port, contact.node_id)
        contacts, invalid = self._parse_contacts(resp.get("contacts"))
        self._observe_soon(contact)
        return QueryResponse(contacts, invalid)

    def _parse_contacts(self, value) -> tuple[list[Contact], int]:
        if not isinstance(value, list):
            raise RpcError("contacts must be a list")
        limit = self.cfg.find_limit
        invalid = max(0, len(value) - limit)
        out: list[Contact] = []
        seen: set[bytes] = set()
        for item in value[:limit]:
            try:
                c = parse_contact(item, self.cfg.node_id_bits)
            except WireError:
                invalid += 1
                continue
            if c.node_id in seen:
                invalid += 1
                continue
            seen.add(c.node_id)
            out.append(c)
        return out, invalid

    async def lookup(self, target: bytes) -> LookupResult:
        async def query(contact: Contact) -> QueryResponse:
            try:
                return await self.find_node(contact, target)
            except RpcTimeout as exc:
                raise asyncio.TimeoutError(str(exc)) from exc

        def on_failure(contact: Contact) -> None:
            if self.table.remove(contact.node_id):
                self._schedule_dump()

        result = await iterative_find_node(
            local_id=self.identity.node_id, target=target,
            initial=self.table.closest(target, self.cfg.k_bucket_size),
            query=query, k=self.cfg.k_bucket_size, alpha=self.cfg.alpha,
            max_iterations=self.cfg.lookup_max_iterations,
            rpc_timeout=self.cfg.request_timeout + 1.0, on_failure=on_failure)
        self._record_trace(result.trace)
        return result

    async def bootstrap(self, seeds: list[tuple[str, int]] | None = None) -> int:
        """PING известных адресов + self-lookup. Возвращает число ответивших seed."""
        seeds = list(self.cfg.seeds if seeds is None else seeds)
        if not seeds:
            raise BootstrapError("no seed addresses configured")
        reached: list[Contact] = []
        for attempt in range(self.cfg.bootstrap_retries + 1):
            for host, port in seeds:
                try:
                    reached.append((await self.ping(host, port)).contact)
                except RpcError as exc:
                    log.info("[%s] seed %s:%d unavailable: %s",
                             self.cfg.name, host, port, exc)
            if reached:
                break
            if attempt < self.cfg.bootstrap_retries:
                await asyncio.sleep(self.cfg.bootstrap_retry_delay)
        if not reached:
            raise BootstrapError("no seed reachable")
        await self.lookup(self.identity.node_id)
        await self.settle()
        log.info("[%s] bootstrap done: table=%d contacts", self.cfg.name, len(self.table))
        return len(reached)

    # --- обновление таблицы (E2-4) -----------------------------------------------
    def _observe_soon(self, contact: Contact) -> None:
        task = asyncio.create_task(self._safe_observe(contact))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _safe_observe(self, contact: Contact) -> None:
        try:
            await self.observe(contact)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            log.exception("[%s] observe failed", self.cfg.name)

    async def observe(self, contact: Contact) -> ObserveStatus:
        res = self.table.observe(contact)
        if res.status is not ObserveStatus.FULL:
            if res.status is ObserveStatus.ADDED:
                self._schedule_dump()
            return res.status
        idx = res.bucket
        if idx in self._evicting:       # проверка этого bucket уже идёт
            return res.status
        self._evicting.add(idx)
        try:
            lru = res.lru
            if await self._is_alive(lru):
                self.table.keep_lru(lru.node_id)
                log.info("[%s] bucket %d full: LRU %s alive, new %s dropped",
                         self.cfg.name, idx, lru.short(), contact.short())
            else:
                self.table.replace(lru.node_id, contact)
                log.info("[%s] bucket %d full: LRU %s dead, replaced by %s",
                         self.cfg.name, idx, lru.short(), contact.short())
                self._schedule_dump()
        finally:
            self._evicting.discard(idx)
        return res.status

    async def _is_alive(self, contact: Contact) -> bool:
        body = {"sender": contact_to_wire(self.self_contact)}
        try:
            resp, _ = await self._rpc(contact.host, contact.port, MsgType.PING,
                                      body, MsgType.PONG)
            self._remote_contact(resp, contact.host, contact.port, contact.node_id)
        except RpcError:
            return False
        return True

    # --- экспорт и трассы ------------------------------------------------------------
    def dump_routing_table(self, path: str | Path | None = None) -> None:
        if path is None and not self.cfg.dump_table:
            return
        path = Path(path) if path else self.state_path / "routing_table.json"
        data = self.table.export()
        data.update(name=self.cfg.name, generated_at=round(time.time(), 3))
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.replace(tmp, path)
        except OSError as exc:
            log.warning("[%s] cannot write routing table: %s", self.cfg.name, exc)

    def _schedule_dump(self) -> None:
        if not self.cfg.dump_table or (self._dump_task and not self._dump_task.done()):
            return
        self._dump_task = asyncio.create_task(self._dump_later())

    async def _dump_later(self) -> None:
        await asyncio.sleep(0.2)   # объединяем частые изменения в одну запись
        self.dump_routing_table()

    def _record_trace(self, trace: dict) -> None:
        self.lookup_traces.append(trace)
        del self.lookup_traces[:-1000]
        log.info("[%s] LOOKUP %s target=%s found=%s rpc=%d iter=%d timeouts=%d "
                 "errors=%d %.1f ms (%s)", self.cfg.name, trace["lookup_id"],
                 trace["target"][:8], trace["result"]["found"], trace["rpc_count"],
                 trace["iteration_count"], trace["timeouts"], trace["errors"],
                 trace["duration_ms"], trace["termination"])
        if self.cfg.trace_lookups:
            try:
                self.state_path.mkdir(parents=True, exist_ok=True)
                with open(self.state_path / "lookups.jsonl", "a", encoding="utf-8") as f:
                    f.write(json.dumps(trace) + "\n")
            except OSError as exc:
                log.warning("[%s] cannot write lookup trace: %s", self.cfg.name, exc)
