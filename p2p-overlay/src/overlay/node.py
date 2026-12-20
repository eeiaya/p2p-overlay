"""Узел Kademlia с подписанными записями и взаимной аутентификацией TLS 1.3."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, NamedTuple

from .config import Config
from .dht.contact import Contact
from .dht.ids import dht_key_for_alias, dht_key_for_node, xor_distance
from .dht.maintenance import RoutingMaintenance
from .dht.lookup import LookupResult, QueryResponse, iterative_find_node
from .dht.record import (
    KEY_MISMATCH, NodeRecord, RecordError, RecordLimits, normalize_alias,
    select_best_record, validate_record,
)
from .dht.routing import ObserveStatus, RoutingTable
from .dht.store import PutStatus, RecordStore
from .identity.identity import Identity
from .protocol.messages import Flags, MsgType
from .protocol.wire import (
    WireError, contact_to_wire, decode_body, encode_body, parse_contact, parse_target,
)
from .security.tls import AuthenticationError
from .transport.connection import Connection, ConnectionClosed, RequestTimeout
from .transport.endpoint import Endpoint
from .transport.framing import Frame
from .tunnel.manager import TunnelManager
from .tunnel.router import TUNNEL_REQUESTS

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


@dataclass
class PublishResult:
    """Итог STORE с репликацией (E3-4)."""
    key: bytes
    sequence: int
    holders: list[bytes] = field(default_factory=list)       # подтвердили
    failed: list[tuple[bytes, str]] = field(default_factory=list)
    min_acks: int = 2
    lookup_id: str = ""

    @property
    def success(self) -> bool:
        return len(self.holders) >= self.min_acks

    def to_dict(self) -> dict:
        return {"key": self.key.hex(), "sequence": self.sequence,
                "holders": [h.hex() for h in self.holders],
                "failed": [[n.hex(), why] for n, why in self.failed],
                "success": self.success, "lookup_id": self.lookup_id}


@dataclass
class FindValueResult:
    record: NodeRecord | None
    holders: list[bytes]            # узлы, вернувшие валидную запись
    trace: dict


class Node:
    def __init__(self, cfg: Config, identity: Identity | None = None,
                 clock: Callable[[], float] | None = None) -> None:
        self.cfg = cfg
        self.clock = clock or time.time      # подменяется в тестах (управляемое время)
        # До загрузки ключа проверяем комплект. Потеря ключа не создаёт новую
        # идентичность под оставшимся старым сертификатом.
        self._endpoint = Endpoint(cfg, self._handle, name=cfg.name)
        if identity is None:
            identity = Identity.load_or_create(cfg.state_dir, cfg.node_id_bits)
        elif identity.id_bits != cfg.node_id_bits:
            raise ValueError("identity id_bits differs from config")
        self.identity = identity
        self.table = RoutingTable(identity.node_id, cfg.k_bucket_size, cfg.node_id_bits)
        self._endpoint.tls.local.check(identity.node_id, identity.public_key)
        self.tunnels = TunnelManager(self)
        self._pool: dict[tuple[str, int], Connection] = {}
        self._pool_locks: dict[tuple[str, int], asyncio.Lock] = {}
        self._tasks: set[asyncio.Task] = set()
        self._evicting: set[int] = set()
        self._dump_task: asyncio.Task | None = None
        self.lookup_traces: list[dict] = []
        self.metrics = {"rpc_sent": 0, "rpc_ok": 0, "rpc_failed": 0, "rpc_received": 0,
                        "invalid_records": 0}
        self.limits = RecordLimits(cfg.max_record_size, cfg.max_addresses,
                                   cfg.record_max_lifetime, cfg.clock_skew)
        self.store = RecordStore(
            Path(cfg.state_dir) / "store.json" if cfg.persist_store else None,
            cfg.max_stored_records)
        self._last_publish: float | None = None
        self.routing = RoutingMaintenance(self)
        self._routing_task: asyncio.Task | None = None
        self._bg_task: asyncio.Task | None = None
        dropped = self.store.load(self._validate_stored, cfg.node_id_bits)
        if dropped:
            log.warning("[%s] dropped %d invalid stored records on load",
                        cfg.name, dropped)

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
        self.tunnels.start()
        log.info("[%s] node_id=%s", self.cfg.name, self.identity.node_id.hex()[:16])
        self._schedule_dump()

    async def stop(self) -> None:
        tasks = list(self._tasks)
        if self._dump_task:
            tasks.append(self._dump_task)
        if self._routing_task:
            tasks.append(self._routing_task)
        if self._bg_task:
            tasks.append(self._bg_task)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        self.dump_routing_table()
        await self.tunnels.stop()
        await self._endpoint.stop()
        self._pool.clear()

    async def settle(self) -> None:
        """Дождаться фоновых обновлений таблицы (нужно тестам)."""
        while self._tasks:
            pending = tuple(self._tasks)
            await asyncio.gather(*pending, return_exceptions=True)
            # У завершённых задач callback discard ещё может стоять в очереди.
            # Повторный gather только готовых задач не уступает цикл событий.
            self._tasks.difference_update(pending)

    # --- обработка входящих запросов ---------------------------------------
    async def _handle(self, conn: Connection, frame: Frame) -> Frame | None:
        if frame.type in TUNNEL_REQUESTS:
            return await self.tunnels.handle(conn, frame)
        if frame.type in (MsgType.APP_MESSAGE, MsgType.APP_ACK):
            return self._error(frame, "application frames require a tunnel")
        self.metrics["rpc_received"] += 1
        try:
            if frame.type == MsgType.PING:
                return self._on_ping(conn, frame)
            if frame.type == MsgType.FIND_NODE_REQUEST:
                return self._on_find_node(conn, frame)
            if frame.type == MsgType.STORE_REQUEST:
                return self._on_store(conn, frame)
            if frame.type == MsgType.FIND_VALUE_REQUEST:
                return self._on_find_value(conn, frame)
        except WireError as exc:
            log.warning("[%s] bad %s from %s: %s", self.cfg.name,
                        MsgType(frame.type).name, conn.label, exc)
            return self._error(frame, f"bad request: {exc}")
        return self._error(frame, "not implemented")

    def _sender(self, conn: Connection, body: dict) -> Contact:
        c = parse_contact(body.get("sender"), self.cfg.node_id_bits)
        try:
            conn.session.peer.check(c.node_id, c.public_key, c.port)
        except AuthenticationError as exc:
            raise WireError("sender does not match TLS peer") from exc
        # Адрес берём из реального соединения; порт — заявленный порт сервера.
        return replace(c, host=conn.peer_host or c.host)

    def _on_ping(self, conn: Connection, frame: Frame) -> Frame:
        body = decode_body(frame.payload)
        sender = self._sender(conn, body)
        # Проверка живости не должна запускать цепочку взаимных LRU-проверок.
        if body.get("probe") is not True:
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

    def _on_store(self, conn: Connection, frame: Frame) -> Frame:
        body = decode_body(frame.payload)
        key = parse_target(body.get("key"), self.cfg.node_id_bits)
        sender = self._sender(conn, body)
        self._observe_soon(sender)
        status, reason = self._accept_record(key, body.get("record"))
        log.info("[%s] RPC STORE <- %s key=%s %s%s", self.cfg.name, sender.short(),
                 key.hex()[:8], status, f" ({reason})" if reason else "")
        return self._response(frame, MsgType.STORE_RESPONSE, {
            "sender": contact_to_wire(self.self_contact),
            "status": status, "reason": reason})

    def _on_find_value(self, conn: Connection, frame: Frame) -> Frame:
        body = decode_body(frame.payload)
        key = parse_target(body.get("key"), self.cfg.node_id_bits)
        sender = self._sender(conn, body)
        self._observe_soon(sender)
        rec = self.store.get(key, self.clock())
        reply = {"sender": contact_to_wire(self.self_contact)}
        if rec is not None:
            reply["record"] = rec.to_wire()
        else:
            reply["contacts"] = [contact_to_wire(c) for c in
                                 self._contacts_for_response(key, sender.node_id)]
        log.info("[%s] RPC FIND_VALUE <- %s key=%s %s", self.cfg.name, sender.short(),
                 key.hex()[:8], "HIT" if rec is not None else "miss")
        return self._response(frame, MsgType.FIND_VALUE_RESPONSE, reply)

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
    async def _connection_to(self, host: str, port: int,
                             expected: Contact | None = None) -> Connection:
        key = (host, port)
        lock = self._pool_locks.setdefault(key, asyncio.Lock())
        async with lock:
            conn = self._pool.get(key)
            if conn is None or conn.closed:
                conn = await self._endpoint.connect(
                    host, port, expected_id=expected.node_id if expected else None,
                    expected_key=expected.public_key if expected else None)
                self._pool[key] = conn
            elif expected:
                # Один адрес может встретиться в нескольких ответах FIND_NODE.
                conn.session.peer.check(expected.node_id, expected.public_key, port)
            return conn

    async def _rpc(self, host: str, port: int, msg_type: MsgType, body: dict,
                   expect: MsgType, expected: Contact | None = None) -> tuple[dict, float]:
        name = msg_type.name.replace("_REQUEST", "")
        t0 = time.perf_counter()
        self.metrics["rpc_sent"] += 1
        try:
            conn = await self._connection_to(host, port, expected)
            frame = await conn.request(msg_type, encode_body(body))
            if frame.flags & Flags.ERROR:
                raise RpcError(f"peer error: {frame.payload[:80]!r}")
            if frame.type != expect:
                raise RpcError(f"unexpected response type {frame.type}")
            resp = decode_body(frame.payload)
            self._sender(conn, resp)  # проверяем также PONG от нового bootstrap-узла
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
                                  MsgType.FIND_NODE_RESPONSE, contact)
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
            self.routing.forget(contact, "FIND_NODE")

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
                self.routing.forget(lru, "LRU_PING")
                self.table.observe(contact)
                log.info("[%s] bucket %d full: LRU %s dead, replaced by %s",
                         self.cfg.name, idx, lru.short(), contact.short())
                self._schedule_dump()
        finally:
            self._evicting.discard(idx)
        return res.status

    async def _is_alive(self, contact: Contact) -> bool:
        body = {"sender": contact_to_wire(self.self_contact), "probe": True}
        try:
            resp, _ = await self._rpc(contact.host, contact.port, MsgType.PING,
                                      body, MsgType.PONG, contact)
            self._remote_contact(resp, contact.host, contact.port, contact.node_id)
        except RpcError:
            return False
        return True

    # --- записи: проверка, хранение, публикация (этап 3) -------------------------------
    def _check_record(self, key: bytes, rec: NodeRecord) -> None:
        """Полная проверка записи + что ключ DHT действительно принадлежит ей."""
        validate_record(rec, now=self.clock(), id_bits=self.cfg.node_id_bits,
                        limits=self.limits)
        if key not in rec.dht_keys(self.cfg.node_id_bits):
            raise RecordError(KEY_MISMATCH, "record may not be stored under this key")

    def _validate_stored(self, key: bytes, rec: NodeRecord) -> None:
        self._check_record(key, rec)

    def _accept_record(self, key: bytes, wire) -> tuple[str, str]:
        """Принять запись от сети или от самого себя -> (status, reason)."""
        try:
            rec = NodeRecord.from_wire(wire, self.cfg.node_id_bits)
            self._check_record(key, rec)
        except RecordError as exc:
            self.metrics["invalid_records"] += 1
            log.warning("[%s] record rejected: %s", self.cfg.name, exc)
            return "rejected", exc.code
        res = self.store.put(key, rec, self.clock())
        if res.status is PutStatus.STORED:
            log.info("[%s] RECORD stored key=%s owner=%s seq=%d expires_at=%d",
                     self.cfg.name, key.hex()[:8], rec.node_id.hex()[:8],
                     rec.sequence, rec.expires_at)
        elif res.status is PutStatus.REJECTED:
            log.warning("[%s] RECORD rejected key=%s owner=%s seq=%d: %s",
                        self.cfg.name, key.hex()[:8], rec.node_id.hex()[:8],
                        rec.sequence, res.reason)
        return res.status.value, res.reason

    async def store_rpc(self, contact: Contact, key: bytes,
                        record: NodeRecord) -> tuple[str, str]:
        """Один RPC STORE. Возвращает (status, reason) от хранителя."""
        body = {"sender": contact_to_wire(self.self_contact), "key": key.hex(),
                "record": record.to_wire()}
        resp, _ = await self._rpc(contact.host, contact.port, MsgType.STORE_REQUEST,
                                  body, MsgType.STORE_RESPONSE, contact)
        self._remote_contact(resp, contact.host, contact.port, contact.node_id)
        status, reason = resp.get("status"), resp.get("reason", "")
        if status not in ("stored", "duplicate", "rejected") or not isinstance(reason, str):
            raise RpcError("bad STORE response")
        self._observe_soon(contact)
        return status, reason

    async def _store_on(self, contact: Contact, key: bytes,
                        record: NodeRecord) -> tuple[bool, str, bool]:
        """-> (подтвердил, причина, узел_недоступен).

        «Недоступен» (ошибка сети) — единственный случай, когда хранителя
        заменяют следующим кандидатом. Отказ по существу (rollback,
        alias_conflict, ...) заменой не лечится: узел входит в число R ближайших
        и принял решение; обход отказа раскладывал бы конкурирующие записи
        по разным узлам.
        """
        if contact.node_id == self.identity.node_id:
            status, reason = self._accept_record(key, record.to_wire())
        else:
            try:
                status, reason = await self.store_rpc(contact, key, record)
            except RpcError as exc:
                return False, f"rpc_error: {exc}"[:120], True
        return status in ("stored", "duplicate"), reason or status, False

    async def publish(self, key: bytes, record: NodeRecord) -> PublishResult:
        """STORE на R ближайших доступных узлов; успех при >= store_min_acks."""
        self._check_record(key, record)       # заведомо плохую запись не публикуем
        R = self.cfg.replication_factor
        res = await self.lookup(key)
        pool = list(res.closest)
        if all(c.node_id != self.identity.node_id for c in pool):
            pool.append(self.self_contact)    # сам узел тоже может быть хранителем
        pool.sort(key=lambda c: xor_distance(c.node_id, key))
        out = PublishResult(key, record.sequence, min_acks=self.cfg.store_min_acks,
                            lookup_id=res.trace["lookup_id"])
        log.info("[%s] PUBLISH key=%s seq=%d candidates=%s", self.cfg.name,
                 key.hex()[:8], record.sequence, [c.short() for c in pool])
        refused = 0                            # места, занятые отказавшими хранителями
        while pool and len(out.holders) + refused < R:
            free = R - len(out.holders) - refused
            batch, pool = pool[:free], pool[free:]
            results = await asyncio.gather(
                *(self._store_on(c, key, record) for c in batch))
            for c, (ok, why, unreachable) in zip(batch, results):
                if ok:
                    out.holders.append(c.node_id)
                    log.info("[%s] PUBLISH holder %s ack (%s)", self.cfg.name,
                             c.short(), why)
                else:
                    out.failed.append((c.node_id, why))
                    if not unreachable:
                        refused += 1
                    log.warning("[%s] PUBLISH holder %s %s: %s", self.cfg.name,
                                c.short(), "unreachable" if unreachable else "refused",
                                why)
        log.info("[%s] PUBLISH key=%s seq=%d holders=%d/%d success=%s", self.cfg.name,
                 key.hex()[:8], record.sequence, len(out.holders), R, out.success)
        return out

    # --- собственная запись и её жизненный цикл (E3-7) ---------------------------------------
    def _next_sequence(self, now: int) -> int:
        path = self.state_path / "record_seq"
        try:
            last = int(path.read_text().strip())
        except (OSError, ValueError):
            last = 0
        seq = max(last + 1, now)       # от времени: не откатывается и после потери файла
        try:
            self.state_path.mkdir(parents=True, exist_ok=True)
            path.write_text(str(seq))
        except OSError as exc:
            log.warning("[%s] cannot persist record sequence: %s", self.cfg.name, exc)
        return seq

    def make_own_record(self, alias: str = "") -> NodeRecord:
        now = int(self.clock())
        return NodeRecord.create(self.identity, [f"{self.self_contact.host}:{self.port}"],
                                 self._next_sequence(now), now,
                                 self.cfg.record_ttl, alias)

    async def publish_self(self) -> list[PublishResult]:
        """Публикует новую версию своей записи (и под псевдонимом, если задан)."""
        alias = normalize_alias(self.cfg.alias) if self.cfg.alias else ""
        rec = self.make_own_record(alias)
        results = [await self.publish(dht_key_for_node(rec.node_id, self.cfg.node_id_bits),
                                      rec)]
        if alias:
            results.append(await self.publish(
                dht_key_for_alias(alias, self.cfg.node_id_bits), rec))
        self._last_publish = self.clock()
        log.info("[%s] RECORD republish seq=%d ttl=%d next_in=%.0fs success=%s",
                 self.cfg.name, rec.sequence, self.cfg.record_ttl,
                 self.cfg.republish_every, [r.success for r in results])
        return results

    async def maintenance_once(self) -> None:
        """Очистка по TTL и переопубликование (вызывается периодически)."""
        now = self.clock()
        for key, rec in self.store.purge(now):
            log.info("[%s] RECORD expired+purged key=%s owner=%s seq=%d", self.cfg.name,
                     key.hex()[:8], rec.node_id.hex()[:8], rec.sequence)
        if self.cfg.publish_self and (
                self._last_publish is None
                or now - self._last_publish >= self.cfg.republish_every):
            try:
                await self.publish_self()
            except Exception:  # noqa: BLE001  сбой публикации не должен ронять узел
                log.exception("[%s] republish failed", self.cfg.name)

    def start_background(self) -> None:
        if self._bg_task is None:
            self._bg_task = asyncio.create_task(self._maintenance_loop())
            self._routing_task = asyncio.create_task(self.routing.run(),
                                                     name=f"refresh:{self.cfg.name}")

    async def _maintenance_loop(self) -> None:
        while True:
            await self.maintenance_once()
            await asyncio.sleep(self.cfg.maintenance_interval)

    # --- поиск записей (E3-3) -------------------------------------------------------------------
    async def _find_value_rpc(self, contact: Contact, key: bytes) -> QueryResponse:
        body = {"sender": contact_to_wire(self.self_contact), "key": key.hex()}
        try:
            resp, _ = await self._rpc(contact.host, contact.port,
                                      MsgType.FIND_VALUE_REQUEST, body,
                                      MsgType.FIND_VALUE_RESPONSE, contact)
        except RpcTimeout as exc:
            raise asyncio.TimeoutError(str(exc)) from exc
        self._remote_contact(resp, contact.host, contact.port, contact.node_id)
        self._observe_soon(contact)
        if "record" in resp:
            # Чужим данным не верим: подпись, срок и ключ проверяются заново.
            try:
                rec = NodeRecord.from_wire(resp["record"], self.cfg.node_id_bits)
                self._check_record(key, rec)
            except RecordError as exc:
                self.metrics["invalid_records"] += 1
                log.warning("[%s] invalid record from %s ignored: %s", self.cfg.name,
                            contact.short(), exc)
                return QueryResponse([], invalid=1)
            return QueryResponse([], value=rec)
        contacts, invalid = self._parse_contacts(resp.get("contacts"))
        return QueryResponse(contacts, invalid)

    async def find_value(self, key: bytes) -> FindValueResult:
        """Итеративный FIND_VALUE: опрашивает ближайшие узлы и выбирает лучшую запись."""
        def on_failure(contact: Contact) -> None:
            self.routing.forget(contact, "FIND_VALUE")

        res = await iterative_find_node(
            local_id=self.identity.node_id, target=key,
            initial=self.table.closest(key, self.cfg.k_bucket_size),
            query=lambda c: self._find_value_rpc(c, key), k=self.cfg.k_bucket_size,
            alpha=self.cfg.alpha, max_iterations=self.cfg.lookup_max_iterations,
            rpc_timeout=self.cfg.request_timeout + 1.0, on_failure=on_failure,
            kind="find_value")
        records = [v for _, v in res.values]
        holders = [nid for nid, _ in res.values]
        local = self.store.get(key, self.clock())
        if local is not None:
            records.append(local)
            holders.append(self.identity.node_id)
        best = select_best_record(records)
        res.trace["value"] = {
            "found": best is not None, "holders": [h.hex() for h in holders],
            "best_sequence": best.sequence if best else None}
        self._record_trace(res.trace)
        return FindValueResult(best, holders, res.trace)

    async def find_node_record(self, node_id: bytes) -> FindValueResult:
        res = await self.find_value(dht_key_for_node(node_id, self.cfg.node_id_bits))
        if res.record is not None and res.record.node_id != node_id:
            return FindValueResult(None, [], res.trace)
        return res

    async def resolve_alias(self, alias: str) -> FindValueResult:
        return await self.find_value(
            dht_key_for_alias(normalize_alias(alias), self.cfg.node_id_bits))

    # --- туннели и сообщения (этап 5) ---
    async def build_tunnel(self, destination: bytes | str) -> dict:
        return await self.tunnels.build(destination)

    async def send_via_tunnel(self, tunnel_id: str, text: str) -> dict:
        return await self.tunnels.send(None, text, tunnel_id=tunnel_id)

    async def send_message(self, destination: bytes | str, text: str) -> dict:
        return await self.tunnels.send(destination, text)

    async def close_tunnel(self, tunnel_id: str) -> None:
        await self.tunnels.close(tunnel_id)

    def message_history(self, limit: int = 100) -> list[dict]:
        return self.tunnels.history.read(limit)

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
        found = trace.get("value", trace["result"])["found"]
        log.info("[%s] LOOKUP[%s] %s target=%s found=%s rpc=%d iter=%d timeouts=%d "
                 "errors=%d %.1f ms (%s)", self.cfg.name, trace.get("kind", "find_node"),
                 trace["lookup_id"], trace["target"][:8], found, trace["rpc_count"],
                 trace["iteration_count"], trace["timeouts"], trace["errors"],
                 trace["duration_ms"], trace["termination"])
        if self.cfg.trace_lookups:
            try:
                self.state_path.mkdir(parents=True, exist_ok=True)
                with open(self.state_path / "lookups.jsonl", "a", encoding="utf-8") as f:
                    f.write(json.dumps(trace) + "\n")
            except OSError as exc:
                log.warning("[%s] cannot write lookup trace: %s", self.cfg.name, exc)
