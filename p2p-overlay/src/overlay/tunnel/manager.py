"""Один исходящий туннель, периодический сквозной PING и восстановление."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
import time
from itertools import permutations

from ..app.messages import text_bytes
from ..dht.contact import Contact
from ..dht.record import RecordError, normalize_alias, parse_address
from ..protocol.messages import MsgType as M
from .route import Plan, TunnelError, allowed, check
from .router import EXPECTED, Router, Segment, State

log = logging.getLogger("overlay.tunnel")


class TunnelManager(Router):
    def __init__(self, node):
        super().__init__(node)
        self.active: Segment | None = None
        self._lock = asyncio.Lock()
        self._monitor = None
        self._due = 0.0

    def start(self):
        self.stopping = False
        self._monitor = asyncio.create_task(self._watch(), name=f"tunnels:{self.cfg.name}")

    async def stop(self):
        self.stopping = True
        if self._monitor:
            self._monitor.cancel()
            await asyncio.gather(self._monitor, return_exceptions=True)
            self._monitor = None
        self.active = None
        await asyncio.gather(*(self.retire(s) for s in list(self.segments.values())))

    async def _resolve(self, target: str | bytes) -> Contact:
        """Разрешаем адрес через подписанные записи DHT этапа 3."""
        try:
            if isinstance(target, str) and len(target) == self.cfg.node_id_bits // 4:
                target = bytes.fromhex(target)
            if isinstance(target, bytes):
                check(len(target) * 8 == self.cfg.node_id_bits, "invalid NodeID")
                record = (await self.node.find_node_record(target)).record
            else:
                alias = normalize_alias(target)
                record = (await self.node.resolve_alias(alias)).record
                check(record is None or record.alias == alias, "wrong alias")
            check(record is not None, "signed destination record not found")
            check(record.node_id != self.node.identity.node_id, "cannot tunnel to self")
            return Contact(record.node_id, record.public_key, *parse_address(record.addresses[0]))
        except (RecordError, ValueError) as exc:
            raise TunnelError("invalid recipient or address") from exc

    async def _candidates(self, destination: Contact, banned: set[str]):
        # Только локальная таблица и результаты поиска. Каталога узлов нет.
        exclude = banned | {self.node.identity.node_id.hex(), destination.node_id.hex()}
        candidates = {}

        def add(contacts):
            for contact in contacts:
                if contact.node_id.hex() not in exclude and allowed(contact.host, self.cfg):
                    candidates[contact.node_id] = contact

        add(self.node.table.all_contacts())
        if len(candidates) < self.cfg.relay_count + 1:
            for target in (destination.node_id, self.node.identity.node_id):
                add((await self.node.lookup(target)).closest)
                add(self.node.table.all_contacts())
                if len(candidates) >= self.cfg.relay_count + 1:
                    break
        return sorted(candidates.values(), key=lambda c: c.node_id)

    async def _build(self, destination, banned=None, avoid=()):
        """Строим цепочку с нуля, без прямого запасного пути."""
        banned = set(banned or ())
        tried = {tuple(avoid)}
        self.active = None
        last_error = "not enough distinct relays"
        for _ in range(self.cfg.tunnel_attempts):
            candidates = await self._candidates(destination, banned)
            count = self.cfg.relay_count
            if len(candidates) < count:
                break
            # Ленивый перебор. Число проверенных вариантов ограничено числом попыток.
            for relays in permutations(candidates, count):
                ids = tuple(c.node_id.hex() for c in relays)
                if ids not in tried:
                    tried.add(ids)
                    break
            else:
                break
            plan = Plan.create((self.node.self_contact, *relays, destination), self.cfg)
            s = Segment(plan, 0)
            self.register(s)
            try:
                await self.extend(s, [])
                s.inner = self._inner(plan, server=False)
                await s.inner.open(lambda data: self.exchange(s, data))
                check(plan.remaining > 0 and not self.stopping, "expired during TLS handshake")
                s.build_ms = (time.monotonic() - s.started) * 1000
                self.transition(s, State.ACTIVE, build_ms=round(s.build_ms, 3),
                                confirmed=s.plan.ids, tls=s.inner.tls.version())
                self.active = s
                self._due = time.monotonic() + self.cfg.heartbeat_interval
                return s
            except EXPECTED as exc:
                last_error = str(exc)
                failed = getattr(exc, "failed", "")
                if failed in plan.ids[1:-1]:
                    banned.add(failed)
                await self.retire(s, degraded=True, notify=True)
            except asyncio.CancelledError:
                await self.retire(s, degraded=True)
                raise
        raise TunnelError(f"tunnel unavailable: {last_error}")

    async def _ensure(self, destination):
        current = self.active
        if current:
            if (current.plan.remaining > 0 and current.state == State.ACTIVE
                    and current.plan.route[-1] == destination):
                return current
            self.active = None
            await self.retire(current, notify=True)
        return await self._build(destination)

    async def build(self, target):
        async with self._lock:
            return (await self._ensure(await self._resolve(target))).info()

    async def close(self, tid):
        async with self._lock:
            check(self.active and self.active.tid == tid, "no such active tunnel")
            segment, self.active = self.active, None
            await self.retire(segment, notify=True)

    async def _replace(self, s, failure):
        start = time.monotonic()
        self.active = None
        failed = getattr(failure, "failed", "")
        self.event(s, "FAILURE", failed=failed, cause=type(failure).__name__)
        await self.retire(s, degraded=True, notify=True)
        banned = {failed} if failed in s.plan.ids[1:-1] else set()
        fresh = await self._build(s.plan.route[-1], banned, s.plan.ids[1:-1])
        self.event(fresh, "REBUILT", previous=s.tid,
                   rebuild_ms=round((time.monotonic() - start) * 1000, 3))
        return fresh

    async def send(self, target, text: str, *, tunnel_id=None):
        limit = min(self.cfg.max_message_bytes, self.cfg.max_frame_payload - 512)
        data = text_bytes(text, limit)
        mid = secrets.token_bytes(16)
        async with self._lock:
            started = time.monotonic()
            s = None
            recipient = str(target) if not isinstance(target, bytes) else target.hex()
            attempts = 0
            try:
                if tunnel_id is not None:
                    check(self.active and self.active.tid == tunnel_id
                          and self.active.plan.remaining > 0, "inactive tunnel")
                    s = self.active
                    recipient = s.plan.ids[-1]
                else:
                    dest = await self._resolve(target)
                    recipient = dest.node_id.hex()
                    s = await self._ensure(dest)
                for attempts in range(1, 3):
                    try:
                        sent_at = time.monotonic()
                        ack = await s.inner.request(lambda buf: self.exchange(s, buf),
                                                    M.APP_MESSAGE, M.APP_ACK, mid, data)
                        check(ack == hashlib.sha256(data).digest(), "invalid delivery digest")
                        delay = (time.monotonic() - sent_at) * 1000
                        first = s.sent == 0
                        s.sent += 1
                        self._due = time.monotonic() + self.cfg.heartbeat_interval
                        break
                    except EXPECTED as exc:
                        if attempts == 2:
                            self.active = None
                            await self.retire(s, degraded=True, notify=True)
                            raise TunnelError("delivery unconfirmed") from exc
                        s = await self._replace(s, exc)
            except asyncio.CancelledError:
                # После отмены ответ мог остаться в потоке. Сеанс больше не используем.
                if s and self.active is s:
                    self.active = None
                    await self.retire(s, degraded=True)
                raise
            except EXPECTED as exc:
                self.history.save("out", recipient, mid.hex(), text, s.tid if s else "",
                                  s.plan.ids if s else [], "unconfirmed" if attempts else "failed")
                if isinstance(exc, TunnelError):
                    raise
                raise TunnelError("send failed") from exc
            self.history.save("out", recipient, mid.hex(), text, s.tid, s.plan.ids, "delivered")
            self.event(s, "DELIVERED", message_id=mid.hex(), attempts=attempts)
            return dict(**s.info(), message_id=mid.hex(), ack="APP_ACK", attempts=attempts,
                        first_message=first, delivery_ms=round(delay, 3),
                        total_ms=round((time.monotonic() - started) * 1000, 3))

    async def _probe(self):
        async with self._lock:
            s = self.active
            if s is None:
                return
            if s.plan.remaining <= 0:
                self.active = None
                await self.retire(s, notify=True)
            elif time.monotonic() >= self._due:
                try:
                    reply = await s.inner.request(lambda buf: self.exchange(s, buf),
                                                  M.PING, M.PONG, secrets.token_bytes(16))
                    check(reply == b"", "invalid heartbeat")
                    self._due = time.monotonic() + self.cfg.heartbeat_interval
                    self.event(s, "PONG")
                except EXPECTED as exc:
                    await self._replace(s, exc)

    async def _watch(self):
        while True:
            await asyncio.sleep(min(0.5, self.cfg.heartbeat_interval, self.cfg.tunnel_ttl / 2))
            now = time.time() * 1000
            self.used = {tid: end for tid, end in self.used.items() if end > now}
            for s in list(self.segments.values()):
                if s.index and s.state == State.ACTIVE:
                    if s.plan.remaining <= 0 or s.upstream.closed:
                        await self.retire(s)
            if self.active and not self._lock.locked():
                try:
                    await self._probe()
                except EXPECTED as exc:
                    log.warning("tunnel monitor: %s", exc)
