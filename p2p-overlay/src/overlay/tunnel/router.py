"""Приём BUILD, передача непрозрачных данных и закрытие локального участка."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sqlite3
import time
from dataclasses import dataclass, field
from enum import StrEnum

from ..app.messages import History, text_bytes
from ..protocol.messages import Flags, MsgType as M
from ..protocol.wire import decode_body, encode_body
from ..security.tls import TLSContexts
from ..transport.connection import Connection, ConnectionClosed, RequestTimeout
from ..transport.framing import Frame, FramingError
from .end_to_end import EndToEnd, E2E_ALPN
from .route import Plan, TunnelError, check

log = logging.getLogger("overlay.tunnel")
TUNNEL_REQUESTS = (M.TUNNEL_BUILD, M.TUNNEL_DATA, M.TUNNEL_CLOSE)
NETWORK_ERRORS = (ConnectionClosed, RequestTimeout, OSError, FramingError, ValueError)
EXPECTED = (TunnelError, sqlite3.Error) + NETWORK_ERRORS


class State(StrEnum):
    BUILDING = "BUILDING"
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    CLOSING = "CLOSING"
    DEAD = "DEAD"


@dataclass
class Segment:
    plan: Plan
    index: int
    upstream: Connection | None = None
    downstream: Connection | None = None
    inner: EndToEnd | None = None
    state: State = State.BUILDING
    proofs: list[str] = field(default_factory=list)
    started: float = field(default_factory=time.monotonic)
    build_ms: float = 0.0
    sent: int = 0

    @property
    def tid(self):
        return self.plan.tid

    @property
    def last(self) -> bool:
        return self.index == len(self.plan.route) - 1

    def info(self):
        return dict(tunnel_id=self.tid, route=self.plan.ids, state=self.state.value,
                    relay_count=len(self.plan.route) - 2, expires_ms=self.plan.expires_ms,
                    confirmed=self.plan.ids[:len(self.proofs)], build_ms=round(self.build_ms, 3),
                    tls=self.inner.tls.version() if self.inner and self.inner.ready else None)


class Router:
    def __init__(self, node):
        self.node = node
        self.cfg = node.cfg
        self.history = History(node.state_path)
        self.segments: dict[str, Segment] = {}
        self.used: dict[str, int] = {}
        self._inner_tls = None
        self.observe_tls = None  # получатель шифротекста для локального стенда
        self.stopping = False

    def _inner(self, plan, server):
        if self._inner_tls is None:
            self._inner_tls = TLSContexts(self.cfg, alpn=E2E_ALPN)
        return EndToEnd(self._inner_tls, plan, server=server)

    def event(self, s: Segment, event: str, **fields):
        row = dict(time_ns=time.time_ns(), event=event, tunnel_id=s.tid,
                   node=self.node.identity.node_id.hex(), index=s.index,
                   state=s.state.value, route=s.plan.ids, **fields)
        try:
            with (self.node.state_path / "tunnels.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, separators=(",", ":")) + "\n")
        except OSError as exc:
            log.error("cannot save tunnel event: %s", exc)

    def transition(self, s, state, **fields):
        s.state = state
        self.event(s, state.value, **fields)

    def register(self, s):
        check(not self.stopping, "node stopping")
        check(s.tid not in self.used, "tunnel_id already used")
        check(len(self.segments) < 128 and len(self.used) < 4096, "tunnel limit")
        self.used[s.tid] = s.plan.expires_ms
        self.segments[s.tid] = s
        self.transition(s, State.BUILDING)

    async def forward(self, s: Segment, kind: M, payload: bytes) -> bytes:
        next_id = s.plan.ids[s.index + 1]
        try:
            if not s.downstream or s.downstream.closed:
                raise TunnelError("next hop disconnected", next_id)
            response = await s.downstream.request(kind, payload, timeout=self.cfg.tunnel_timeout)
            if response.type in (M.ERROR, M.TUNNEL_BUILD_FAIL) or response.flags & Flags.ERROR:
                err = decode_body(response.payload)
                failed = err.get("failed")
                raise TunnelError("downstream refused request",
                                  failed if failed in s.plan.ids[s.index + 1:] else next_id)
            expected = M.TUNNEL_BUILD_OK if kind == M.TUNNEL_BUILD else M.TUNNEL_ACK
            check(response.type == expected and response.flags == Flags.RESPONSE,
                  "bad tunnel response")
            return response.payload
        except NETWORK_ERRORS as exc:
            raise TunnelError("hop exchange failed", next_id) from exc

    async def extend(self, s: Segment, proofs: list[str]):
        plan = s.plan
        chain = plan.sign(self.node.identity, proofs)
        if s.last:
            s.inner = self._inner(plan, server=True)
            s.proofs = chain
        else:
            nxt = plan.route[s.index + 1]
            try:
                s.downstream = await self.node._endpoint.connect(
                    *nxt.addr, expected_id=nxt.node_id, expected_key=nxt.public_key)
            except NETWORK_ERRORS as exc:
                raise TunnelError("next hop unavailable", nxt.node_id.hex()) from exc
            packet = encode_body({"plan": plan.wire(), "proofs": chain})
            result = decode_body(await self.forward(s, M.TUNNEL_BUILD, packet))
            check(result.get("tunnel_id") == s.tid, "wrong tunnel confirmation")
            proofs = result.get("proofs")
            plan.verify(proofs, len(plan.route))
            check(proofs[:len(chain)] == chain, "changed acknowledgement prefix")
            s.proofs = proofs
        check(plan.remaining > 0 and not self.stopping, "tunnel expired during build")

    async def accept(self, conn, payload):
        msg = decode_body(payload)
        plan = Plan.parse(msg.get("plan"), self.cfg)
        index = plan.ids.index(self.node.identity.node_id.hex())
        check(index > 0 and plan.route[index] == self.node.self_contact, "wrong route position")
        prev = plan.route[index - 1]
        conn.session.peer.check(prev.node_id, prev.public_key, prev.port)
        proofs = msg.get("proofs")
        plan.verify(proofs, index)
        s = Segment(plan, index, upstream=conn)
        self.register(s)
        try:
            await self.extend(s, proofs)
            self.transition(s, State.ACTIVE)
            return encode_body(dict(tunnel_id=s.tid, proofs=s.proofs))
        except BaseException:
            await self.retire(s, degraded=True)
            raise

    def receive(self, s, message_id: bytes, body: bytes) -> bytes:
        text = body.decode("utf-8")
        text_bytes(text, self.cfg.max_message_bytes)
        mid = message_id.hex()
        fresh = self.history.save("in", s.plan.ids[0], mid, text, s.tid, s.plan.ids, "received")
        self.event(s, "RECEIVED" if fresh else "DUPLICATE", message_id=mid)
        return hashlib.sha256(body).digest()

    async def exchange(self, s: Segment, ciphertext: bytes) -> bytes:
        check(s.plan.remaining > 0, "expired tunnel")
        prefix = bytes.fromhex(s.tid)
        data = await self.forward(s, M.TUNNEL_DATA, prefix + ciphertext)
        check(data.startswith(prefix) and len(data) > 16, "bad tunnel ACK")
        return data[16:]

    async def transfer(self, s, data):
        check(data, "empty tunnel data")
        if s.last:
            out = s.inner.respond(data, lambda mid, body: self.receive(s, mid, body))
        else:
            digest = hashlib.sha256(data).hexdigest()
            self.event(s, "FORWARD", size=len(data), tls_sha256=digest)
            if self.observe_tls:
                self.observe_tls(s, data, False)
            out = await self.exchange(s, data)
            if self.observe_tls:
                self.observe_tls(s, out, True)
            self.event(s, "HOP_ACK", size=len(out), tls_sha256=hashlib.sha256(out).hexdigest())
        check(out and len(out) + 16 <= self.cfg.max_frame_payload, "invalid tunnel data length")
        return bytes.fromhex(s.tid) + out

    async def handle(self, conn, frame) -> Frame:
        def reply(kind, payload, flags=Flags.RESPONSE):
            return Frame(kind, payload, frame.request_id, flags=flags, version=self.cfg.version)

        segment = None
        try:
            check(not frame.flags and not self.stopping, "invalid tunnel request")
            if frame.type == M.TUNNEL_BUILD:
                return reply(M.TUNNEL_BUILD_OK, await self.accept(conn, frame.payload))
            tid = frame.payload[:16].hex()
            candidate = self.segments.get(tid)
            check(candidate is not None and candidate.upstream is conn, "unknown tunnel or sender")
            segment = candidate
            check(segment.state == State.ACTIVE, "inactive tunnel")
            if frame.type == M.TUNNEL_CLOSE:
                check(len(frame.payload) == 16, "bad close")
                await self.retire(segment, notify=True)
                return reply(M.TUNNEL_ACK, frame.payload)
            check(segment.plan.remaining > 0, "expired tunnel")
            return reply(M.TUNNEL_ACK, await self.transfer(segment, frame.payload[16:]))
        except EXPECTED as exc:
            if segment:
                await self.retire(segment, degraded=True)
            kind = M.TUNNEL_BUILD_FAIL if frame.type == M.TUNNEL_BUILD else M.ERROR
            return reply(kind, encode_body({"failed": getattr(exc, "failed", ""),
                                             "reason": "tunnel request rejected"}),
                         Flags.RESPONSE | Flags.ERROR)

    async def retire(self, s: Segment, *, degraded=False, notify=False):
        if s.state in (State.CLOSING, State.DEAD):
            return
        if degraded:
            self.transition(s, State.DEGRADED)
        self.transition(s, State.CLOSING)
        self.segments.pop(s.tid, None)
        try:
            if notify and s.downstream and not s.downstream.closed:
                try:
                    async with asyncio.timeout(min(1.0, self.cfg.tunnel_timeout)):
                        await self.forward(s, M.TUNNEL_CLOSE, bytes.fromhex(s.tid))
                except EXPECTED:
                    pass
        finally:
            s.inner = None
            if s.downstream:
                await s.downstream.close("tunnel ended")
            self.transition(s, State.DEAD)
