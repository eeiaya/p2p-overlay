"""Межузловой TCP с обязательной взаимной аутентификацией TLS 1.3."""
from __future__ import annotations

import asyncio
import logging
import time

from ..config import Config
from ..protocol.messages import Flags, MsgType
from ..security.replay import RecentRequests
from ..security.tls import Session, TLSContexts
from .connection import Connection, Handler
from .framing import Frame

log = logging.getLogger("overlay.endpoint")


async def echo_handler(conn: Connection, frame: Frame) -> Frame | None:
    if frame.type == MsgType.PING:
        return Frame(type=MsgType.PONG, payload=frame.payload,
                     request_id=frame.request_id, flags=Flags.RESPONSE,
                     version=conn._cfg.version)
    return Frame(type=MsgType.ERROR, payload=b"not implemented",
                 request_id=frame.request_id,
                 flags=Flags.RESPONSE | Flags.ERROR, version=conn._cfg.version)


class Endpoint:
    def __init__(self, cfg: Config, handler: Handler | None = None,
                 name: str | None = None) -> None:
        self.cfg = cfg
        self.name = name or cfg.name
        self.tls = TLSContexts(cfg)
        self._handler = handler or echo_handler
        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int | None = None
        self._conns: set[Connection] = set()
        self._recent = RecentRequests()
        self._stopping = False

    @property
    def port(self) -> int:
        assert self._bound_port is not None, "endpoint is not started"
        return self._bound_port

    async def start(self) -> None:
        self._stopping = False
        self._server = await asyncio.start_server(
            self._on_accept, self.cfg.host, self.cfg.port, ssl=self.tls.server,
            ssl_handshake_timeout=self.cfg.connect_timeout, ssl_shutdown_timeout=1.0)
        # После server.close() список sockets пуст, но уже принятый PING
        # ещё может формировать ответ с фактическим портом узла.
        self._bound_port = self._server.sockets[0].getsockname()[1]
        log.info("[%s] listening on %s:%d (mTLS 1.3)", self.name, self.cfg.host, self.port)

    async def stop(self) -> None:
        self._stopping = True
        if self._server:
            self._server.close()
        await asyncio.gather(*(conn.close("node stopped") for conn in list(self._conns)))
        self._conns.clear()
        if self._server:
            try:
                await asyncio.wait_for(self._server.wait_closed(), 2.0)
            except asyncio.TimeoutError:
                log.warning("[%s] server did not close within 2 s", self.name)

    def _activate(self, reader, writer, session: Session) -> Connection:
        if self._stopping:
            raise ConnectionError("endpoint stopped")
        conn = Connection(reader, writer, self.cfg, self._handler,
                          session=session, requests=self._recent)
        self._conns = {c for c in self._conns if not c.closed}
        self._conns.add(conn)
        log.info("[%s] %s %s authenticated peer=%s", self.name, session.version,
                 session.cipher, session.peer.node_id.hex()[:16])
        conn.start()
        return conn

    async def _on_accept(self, reader, writer) -> None:
        try:
            async with asyncio.timeout(self.cfg.connect_timeout):
                session = await self.tls.establish(reader, writer, server=True)
            conn = self._activate(reader, writer, session)
        except (OSError, ValueError) as exc:
            log.warning("[%s] session refused: %s", self.name, exc)
            writer.close()
            return
        try:
            await conn.wait_closed()
        finally:
            self._conns.discard(conn)

    async def connect(self, host: str, port: int, *, expected_id: bytes | None = None,
                      expected_key: bytes | None = None) -> Connection:
        async with asyncio.timeout(self.cfg.connect_timeout):
            reader, writer = await asyncio.open_connection(
                host, port, ssl=self.tls.client, server_hostname=host,
                ssl_handshake_timeout=self.cfg.connect_timeout, ssl_shutdown_timeout=1.0)
            try:
                session = await self.tls.establish(
                    reader, writer, server=False, expected_id=expected_id,
                    expected_key=expected_key, port=port)
                return self._activate(reader, writer, session)
            except BaseException:
                writer.close()
                raise

    async def ping(self, conn: Connection, payload: bytes = b"ping") -> float:
        """Echo-PING (этап 1). Возвращает RTT в секундах."""
        t0 = time.perf_counter()
        resp = await conn.request(MsgType.PING, payload)
        if resp.type != MsgType.PONG or resp.payload != payload:
            raise RuntimeError("bad PONG")
        return time.perf_counter() - t0
