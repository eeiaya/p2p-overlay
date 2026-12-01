"""Точка подключения: TCP-сервер + исходящие соединения с подключаемым обработчиком.

Узел (overlay.node.Node) строится поверх Endpoint; сам Endpoint ничего не знает
про DHT. Обработчик по умолчанию — echo PING (используется тестами этапа 1).
"""
from __future__ import annotations

import asyncio
import logging
import time

from ..config import Config
from ..protocol.messages import Flags, MsgType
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
        self._handler = handler or echo_handler
        self._server: asyncio.AbstractServer | None = None
        self._conns: set[Connection] = set()

    @property
    def port(self) -> int:
        assert self._server is not None, "endpoint is not started"
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._on_accept, self.cfg.host, self.cfg.port)
        log.info("[%s] listening on %s:%d", self.name, self.cfg.host, self.port)

    async def stop(self) -> None:
        # Порядок важен: с Python 3.12 Server.wait_closed() ждёт закрытия ВСЕХ
        # соединений, поэтому сначала перестаём принимать новые и закрываем
        # существующие, и только потом ждём сервер (с ограничением по времени).
        if self._server:
            self._server.close()
        for conn in list(self._conns):
            await conn.close("node stopped")
        self._conns.clear()
        if self._server:
            try:
                await asyncio.wait_for(self._server.wait_closed(), 2.0)
            except asyncio.TimeoutError:
                log.warning("[%s] server did not close within 2 s", self.name)

    async def _on_accept(self, reader, writer) -> None:
        conn = Connection(reader, writer, self.cfg, self._handler)
        self._conns.add(conn)
        conn.start()
        await conn.wait_closed()
        self._conns.discard(conn)

    async def connect(self, host: str, port: int) -> Connection:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), self.cfg.connect_timeout)
        conn = Connection(reader, writer, self.cfg, self._handler,
                          label=f"{self.name}->{host}:{port}")
        self._conns = {c for c in self._conns if not c.closed}
        self._conns.add(conn)
        conn.start()
        return conn

    async def ping(self, conn: Connection, payload: bytes = b"ping") -> float:
        """Echo-PING (этап 1). Возвращает RTT в секундах."""
        t0 = time.perf_counter()
        resp = await conn.request(MsgType.PING, payload)
        if resp.type != MsgType.PONG or resp.payload != payload:
            raise RuntimeError("bad PONG")
        return time.perf_counter() - t0
