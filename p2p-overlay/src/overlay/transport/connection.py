"""Асинхронное TCP-соединение с кадрированием и корреляцией запрос/ответ.

Чек-лист: E1-3 (TCP-взаимодействие), E1-6 (корреляция по request_id),
E1-7 (ошибка в одном соединении/кадре не роняет узел).
"""
from __future__ import annotations

import asyncio
import logging
import ssl
import struct
from typing import Awaitable, Callable, Optional

from ..config import Config
from ..protocol.messages import KNOWN_TYPES, Flags, MsgType
from ..security.replay import RecentRequests
from ..security.tls import Session
from .framing import (
    Frame,
    FrameDecoder,
    FramingError,
    encode_frame,
    new_request_id,
)

log = logging.getLogger("overlay.conn")

Handler = Callable[["Connection", Frame], Awaitable[Optional[Frame]]]


class RequestTimeout(Exception):
    pass


class ConnectionClosed(Exception):
    pass


class Connection:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        cfg: Config,
        handler: Handler | None = None,
        label: str = "",
        *,
        session: Session,
        requests: RecentRequests,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._cfg = cfg
        self._handler = handler
        peer = writer.get_extra_info("peername")
        self.peer_host: str | None = peer[0] if peer else None
        self.label = label or str(peer)
        self.session = session
        self._recent = requests
        self._send_seq = 0
        self._decoder = FrameDecoder(cfg.max_frame_payload, cfg.version,
                                     session_id=session.session_id)
        self._pending: dict[bytes, asyncio.Future[Frame]] = {}
        self._write_lock = asyncio.Lock()
        self._task: asyncio.Task | None = None
        self._closed = asyncio.Event()
        self.close_reason: str | None = None
        self.tls_failed = False

    # --- жизненный цикл ---------------------------------------------------
    def start(self) -> None:
        self._task = asyncio.create_task(self._read_loop(), name=f"read:{self.label}")

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    async def wait_closed(self) -> None:
        await self._closed.wait()

    async def close(self, reason: str = "local close") -> None:
        self._shutdown(reason)
        try:
            await self._writer.wait_closed()
        except (ConnectionError, OSError):
            pass
        if self._task and self._task is not asyncio.current_task():
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    def _shutdown(self, reason: str) -> None:
        if self._closed.is_set():
            return
        self.close_reason = reason
        self._closed.set()
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionClosed(reason))
        self._pending.clear()
        try:
            self._writer.close()
        except Exception:  # noqa: BLE001
            pass
        log.info("[%s] closed: %s", self.label, reason)

    # --- отправка ---------------------------------------------------------
    async def send(self, frame: Frame) -> None:
        if self.closed:
            raise ConnectionClosed(self.close_reason or "closed")
        data = encode_frame(frame, self._cfg.max_frame_payload)
        async with self._write_lock:
            if self.closed or self._send_seq >= 1 << 64:
                self._shutdown("closed or sequence exhausted")
                raise ConnectionClosed(self.close_reason)
            prefix = self.session.session_id + struct.pack("!Q", self._send_seq)
            self._writer.write(prefix + data)
            self._send_seq += 1
            await self._writer.drain()

    async def request(
        self, msg_type: int, payload: bytes = b"", timeout: float | None = None,
        *, request_id: bytes | None = None,
    ) -> Frame:
        """Отправить запрос и дождаться ответа с тем же request_id."""
        frame = Frame(type=msg_type, payload=payload, version=self._cfg.version,
                      request_id=new_request_id() if request_id is None else request_id)
        if frame.request_id in self._pending:
            raise ValueError("request_id is already in flight")
        fut: asyncio.Future[Frame] = asyncio.get_running_loop().create_future()
        self._pending[frame.request_id] = fut
        try:
            await self.send(frame)
            return await asyncio.wait_for(
                fut, timeout if timeout is not None else self._cfg.request_timeout
            )
        except asyncio.TimeoutError as exc:
            raise RequestTimeout(f"no response to {MsgType(msg_type).name}") from exc
        finally:
            self._pending.pop(frame.request_id, None)

    # --- приём ------------------------------------------------------------
    async def _read_loop(self) -> None:
        try:
            while True:
                timeout = (
                    self._cfg.frame_timeout
                    if self._decoder.has_partial
                    else (self._cfg.idle_timeout or None)
                )
                try:
                    data = await asyncio.wait_for(self._reader.read(65_536), timeout)
                except asyncio.TimeoutError:
                    kind = "frame" if self._decoder.has_partial else "idle"
                    self._shutdown(f"{kind} timeout")
                    return
                if not data:
                    try:
                        self._decoder.finish()
                    except FramingError as exc:
                        self._shutdown(f"EOF: {exc}")
                    else:
                        self._shutdown("peer closed")
                    return
                try:
                    frames = self._decoder.feed(data)
                except FramingError as exc:
                    log.warning("[%s] framing error: %s", self.label, exc)
                    await self._try_send_error(str(exc))
                    self._shutdown(f"framing error: {exc}")
                    return
                for frame in frames:
                    await self._dispatch(frame)
        except OSError as exc:
            self.tls_failed = isinstance(exc, ssl.SSLError)
            self._shutdown(f"connection error: {exc}")
        except asyncio.CancelledError:
            self._shutdown("cancelled")
            raise

    async def _dispatch(self, frame: Frame) -> None:
        # Ответ: сопоставляем только с реально ожидаемым request_id.
        if frame.flags & Flags.RESPONSE:
            fut = self._pending.get(frame.request_id)
            if fut is None or fut.done():
                log.warning(
                    "[%s] unexpected response request_id=%s dropped",
                    self.label, frame.request_id.hex()[:8],
                )
                return
            fut.set_result(frame)
            return

        # Дубликат не доходит до обработчика даже при новом номере кадра.
        if not self._recent.accept(self.session.peer.public_key, frame.request_id):
            log.warning("[%s] duplicate request rejected", self.label)
            await self._reply_error(frame, "duplicate request_id")
            return

        # Запрос с неизвестным типом: границы кадра известны, соединение живёт.
        if frame.type not in KNOWN_TYPES:
            log.warning("[%s] unknown message type %d", self.label, frame.type)
            await self._reply_error(frame, f"unknown type {frame.type}")
            return

        if self._handler is None:
            return
        try:
            reply = await self._handler(self, frame)
        except Exception as exc:  # noqa: BLE001  ошибка обработчика не роняет узел
            log.exception("[%s] handler failed", self.label)
            await self._reply_error(frame, f"handler error: {type(exc).__name__}")
            return
        if reply is not None:
            await self.send(reply)

    async def _reply_error(self, request: Frame, message: str) -> None:
        err = Frame(
            type=MsgType.ERROR,
            payload=message.encode("utf-8", "replace")[:1024],
            request_id=request.request_id,
            flags=Flags.RESPONSE | Flags.ERROR,
            version=self._cfg.version,
        )
        try:
            await self.send(err)
        except (ConnectionClosed, ConnectionError, OSError):
            pass

    async def _try_send_error(self, message: str) -> None:
        err = Frame(
            type=MsgType.ERROR,
            payload=message.encode("utf-8", "replace")[:1024],
            request_id=b"\x00" * 16,
            flags=Flags.ERROR,
            version=self._cfg.version,
        )
        try:
            await self.send(err)
        except (ConnectionClosed, ConnectionError, OSError):
            pass
