"""Кадрирование поверх TCP (ТЗ, раздел 8; чек-лист E1-4, E1-5, E1-6).

Формат кадра (сетевой порядок байтов, big-endian), заголовок 24 байта:

    version(1) | type(1) | flags(2) | request_id(16) | payload_length(4) | payload

TCP — поток байтов без границ сообщений, поэтому декодер накапливает входные
данные и выдаёт кадры только тогда, когда они пришли целиком.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

HEADER_FORMAT = "!BBH16sI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 24
REQUEST_ID_SIZE = 16
assert HEADER_SIZE == 24


class FramingError(Exception):
    """Базовая ошибка кадрирования: поток после неё считается неисправным."""


class ReplayError(FramingError):
    """Нарушена привязка кадра к сеансу или порядок передачи."""


class UnsupportedVersion(FramingError):
    pass


class FrameTooLarge(FramingError):
    pass


class TruncatedFrame(FramingError):
    """Соединение закрыто внутри кадра."""


def new_request_id() -> bytes:
    return os.urandom(REQUEST_ID_SIZE)


@dataclass(frozen=True)
class Frame:
    type: int
    payload: bytes = b""
    request_id: bytes = field(default_factory=new_request_id)
    flags: int = 0
    version: int = 1

    def __post_init__(self) -> None:
        if len(self.request_id) != REQUEST_ID_SIZE:
            raise ValueError("request_id must be exactly 16 bytes")
        if not 0 <= self.type <= 255:
            raise ValueError("type must fit into 1 byte")
        if not 0 <= self.flags <= 0xFFFF:
            raise ValueError("flags must fit into 2 bytes")


def encode_frame(frame: Frame, max_payload: int = 65_536) -> bytes:
    if len(frame.payload) > max_payload:
        raise FrameTooLarge(
            f"payload {len(frame.payload)} exceeds limit {max_payload}"
        )
    header = struct.pack(
        HEADER_FORMAT,
        frame.version,
        frame.type,
        frame.flags,
        frame.request_id,
        len(frame.payload),
    )
    return header + frame.payload


class FrameDecoder:
    """Потоковый декодер: feed() принимает произвольные куски байтов.

    Обрабатывает частичный заголовок, частичный payload, несколько кадров
    в одном куске. Длина payload проверяется сразу после разбора заголовка,
    то есть ДО ожидания и накопления payload; под заявленную длину буфер
    заранее не выделяется.

    Неизвестный `type` не является ошибкой кадрирования: границы кадра
    известны, поэтому кадр возвращается как есть, а решение принимает
    верхний уровень (ответить ERROR и продолжить работу).
    """

    def __init__(self, max_payload: int = 65_536, version: int = 1, *,
                 session_id: bytes | None = None) -> None:
        self._session_id = session_id
        self._next_seq = 0
        self._max_payload = max_payload
        self._version = version
        self._buf = bytearray()
        self._header: tuple[int, int, int, bytes, int] | None = None

    @property
    def buffered(self) -> int:
        return len(self._buf)

    @property
    def has_partial(self) -> bool:
        """True, если уже получена часть кадра, но не весь."""
        return self._header is not None or len(self._buf) > 0

    def feed(self, data: bytes) -> list[Frame]:
        self._buf.extend(data)
        frames: list[Frame] = []
        while True:
            if self._header is None:
                # В защищённом потоке перед обычным кадром идёт префикс сеанса.
                offset = 0
                if self._session_id is not None:
                    offset = len(self._session_id) + 8
                    if len(self._buf) < offset:
                        break
                    if self._buf[:offset - 8] != self._session_id:
                        raise ReplayError("wrong session_id")
                    if struct.unpack_from("!Q", self._buf, offset - 8)[0] != self._next_seq:
                        raise ReplayError("unexpected sequence number")
                if len(self._buf) < offset + HEADER_SIZE:
                    break
                version, ftype, flags, rid, length = struct.unpack_from(
                    HEADER_FORMAT, self._buf, offset)
                self._next_seq += 1
                # Проверки выполняются до того, как мы начнём ждать payload.
                if version != self._version:
                    raise UnsupportedVersion(f"unsupported version {version}")
                if length > self._max_payload:
                    raise FrameTooLarge(
                        f"declared payload {length} exceeds limit {self._max_payload}"
                    )
                del self._buf[:offset + HEADER_SIZE]
                self._header = (version, ftype, flags, rid, length)
            version, ftype, flags, rid, length = self._header
            if len(self._buf) < length:
                break
            payload = bytes(self._buf[:length])
            del self._buf[:length]
            self._header = None
            frames.append(
                Frame(type=ftype, payload=payload, request_id=rid,
                      flags=flags, version=version)
            )
        return frames

    def finish(self) -> None:
        """Вызывается при EOF: незавершённый кадр — это ошибка."""
        if self.has_partial:
            raise TruncatedFrame("connection closed inside a frame")
