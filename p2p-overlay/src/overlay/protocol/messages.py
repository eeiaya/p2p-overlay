"""Типы сообщений и флаги протокола (ТЗ, раздел 8)."""
from __future__ import annotations

from enum import IntEnum, IntFlag


class MsgType(IntEnum):
    PING = 1
    PONG = 2
    FIND_NODE_REQUEST = 3
    FIND_NODE_RESPONSE = 4
    STORE_REQUEST = 5
    STORE_RESPONSE = 6
    FIND_VALUE_REQUEST = 7
    FIND_VALUE_RESPONSE = 8
    TUNNEL_BUILD = 9
    TUNNEL_BUILD_OK = 10
    TUNNEL_BUILD_FAIL = 11
    TUNNEL_DATA = 12
    TUNNEL_ACK = 13
    TUNNEL_CLOSE = 14
    APP_MESSAGE = 15
    APP_ACK = 16
    ERROR = 17


class Flags(IntFlag):
    NONE = 0
    RESPONSE = 0x0001   # кадр является ответом на запрос с тем же request_id
    ERROR = 0x0002      # ответ содержит ошибку
    FRAGMENT = 0x0004   # кадр — часть фрагментированного сообщения


KNOWN_TYPES = frozenset(int(t) for t in MsgType)
