"""Тела сообщений и строгая валидация входных данных.

Формат сериализации пока JSON (stdlib); сравнение с MessagePack — задача E1-8.
Бинарные поля передаются в hex. Любая ошибка разбора — WireError: узел отвечает
ERROR и продолжает работу.
"""
from __future__ import annotations

import json

from ..dht.contact import Contact
from ..dht.ids import node_id_from_public_key

PUBLIC_KEY_SIZE = 32


class WireError(ValueError):
    pass


def encode_body(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def decode_body(data: bytes) -> dict:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise WireError("malformed payload") from exc
    if not isinstance(obj, dict):
        raise WireError("payload must be an object")
    return obj


def _hex_field(value, nbytes: int, name: str) -> bytes:
    if not isinstance(value, str) or len(value) != 2 * nbytes:
        raise WireError(f"{name}: expected {2 * nbytes} hex chars")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise WireError(f"{name}: not hex") from exc
    if len(raw) != nbytes:
        raise WireError(f"{name}: wrong length")
    return raw


def contact_to_wire(c: Contact) -> dict:
    return {"id": c.node_id.hex(), "pk": c.public_key.hex(),
            "host": c.host, "port": c.port}


def parse_contact(obj, id_bits: int) -> Contact:
    """Разбор контакта с обязательной перепроверкой NodeID по ключу (E2-2)."""
    if not isinstance(obj, dict):
        raise WireError("contact must be an object")
    node_id = _hex_field(obj.get("id"), id_bits // 8, "id")
    pk = _hex_field(obj.get("pk"), PUBLIC_KEY_SIZE, "pk")
    host, port = obj.get("host"), obj.get("port")
    if not isinstance(host, str) or not 0 < len(host) <= 255:
        raise WireError("host: expected non-empty string")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
        raise WireError("port: expected 1..65535")
    if node_id_from_public_key(pk, id_bits) != node_id:
        raise WireError("node_id does not match public key")
    return Contact(node_id, pk, host, port)


def parse_target(value, id_bits: int) -> bytes:
    return _hex_field(value, id_bits // 8, "target")
