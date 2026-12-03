"""NodeID и XOR-метрика (ТЗ, разделы 9–10)."""
from __future__ import annotations

import hashlib


def check_bits(id_bits: int) -> None:
    if not (8 <= id_bits <= 256 and id_bits % 8 == 0):
        raise ValueError("id_bits must be a multiple of 8 in 8..256")


def node_id_from_public_key(canonical_public_key: bytes, id_bits: int = 256) -> bytes:
    """NodeID = SHA-256(canonical_encode(public_key)), при id_bits < 256 — префикс.

    Усечение нужно только для компактных тестов; в боевом режиме id_bits = 256.
    """
    check_bits(id_bits)
    return hashlib.sha256(canonical_public_key).digest()[: id_bits // 8]


def xor_distance(a: bytes, b: bytes) -> int:
    if len(a) != len(b):
        raise ValueError("ids must have equal length")
    return int.from_bytes(a, "big") ^ int.from_bytes(b, "big")


def bucket_index(local_id: bytes, other_id: bytes) -> int:
    """Индекс bucket = позиция старшего отличающегося бита (0 — ближайший)."""
    d = xor_distance(local_id, other_id)
    if d == 0:
        raise ValueError("the local node has no bucket")
    return d.bit_length() - 1


def sort_by_distance(ids, target: bytes) -> list[bytes]:
    return sorted(ids, key=lambda x: xor_distance(x, target))


def dht_key_for_node(node_id: bytes, id_bits: int = 256) -> bytes:
    """Ключ адресной записи узла: SHA-256("node:" || NodeID) (ТЗ, 10.3)."""
    check_bits(id_bits)
    return hashlib.sha256(b"node:" + node_id).digest()[: id_bits // 8]


def dht_key_for_alias(normalized_alias: str, id_bits: int = 256) -> bytes:
    """Ключ псевдонима: SHA-256("alias:" || normalize(alias)) (ТЗ, 10.3)."""
    check_bits(id_bits)
    return hashlib.sha256(b"alias:" + normalized_alias.encode("utf-8")).digest()[
        : id_bits // 8]
