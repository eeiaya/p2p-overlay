"""Таблица маршрутизации Kademlia: k-bucket с LRU-порядком (E2-3, E2-4).

Порядок контактов в bucket: первый — наименее недавно наблюдавшийся (LRU),
последний — наиболее недавний. Таблица — чистая синхронная структура без
сети: проверку LRU-контакта (PING) выполняет Node, а таблица лишь сообщает,
кого проверять (ObserveStatus.FULL).
"""
from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum

from .contact import Contact
from .ids import bucket_index, check_bits, xor_distance


class ObserveStatus(Enum):
    ADDED = "added"
    UPDATED = "updated"
    SELF = "self"
    FULL = "full"       # bucket полон: нужно проверить lru


@dataclass
class ObserveResult:
    status: ObserveStatus
    lru: Contact | None = None
    bucket: int | None = None


@dataclass
class _Entry:
    contact: Contact
    last_seen: float


class KBucket:
    def __init__(self, capacity: int) -> None:
        self.capacity = capacity
        self._entries: "OrderedDict[bytes, _Entry]" = OrderedDict()

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, node_id: bytes) -> bool:
        return node_id in self._entries

    @property
    def full(self) -> bool:
        return len(self._entries) >= self.capacity

    def contacts(self) -> list[Contact]:
        """От наименее недавнего к наиболее недавнему."""
        return [e.contact for e in self._entries.values()]

    def lru(self) -> Contact:
        return next(iter(self._entries.values())).contact

    def touch(self, contact: Contact, now: float) -> bool:
        if contact.node_id not in self._entries:
            return False
        self._entries[contact.node_id] = _Entry(contact, now)  # адрес мог измениться
        self._entries.move_to_end(contact.node_id)
        return True

    def add(self, contact: Contact, now: float) -> None:
        if self.full:
            raise ValueError("bucket is full")
        self._entries[contact.node_id] = _Entry(contact, now)

    def remove(self, node_id: bytes) -> bool:
        return self._entries.pop(node_id, None) is not None

    def export(self) -> list[dict]:
        return [
            {"id": e.contact.node_id.hex(), "host": e.contact.host,
             "port": e.contact.port, "last_seen": round(e.last_seen, 3)}
            for e in self._entries.values()
        ]


class RoutingTable:
    def __init__(self, local_id: bytes, k: int, id_bits: int = 256) -> None:
        check_bits(id_bits)
        if len(local_id) != id_bits // 8:
            raise ValueError("local_id length does not match id_bits")
        if k < 1:
            raise ValueError("k must be >= 1")
        self.local_id = local_id
        self.k = k
        self.id_bits = id_bits
        self._buckets: dict[int, KBucket] = {}

    # --- запись -----------------------------------------------------------
    def observe(self, contact: Contact, now: float | None = None) -> ObserveResult:
        now = time.time() if now is None else now
        if len(contact.node_id) != self.id_bits // 8:
            raise ValueError("contact id length does not match id_bits")
        if contact.node_id == self.local_id:
            return ObserveResult(ObserveStatus.SELF)
        idx = bucket_index(self.local_id, contact.node_id)
        bucket = self._buckets.setdefault(idx, KBucket(self.k))
        if bucket.touch(contact, now):
            return ObserveResult(ObserveStatus.UPDATED, bucket=idx)
        if not bucket.full:
            bucket.add(contact, now)
            return ObserveResult(ObserveStatus.ADDED, bucket=idx)
        return ObserveResult(ObserveStatus.FULL, lru=bucket.lru(), bucket=idx)

    def keep_lru(self, lru_id: bytes, now: float | None = None) -> None:
        """LRU-контакт ответил на PING: остаётся, становится самым свежим."""
        idx = bucket_index(self.local_id, lru_id)
        bucket = self._buckets.get(idx)
        if bucket and lru_id in bucket:
            bucket.touch(bucket._entries[lru_id].contact,
                         time.time() if now is None else now)

    def replace(self, lru_id: bytes, new: Contact, now: float | None = None) -> bool:
        """LRU-контакт недоступен: удаляем его и добавляем новый."""
        idx = bucket_index(self.local_id, lru_id)
        bucket = self._buckets.get(idx)
        if bucket is not None:
            bucket.remove(lru_id)
        result = self.observe(new, now)
        return result.status in (ObserveStatus.ADDED, ObserveStatus.UPDATED)

    def remove(self, node_id: bytes) -> bool:
        if node_id == self.local_id:
            return False
        bucket = self._buckets.get(bucket_index(self.local_id, node_id))
        return bool(bucket and bucket.remove(node_id))

    # --- чтение -----------------------------------------------------------
    def get(self, node_id: bytes) -> Contact | None:
        if node_id == self.local_id:
            return None
        bucket = self._buckets.get(bucket_index(self.local_id, node_id))
        if bucket is None:
            return None
        for c in bucket.contacts():
            if c.node_id == node_id:
                return c
        return None

    def __contains__(self, node_id: bytes) -> bool:
        return self.get(node_id) is not None

    def __len__(self) -> int:
        return sum(len(b) for b in self._buckets.values())

    def all_contacts(self) -> list[Contact]:
        return [c for b in self._buckets.values() for c in b.contacts()]

    def closest(self, target: bytes, count: int, exclude=()) -> list[Contact]:
        skip = set(exclude)
        found = [c for c in self.all_contacts() if c.node_id not in skip]
        found.sort(key=lambda c: xor_distance(c.node_id, target))
        return found[:count]

    def bucket_sizes(self) -> dict[int, int]:
        return {i: len(b) for i, b in sorted(self._buckets.items()) if len(b)}

    def export(self) -> dict:
        return {
            "node_id": self.local_id.hex(),
            "id_bits": self.id_bits,
            "k": self.k,
            "total": len(self),
            "buckets": [
                {"index": i, "capacity": b.capacity, "size": len(b),
                 "contacts": b.export()}
                for i, b in sorted(self._buckets.items()) if len(b)
            ],
        }
