"""Локальное хранилище DHT-записей узла (чек-лист E3-3, E3-4, E3-6, E3-7).

Хранилище не проверяет подпись и срок действия: это делает validate_record
ДО вызова put(). Здесь решается то, что зависит от уже сохранённой версии:

  * монотонность sequence_number (защита от отката);
  * конфликт владельцев при одном ключе (псевдоним уже занят);
  * лимит числа записей;
  * срок жизни (истёкшие записи не выдаются и удаляются purge()).
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable

from .record import NodeRecord, RecordError

log = logging.getLogger("overlay.store")

# Коды отказа хранилища (дополняют коды validate_record).
ROLLBACK = "rollback"             # sequence_number меньше сохранённого
STALE = "stale"                   # тот же sequence_number, но «проигравшая» версия
ALIAS_CONFLICT = "alias_conflict" # ключ занят другим владельцем
STORE_FULL = "store_full"


class PutStatus(Enum):
    STORED = "stored"
    DUPLICATE = "duplicate"
    REJECTED = "rejected"


@dataclass(frozen=True)
class PutResult:
    status: PutStatus
    reason: str = ""

    @property
    def ok(self) -> bool:
        """Подтверждение для репликации: записано или уже есть такая же."""
        return self.status is not PutStatus.REJECTED


class RecordStore:
    def __init__(self, path: Path | None = None, max_records: int = 1000) -> None:
        self.path = path
        self.max_records = max_records
        self._records: dict[bytes, NodeRecord] = {}

    # --- чтение ----------------------------------------------------------------
    def get(self, key: bytes, now: float) -> NodeRecord | None:
        rec = self._records.get(key)
        if rec is None or rec.expires_at <= now:
            return None            # истёкшая запись не выдаётся даже до purge()
        return rec

    def __len__(self) -> int:
        return len(self._records)

    def __contains__(self, key: bytes) -> bool:
        return key in self._records

    def items(self) -> list[tuple[bytes, NodeRecord]]:
        return list(self._records.items())

    # --- запись -----------------------------------------------------------------
    def put(self, key: bytes, rec: NodeRecord, now: float) -> PutResult:
        cur = self._records.get(key)
        if cur is not None and cur.expires_at <= now:
            del self._records[key]          # старая версия истекла — место свободно
            cur = None
        if cur is None:
            if len(self._records) >= self.max_records:
                return PutResult(PutStatus.REJECTED, STORE_FULL)
            self._records[key] = rec
            self._save()
            return PutResult(PutStatus.STORED)
        if cur.node_id != rec.node_id:
            return PutResult(PutStatus.REJECTED, ALIAS_CONFLICT)
        if rec == cur:
            return PutResult(PutStatus.DUPLICATE)
        if rec.order_key() > cur.order_key():
            self._records[key] = rec
            self._save()
            return PutResult(PutStatus.STORED)
        reason = ROLLBACK if rec.sequence < cur.sequence else STALE
        return PutResult(PutStatus.REJECTED, reason)

    def purge(self, now: float) -> list[tuple[bytes, NodeRecord]]:
        """Удаляет истёкшие записи и возвращает их (для журнала жизненного цикла)."""
        gone = [(k, r) for k, r in self._records.items() if r.expires_at <= now]
        for k, _ in gone:
            del self._records[k]
        if gone:
            self._save()
        return gone

    # --- хранение на диске ----------------------------------------------------------
    def _save(self) -> None:
        if self.path is None:
            return
        data = {k.hex(): r.to_wire() for k, r in self._records.items()}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("cannot persist record store: %s", exc)

    def load(self, validator: Callable[[bytes, NodeRecord], None], id_bits: int) -> int:
        """Читает файл и оставляет только записи, прошедшие validator.

        Файл на диске не считается доверенным: подпись, срок и соответствие
        ключа проверяются заново. Возвращает число отброшенных записей.
        """
        if self.path is None or not self.path.exists():
            return 0
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            log.warning("record store %s is unreadable; starting empty", self.path)
            return 0
        dropped = 0
        for key_hex, wire in (raw.items() if isinstance(raw, dict) else []):
            try:
                key = bytes.fromhex(key_hex)
                rec = NodeRecord.from_wire(wire, id_bits)
                validator(key, rec)
            except (ValueError, RecordError) as exc:
                dropped += 1
                log.info("dropped stored record %s: %s", str(key_hex)[:8], exc)
                continue
            self._records[key] = rec
        if dropped:
            self._save()
        return dropped
