"""Подписанная адресная запись NodeRecord (ТЗ 10.3; чек-лист E3-1, E3-2, E3-8).

Каноническое представление (то, что подписывается), big-endian:

    DOMAIN = "P2P-OVERLAY/NodeRecord/v1\\0"
    DOMAIN
    || u8(len(node_id)) || node_id
    || public_key                       (32 байта, Ed25519 raw)
    || u64(sequence) || u64(issued_at) || u64(expires_at)   (секунды Unix)
    || u16(len(alias_utf8)) || alias_utf8                   (пусто, если нет)
    || u8(число адресов) || для каждого: u16(len) || "host:port" в UTF-8

signature = Ed25519(private_key, signing_bytes). Подписывается именно это
представление, а не JSON: форматирование JSON на подпись не влияет.
Приставка DOMAIN исключает повторное использование подписи в другом контексте.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
import unicodedata
from dataclasses import dataclass, replace

from ..identity.identity import Identity, verify_signature
from .ids import dht_key_for_alias, dht_key_for_node, node_id_from_public_key

DOMAIN = b"P2P-OVERLAY/NodeRecord/v1\x00"
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64
_MAX_U63 = 2 ** 63
_HARD_MAX_ADDRESSES = 64          # защитный предел до разбора содержимого
_HARD_MAX_TEXT = 255
_WIRE_KEYS = {"node_id", "public_key", "addresses", "sequence", "issued_at",
              "expires_at", "alias", "signature"}

# Коды ошибок: единый словарь для логов, ответов STORE и тестов.
BAD_FORMAT = "bad_format"
ID_MISMATCH = "id_mismatch"
BAD_SIGNATURE = "bad_signature"
TOO_LARGE = "too_large"
BAD_ADDRESS = "bad_address"
BAD_ALIAS = "bad_alias"
EXPIRED = "expired"
NOT_YET_VALID = "not_yet_valid"
BAD_LIFETIME = "bad_lifetime"
KEY_MISMATCH = "key_mismatch"


class RecordError(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class RecordLimits:
    max_size: int = 2048
    max_addresses: int = 4
    max_lifetime: int = 300       # максимум expires_at - issued_at, секунды
    clock_skew: int = 30          # допустимое «опережение» часов отправителя


# --- псевдонимы и адреса ---------------------------------------------------------
_ALIAS_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
_HOST_RE = re.compile(
    r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")


def normalize_alias(text: str) -> str:
    """NFKC + удаление пробелов по краям + casefold; допустим только ASCII
    [a-z0-9._-], длина 3..32 (исключает омоглифы вроде кириллической «а»)."""
    if not isinstance(text, str):
        raise RecordError(BAD_ALIAS, "alias must be a string")
    norm = unicodedata.normalize("NFKC", text).strip().casefold()
    if not _ALIAS_RE.fullmatch(norm):
        raise RecordError(BAD_ALIAS, "alias must match [a-z0-9][a-z0-9._-]{2,31}")
    return norm


def parse_address(text: str) -> tuple[str, int]:
    """'host:port' или '[ipv6]:port'. Бросает ValueError при любой ошибке."""
    if (not isinstance(text, str) or not text or len(text) > _HARD_MAX_TEXT
            or not text.isascii()):
        raise ValueError("address must be a short ASCII string")
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if not rest.startswith(":"):
            raise ValueError("expected ']:port'")
        port_s = rest[1:]
        ipaddress.IPv6Address(host)
    else:
        host, sep, port_s = text.rpartition(":")
        if not sep:
            raise ValueError("expected host:port")
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            if not _HOST_RE.fullmatch(host):
                raise ValueError("bad host") from None
    if not (port_s.isascii() and port_s.isdigit()):
        raise ValueError("bad port")
    port = int(port_s)
    if not 1 <= port <= 65_535:
        raise ValueError("port out of range")
    return host, port


# --- запись -----------------------------------------------------------------------------
@dataclass(frozen=True)
class NodeRecord:
    node_id: bytes
    public_key: bytes
    addresses: tuple[str, ...]
    sequence: int
    issued_at: int
    expires_at: int
    alias: str = ""
    signature: bytes = b""

    def signing_bytes(self) -> bytes:
        alias_b = self.alias.encode("utf-8")
        parts = [DOMAIN, bytes([len(self.node_id)]), self.node_id, self.public_key,
                 struct.pack(">QQQ", self.sequence, self.issued_at, self.expires_at),
                 struct.pack(">H", len(alias_b)), alias_b,
                 bytes([len(self.addresses)])]
        for a in self.addresses:
            ab = a.encode("utf-8")
            parts += [struct.pack(">H", len(ab)), ab]
        return b"".join(parts)

    @classmethod
    def create(cls, identity: Identity, addresses, sequence: int, issued_at: int,
               ttl: int, alias: str = "") -> "NodeRecord":
        rec = cls(identity.node_id, identity.public_key, tuple(addresses),
                  sequence, issued_at, issued_at + ttl, alias)
        return replace(rec, signature=identity.sign(rec.signing_bytes()))

    def dht_keys(self, id_bits: int = 256) -> list[bytes]:
        keys = [dht_key_for_node(self.node_id, id_bits)]
        if self.alias:
            keys.append(dht_key_for_alias(self.alias, id_bits))
        return keys

    def order_key(self) -> tuple:
        """Порядок версий одного владельца: sequence, затем issued_at, затем
        хэш содержимого (детерминированный тай-брейк, чтобы реплики сходились)."""
        return (self.sequence, self.issued_at,
                hashlib.sha256(self.signing_bytes()).digest())

    # --- сеть --------------------------------------------------------------------
    def to_wire(self) -> dict:
        return {"node_id": self.node_id.hex(), "public_key": self.public_key.hex(),
                "addresses": list(self.addresses), "sequence": self.sequence,
                "issued_at": self.issued_at, "expires_at": self.expires_at,
                "alias": self.alias, "signature": self.signature.hex()}

    @classmethod
    def from_wire(cls, obj, id_bits: int = 256) -> "NodeRecord":
        """Строгий разбор формы (типы, диапазоны). Семантику проверяет validate_record."""
        if not isinstance(obj, dict) or set(obj) != _WIRE_KEYS:
            raise RecordError(BAD_FORMAT, "record must contain exactly the schema fields")

        def hexf(name, nbytes):
            v = obj[name]
            if not isinstance(v, str) or len(v) != 2 * nbytes:
                raise RecordError(BAD_FORMAT, f"{name}: expected {2 * nbytes} hex chars")
            try:
                return bytes.fromhex(v)
            except ValueError:
                raise RecordError(BAD_FORMAT, f"{name}: not hex") from None

        def intf(name):
            v = obj[name]
            if type(v) is not int or not 0 <= v < _MAX_U63:
                raise RecordError(BAD_FORMAT, f"{name}: expected integer 0..2^63-1")
            return v

        addrs = obj["addresses"]
        if (not isinstance(addrs, list) or len(addrs) > _HARD_MAX_ADDRESSES
                or any(not isinstance(a, str) or len(a) > _HARD_MAX_TEXT
                       for a in addrs)):
            raise RecordError(BAD_FORMAT,
                              "addresses: expected a short list of short strings")
        alias = obj["alias"]
        if not isinstance(alias, str) or len(alias) > _HARD_MAX_TEXT:
            raise RecordError(BAD_FORMAT, "alias: expected a short string")
        return cls(node_id=hexf("node_id", id_bits // 8),
                   public_key=hexf("public_key", PUBLIC_KEY_SIZE),
                   addresses=tuple(addrs), sequence=intf("sequence"),
                   issued_at=intf("issued_at"), expires_at=intf("expires_at"),
                   alias=alias, signature=hexf("signature", SIGNATURE_SIZE))


def validate_record(rec: NodeRecord, *, now: float, id_bits: int = 256,
                    limits: RecordLimits = RecordLimits()) -> None:
    """Все проверки E3-2. Бросает RecordError с кодом первой найденной ошибки.

    Монотонность sequence_number проверяет хранилище (она зависит от уже
    сохранённой версии), остальное — здесь, до сохранения и до использования.
    """
    if not rec.addresses or len(rec.addresses) > limits.max_addresses:
        raise RecordError(BAD_ADDRESS, f"expected 1..{limits.max_addresses} addresses")
    for a in rec.addresses:
        try:
            parse_address(a)
        except ValueError as exc:
            raise RecordError(BAD_ADDRESS, f"{a!r}: {exc}") from None
    if len(set(rec.addresses)) != len(rec.addresses):
        raise RecordError(BAD_ADDRESS, "duplicate addresses")
    if rec.alias and normalize_alias(rec.alias) != rec.alias:
        raise RecordError(BAD_ALIAS, "alias must be stored in normalized form")
    if len(rec.signing_bytes()) + SIGNATURE_SIZE > limits.max_size:
        raise RecordError(TOO_LARGE, f"record exceeds {limits.max_size} bytes")
    if (len(rec.node_id) != id_bits // 8
            or node_id_from_public_key(rec.public_key, id_bits) != rec.node_id):
        raise RecordError(ID_MISMATCH, "node_id is not derived from public_key")
    if rec.issued_at > now + limits.clock_skew:
        raise RecordError(NOT_YET_VALID, "issued_at is in the future")
    if not 0 < rec.expires_at - rec.issued_at <= limits.max_lifetime:
        raise RecordError(BAD_LIFETIME,
                          f"lifetime must be 1..{limits.max_lifetime} s")
    if rec.expires_at <= now:
        raise RecordError(EXPIRED, "record has expired")
    if len(rec.signature) != SIGNATURE_SIZE or not verify_signature(
            rec.public_key, rec.signature, rec.signing_bytes()):
        raise RecordError(BAD_SIGNATURE, "signature does not verify")


def select_best_record(records) -> NodeRecord | None:
    """Выбор из нескольких валидных записей (разрешение конфликтов, E3-8).

    1. Записи одного владельца: побеждает наибольший sequence_number
       (затем issued_at, затем хэш) — откат невозможен.
    2. Записи РАЗНЫХ владельцев (спор за псевдоним): побеждает более раннее
       заявление (минимальный issued_at), при равенстве — меньший NodeID.
    """
    by_owner: dict[bytes, NodeRecord] = {}
    for r in records:
        cur = by_owner.get(r.node_id)
        if cur is None or r.order_key() > cur.order_key():
            by_owner[r.node_id] = r
    if not by_owner:
        return None
    return min(by_owner.values(), key=lambda r: (r.issued_at, r.node_id))
