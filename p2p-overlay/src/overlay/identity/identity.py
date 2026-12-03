"""Долговременная идентичность узла (ТЗ, раздел 9; чек-лист E2-1, E2-2).

Закрытый ключ хранится только в каталоге состояния узла (state_dir/identity.key),
не передаётся по сети и не попадает в журналы.
canonical_encode(public_key) = «сырые» 32 байта открытого ключа Ed25519
(RFC 8032): представление однозначно и не зависит от формата сериализации.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from ..dht.ids import check_bits, node_id_from_public_key

log = logging.getLogger("overlay.identity")

KEY_FILE = "identity.key"


class IdentityError(Exception):
    pass


def canonical_encode(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        ser.Encoding.Raw, ser.PublicFormat.Raw
    )


def verify_signature(public_key: bytes, signature: bytes, data: bytes) -> bool:
    """Проверка подписи Ed25519; любые ошибки формата дают False."""
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, ValueError):
        return False
    return True


class Identity:
    def __init__(self, private_key: Ed25519PrivateKey, id_bits: int = 256,
                 created: bool = False) -> None:
        check_bits(id_bits)
        self._private_key = private_key
        self.id_bits = id_bits
        self.created = created
        self.public_key: bytes = canonical_encode(private_key)
        self.node_id: bytes = node_id_from_public_key(self.public_key, id_bits)

    # --- конструкторы ---------------------------------------------------
    @classmethod
    def generate(cls, id_bits: int = 256) -> "Identity":
        return cls(Ed25519PrivateKey.generate(), id_bits, created=True)

    @classmethod
    def from_seed(cls, seed: bytes, id_bits: int = 256) -> "Identity":
        """Детерминированная идентичность (для тест-векторов)."""
        return cls(Ed25519PrivateKey.from_private_bytes(seed), id_bits)

    @classmethod
    def load_or_create(cls, state_dir: str | Path, id_bits: int = 256) -> "Identity":
        path = Path(state_dir) / KEY_FILE
        if path.exists():
            try:
                key = ser.load_pem_private_key(path.read_bytes(), password=None)
            except (ValueError, TypeError) as exc:
                # Не подменяем ключ молча: это сменило бы NodeID.
                raise IdentityError(f"cannot load identity key from {path}") from exc
            if not isinstance(key, Ed25519PrivateKey):
                raise IdentityError(f"{path} does not contain an Ed25519 key")
            ident = cls(key, id_bits, created=False)
            log.info("loaded identity node_id=%s", ident.node_id.hex()[:16])
            return ident
        ident = cls.generate(id_bits)
        ident._save(path)
        log.info("created identity node_id=%s", ident.node_id.hex()[:16])
        return ident

    def _save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        pem = self._private_key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
        )
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def sign(self, data: bytes) -> bytes:
        return self._private_key.sign(data)

    def __repr__(self) -> str:  # закрытый ключ в repr не попадает
        return f"Identity(node_id={self.node_id.hex()[:16]}…)"
