from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Contact:
    node_id: bytes
    public_key: bytes
    host: str
    port: int

    @property
    def addr(self) -> tuple[str, int]:
        return (self.host, self.port)

    def short(self) -> str:
        return self.node_id.hex()[:8]
