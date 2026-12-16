"""Маршрут и подписанные подтверждения участников."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
import time
from dataclasses import dataclass

from ..config import Config
from ..dht.contact import Contact
from ..identity.identity import Identity, verify_signature
from ..protocol.wire import contact_to_wire, encode_body, parse_contact


class TunnelError(Exception):
    def __init__(self, reason: str, failed: str = ""):
        self.failed = failed
        super().__init__(reason)


def check(ok, reason):
    if not ok:
        raise TunnelError(reason)


def allowed(host: str, cfg: Config) -> bool:
    try:
        address = ipaddress.ip_address("127.0.0.1" if host == "localhost" else host)
    except ValueError:
        return False
    return any(address in ipaddress.ip_network(net) for net in cfg.tunnel_networks)


@dataclass(frozen=True)
class Plan:
    tid: str
    route: tuple[Contact, ...]
    expires_ms: int
    max_hops: int

    @property
    def ids(self) -> list[str]:
        return [c.node_id.hex() for c in self.route]

    @property
    def remaining(self) -> float:
        return self.expires_ms / 1000 - time.time()

    def wire(self) -> dict:
        return dict(tunnel_id=self.tid, route=[contact_to_wire(c) for c in self.route],
                    expires_ms=self.expires_ms, max_hops=self.max_hops)

    @property
    def binding(self) -> bytes:
        return hashlib.sha256(b"P2P/Tunnel/v1\0" + encode_body(self.wire())).digest()

    def validate(self, cfg: Config) -> None:
        check(isinstance(self.tid, str) and re.fullmatch("[0-9a-f]{32}", self.tid), "bad tunnel_id")
        check(type(self.max_hops) is int and
              3 <= len(self.route) - 1 <= self.max_hops <= cfg.max_hops, "invalid hop count")
        check(len(set(self.ids)) == len(self.route), "repeated node")
        check(len({c.addr for c in self.route}) == len(self.route), "repeated address")
        check(type(self.expires_ms) is int and
              0 < self.expires_ms - int(time.time() * 1000) <= int(cfg.tunnel_ttl * 1000),
              "invalid tunnel TTL")
        check(all(allowed(c.host, cfg) for c in self.route), "address outside tunnel networks")

    @classmethod
    def create(cls, route, cfg):
        plan = cls(secrets.token_hex(16), tuple(route),
                   int(time.time() * 1000) + int(cfg.tunnel_ttl * 1000), cfg.max_hops)
        plan.validate(cfg)
        return plan

    @classmethod
    def parse(cls, raw, cfg):
        check(isinstance(raw, dict) and set(raw) ==
              {"tunnel_id", "route", "expires_ms", "max_hops"}, "invalid build")
        contacts = raw["route"]
        check(isinstance(contacts, list) and len(contacts) <= cfg.max_hops + 1, "bad route")
        plan = cls(raw["tunnel_id"], tuple(parse_contact(c, cfg.node_id_bits) for c in contacts),
                   raw["expires_ms"], raw["max_hops"])
        plan.validate(cfg)
        return plan

    def _proof_data(self, previous: list[str]) -> bytes:
        return (b"P2P/TunnelJoin/v1\0" + self.binding + bytes([len(previous)])
                + b"".join(bytes.fromhex(s) for s in previous))

    def sign(self, identity: Identity, previous: list[str]) -> list[str]:
        check(identity.public_key == self.route[len(previous)].public_key, "wrong signer")
        return [*previous, identity.sign(self._proof_data(previous)).hex()]

    def verify(self, proofs, count):
        check(isinstance(proofs, list) and len(proofs) == count <= len(self.route),
              "missing hop acknowledgement")
        for i, proof in enumerate(proofs):
            check(isinstance(proof, str) and re.fullmatch("[0-9a-f]{128}", proof)
                  and verify_signature(self.route[i].public_key, bytes.fromhex(proof),
                                       self._proof_data(proofs[:i])), "invalid hop signature")
