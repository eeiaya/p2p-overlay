"""Загрузка конфигурации узла из TOML (stdlib tomllib, без зависимостей)."""
from __future__ import annotations

import ipaddress
import math
import tomllib
from dataclasses import dataclass
from pathlib import Path

HARD_MAX_FRAME_PAYLOAD = 65_536  # потолок из ТЗ (раздел 8)


def parse_addr(text: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not host:
        raise ValueError(f"bad address {text!r}, expected HOST:PORT")
    p = int(port)
    if not 1 <= p <= 65_535:
        raise ValueError(f"bad port in {text!r}")
    return host, p


@dataclass(frozen=True)
class Config:
    # --- узел и транспорт (этап 1) ---
    name: str = "node"
    host: str = "127.0.0.1"
    port: int = 9000
    state_dir: str = "state/node"
    version: int = 1
    max_frame_payload: int = HARD_MAX_FRAME_PAYLOAD
    connect_timeout: float = 3.0
    request_timeout: float = 3.0
    frame_timeout: float = 5.0
    idle_timeout: float = 60.0
    # --- DHT (этап 2) ---
    node_id_bits: int = 256
    k_bucket_size: int = 4
    alpha: int = 3
    find_node_limit: int = 0          # 0 -> равен k_bucket_size
    lookup_max_iterations: int = 20
    probe_interval: float = 10.0
    refresh_interval: float = 30.0
    seeds: tuple[tuple[str, int], ...] = ()
    bootstrap_retries: int = 5
    bootstrap_retry_delay: float = 0.5
    advertise_host: str = ""          # "" -> host
    dump_table: bool = True           # писать routing_table.json в state_dir
    trace_lookups: bool = True        # писать lookups.jsonl в state_dir
    # --- записи и репликация (этап 3) ---
    record_ttl: int = 180             # срок жизни публикуемой записи, с (ТЗ: 120–300)
    record_max_lifetime: int = 300    # максимум, принимаемый от других, с
    clock_skew: int = 30              # допуск на расхождение часов, с
    max_record_size: int = 2048       # байт
    max_addresses: int = 4
    max_stored_records: int = 1000
    replication_factor: int = 3       # R
    store_min_acks: int = 2           # STORE успешен при >= стольких подтверждениях
    republish_interval: float = 0.0   # 0 -> record_ttl / 2
    maintenance_interval: float = 5.0 # очистка по TTL и проверка переопубликования
    publish_self: bool = False        # публиковать и обновлять собственную запись
    alias: str = ""                   # псевдоним для публикации ("" — без псевдонима)
    persist_store: bool = True        # хранить записи в state_dir/store.json

    # --- туннель и текстовые сообщения (этап 5) ---
    relay_count: int = 2
    max_hops: int = 5                  # число рёбер, включая последний участок
    tunnel_ttl: float = 120.0
    tunnel_timeout: float = 3.0
    heartbeat_interval: float = 5.0
    tunnel_attempts: int = 5
    max_message_bytes: int = 16_384
    tunnel_networks: tuple[str, ...] = ("127.0.0.0/8", "::1/128")

    def __post_init__(self) -> None:
        for value in (self.probe_interval, self.refresh_interval):
            if not math.isfinite(value) or value <= 0:
                raise ValueError("DHT intervals must be finite and positive")
        if not self.tunnel_networks or isinstance(self.tunnel_networks, str):
            raise ValueError("tunnel.networks must be a non-empty list of subnets")
        for subnet in self.tunnel_networks:
            ipaddress.ip_network(subnet)
        if not 2 <= self.relay_count < self.max_hops <= 12:
            raise ValueError("need 2 <= relay_count < max_hops <= 12")
        for value in (self.tunnel_ttl, self.tunnel_timeout, self.heartbeat_interval):
            if not math.isfinite(value) or value <= 0:
                raise ValueError("tunnel timeouts must be positive and finite")
        if not 1 <= self.tunnel_attempts <= 32 or not 1 <= self.max_message_bytes <= 48 * 1024:
            raise ValueError("invalid tunnel_attempts or max_message_bytes")
        if not 0 < self.max_frame_payload <= HARD_MAX_FRAME_PAYLOAD:
            raise ValueError(
                f"max_frame_payload must be in 1..{HARD_MAX_FRAME_PAYLOAD}"
            )
        if not 0 <= self.version <= 255:
            raise ValueError("version must fit into 1 byte")
        if not (8 <= self.node_id_bits <= 256 and self.node_id_bits % 8 == 0):
            raise ValueError("node_id_bits must be a multiple of 8 in 8..256")
        if self.k_bucket_size < 1 or self.alpha < 1:
            raise ValueError("k_bucket_size and alpha must be >= 1")
        if self.lookup_max_iterations < 1:
            raise ValueError("lookup_max_iterations must be >= 1")
        if not 1 <= self.record_ttl <= self.record_max_lifetime:
            raise ValueError("record_ttl must be in 1..record_max_lifetime")
        if not 1 <= self.store_min_acks <= self.replication_factor:
            raise ValueError("need 1 <= store_min_acks <= replication_factor")
        if self.republish_every > self.record_ttl / 2:
            raise ValueError("republish interval must not exceed record_ttl / 2")
        if self.maintenance_interval <= 0:
            raise ValueError("maintenance_interval must be > 0")

    @property
    def find_limit(self) -> int:
        return self.find_node_limit or self.k_bucket_size

    @property
    def republish_every(self) -> float:
        return self.republish_interval or self.record_ttl / 2


def load_config(path: str | Path) -> Config:
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    node = raw.get("node", {})
    proto = raw.get("protocol", {})
    tmo = raw.get("timeouts", {})
    dht = raw.get("dht", {})
    boot = raw.get("bootstrap", {})
    out = raw.get("output", {})
    rec = raw.get("records", {})
    tun = raw.get("tunnel", {})
    d = Config()
    return Config(
        name=node.get("name", d.name),
        host=node.get("host", d.host),
        port=int(node.get("port", d.port)),
        state_dir=node.get("state_dir", d.state_dir),
        version=int(proto.get("version", d.version)),
        max_frame_payload=int(proto.get("max_frame_payload", d.max_frame_payload)),
        connect_timeout=float(tmo.get("connect", d.connect_timeout)),
        request_timeout=float(tmo.get("request", d.request_timeout)),
        frame_timeout=float(tmo.get("frame", d.frame_timeout)),
        idle_timeout=float(tmo.get("idle", d.idle_timeout)),
        node_id_bits=int(dht.get("node_id_bits", d.node_id_bits)),
        k_bucket_size=int(dht.get("k_bucket_size", d.k_bucket_size)),
        alpha=int(dht.get("alpha", d.alpha)),
        find_node_limit=int(dht.get("find_node_limit", d.find_node_limit)),
        lookup_max_iterations=int(
            dht.get("lookup_max_iterations", d.lookup_max_iterations)),
        probe_interval=float(dht.get("probe_interval", d.probe_interval)),
        refresh_interval=float(dht.get("refresh_interval", d.refresh_interval)),
        seeds=tuple(parse_addr(s) for s in boot.get("seeds", [])),
        bootstrap_retries=int(boot.get("retries", d.bootstrap_retries)),
        bootstrap_retry_delay=float(boot.get("retry_delay", d.bootstrap_retry_delay)),
        advertise_host=node.get("advertise_host", d.advertise_host),
        dump_table=bool(out.get("dump_table", d.dump_table)),
        trace_lookups=bool(out.get("trace_lookups", d.trace_lookups)),
        record_ttl=int(rec.get("ttl", d.record_ttl)),
        record_max_lifetime=int(rec.get("max_lifetime", d.record_max_lifetime)),
        clock_skew=int(rec.get("clock_skew", d.clock_skew)),
        max_record_size=int(rec.get("max_size", d.max_record_size)),
        max_addresses=int(rec.get("max_addresses", d.max_addresses)),
        max_stored_records=int(rec.get("max_stored", d.max_stored_records)),
        replication_factor=int(rec.get("replication_factor", d.replication_factor)),
        store_min_acks=int(rec.get("store_min_acks", d.store_min_acks)),
        republish_interval=float(rec.get("republish_interval", d.republish_interval)),
        maintenance_interval=float(
            rec.get("maintenance_interval", d.maintenance_interval)),
        publish_self=bool(rec.get("publish_self", d.publish_self)),
        alias=str(rec.get("alias", d.alias)),
        persist_store=bool(rec.get("persist_store", d.persist_store)),
        relay_count=int(tun.get("relay_count", d.relay_count)),
        max_hops=int(tun.get("max_hops", d.max_hops)),
        tunnel_ttl=float(tun.get("ttl", d.tunnel_ttl)),
        tunnel_timeout=float(tun.get("timeout", d.tunnel_timeout)),
        heartbeat_interval=float(tun.get("heartbeat_interval", d.heartbeat_interval)),
        tunnel_attempts=int(tun.get("attempts", d.tunnel_attempts)),
        max_message_bytes=int(tun.get("max_message_bytes", d.max_message_bytes)),
        tunnel_networks=tuple(tun.get("networks", d.tunnel_networks)),
    )
