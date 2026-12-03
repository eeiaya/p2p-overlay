"""Загрузка конфигурации узла из TOML (stdlib tomllib, без зависимостей)."""
from __future__ import annotations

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

    def __post_init__(self) -> None:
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
    )
