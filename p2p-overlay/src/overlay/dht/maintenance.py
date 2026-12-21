"""Локальное обслуживание DHT. Узел знает только контакты собственных корзин."""
from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections import deque

log = logging.getLogger("overlay.maintenance")


class RoutingMaintenance:
    def __init__(self, node):
        self.node = node
        self.events = deque(maxlen=1024)
        self.cursor = 0

    def forget(self, contact, cause: str):
        if self.node.table.get(contact.node_id) != contact:
            return False
        if not self.node.table.remove(contact.node_id):
            return False
        self.events.append(dict(peer=contact.node_id.hex(), cause=cause,
                                removed_ns=time.perf_counter_ns(), size=len(self.node.table)))
        self.node._schedule_dump()
        return True

    async def probe(self):
        """Проверяем только известные адреса. Не допускаем пачку свыше ALPHA."""
        contacts = self.node.table.all_contacts()
        alpha = self.node.cfg.alpha
        for start in range(0, len(contacts), alpha):
            batch = contacts[start:start + alpha]
            results = await asyncio.gather(*(self.node._is_alive(c) for c in batch))
            for contact, alive in zip(batch, results):
                if not alive:
                    self.forget(contact, "PING")

    async def refresh(self):
        # Если корзина после потери соседа опустела, её префикс тоже
        # нужно проверить. Новые контакты принимаются только после ответа.
        local = self.node.identity.node_id
        own = int.from_bytes(local, "big")
        losses = [event for event in self.events if "refresh_ns" not in event]
        if losses:
            target = bytes.fromhex(losses[0]["peer"])
        else:
            indexes = sorted(self.node.table.bucket_sizes())
            if not indexes:
                return
            index = indexes[self.cursor % len(indexes)]
            self.cursor += 1
            distance = (1 << index) | secrets.randbits(index)
            target = (own ^ distance).to_bytes(len(local), "big")
        result = await self.node.lookup(target)
        await self.node.settle()
        for event in losses:
            if event["peer"] == target.hex():
                event.update(refresh_ns=time.perf_counter_ns(),
                             lookup_id=result.trace["lookup_id"],
                             answers=len(result.closest))

    async def run(self):
        cfg = self.node.cfg
        now = time.monotonic()
        probe_due = now + cfg.probe_interval
        refresh_due = now + cfg.refresh_interval
        while True:
            await asyncio.sleep(max(0, min(probe_due, refresh_due) - time.monotonic()))
            try:
                if time.monotonic() >= probe_due:
                    probe_due = time.monotonic() + cfg.probe_interval
                    await self.probe()
                if time.monotonic() >= refresh_due or any(
                        "refresh_ns" not in e for e in self.events):
                    refresh_due = time.monotonic() + cfg.refresh_interval
                    await self.refresh()
            except Exception:
                log.exception("DHT maintenance failed")
