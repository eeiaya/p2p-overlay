"""E3-3 … E3-8: STORE/FIND_VALUE, репликация, отказ хранителя, TTL, откат,
переопубликование и псевдонимы на реальных узлах (TCP, localhost).
Время управляется общими «часами» FakeClock, а не настоящим sleep."""
import asyncio
import dataclasses
import tempfile
import unittest
from pathlib import Path

from overlay.config import Config
from overlay.security.pki import LabCA
from overlay.dht.ids import dht_key_for_alias, dht_key_for_node, xor_distance
from overlay.dht.record import NodeRecord
from overlay.node import Node
from overlay.protocol.messages import MsgType
from overlay.protocol.wire import contact_to_wire, decode_body

T0 = 1_700_000_000.0


class FakeClock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ca = LabCA()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.clock = FakeClock()
        self.nodes: list[Node] = []

    async def asyncTearDown(self):
        for n in self.nodes:
            await n.stop()
        self._tmp.cleanup()

    def cfg(self, name, **kw) -> Config:
        base = dict(name=name, host="127.0.0.1", port=0, state_dir=str(self.tmp / name),
                    request_timeout=1.0, connect_timeout=1.0, dump_table=False,
                    trace_lookups=False, record_ttl=60)
        base.update(kw)
        cfg = Config(**base)
        self.ca.issue(cfg)
        return cfg

    async def spawn(self, name, node_cls=Node, **kw) -> Node:
        node = node_cls(self.cfg(name, **kw), None, self.clock)
        await node.start()
        self.nodes.append(node)
        return node

    async def network(self, n, first=1, **kw) -> list[Node]:
        """n узлов; все входят через seed, затем таблицы дозаполняются."""
        seed = await self.spawn(f"n{first}", **kw)
        group = [seed]
        for i in range(first + 1, first + n):
            node = await self.spawn(f"n{i}", seeds=(("127.0.0.1", seed.port),), **kw)
            await node.bootstrap()
            group.append(node)
        for node in group:
            await node.lookup(node.identity.node_id)
            await node.settle()
        return group


def key_of(node: Node) -> bytes:
    return dht_key_for_node(node.identity.node_id, node.cfg.node_id_bits)


class Replication(Base):
    async def test_record_is_placed_on_three_closest_nodes(self):
        """E3-4: R = 3 ближайших к ключу узла; журнал выбора и три локальных хранилища."""
        nodes = await self.network(6)
        pub = nodes[5]
        key = key_of(pub)
        results = await pub.publish_self()
        res = results[0]
        self.assertTrue(res.success)
        self.assertEqual(len(res.holders), 3)
        expected = sorted(nodes, key=lambda n: xor_distance(n.identity.node_id, key))[:3]
        self.assertEqual({h for h in res.holders},
                         {n.identity.node_id for n in expected})
        now = self.clock()
        for n in nodes:                                    # три локальных хранилища
            has = n.store.get(key, now) is not None
            self.assertEqual(has, n in expected, n.cfg.name)
        for n in expected:
            self.assertEqual(n.store.get(key, now).node_id, pub.identity.node_id)

    async def test_find_value_from_a_node_that_is_not_a_holder(self):
        """E3-3: найденное значение возвращается."""
        nodes = await self.network(6)
        pub = nodes[5]
        key = key_of(pub)
        res = (await pub.publish_self())[0]
        finder = next(n for n in nodes
                      if n.identity.node_id not in res.holders and n is not pub)
        found = await finder.find_value(key)
        self.assertIsNotNone(found.record)
        self.assertEqual(found.record.node_id, pub.identity.node_id)
        self.assertEqual(found.record.addresses, (f"127.0.0.1:{pub.port}",))
        self.assertGreaterEqual(len(found.holders), 1)

    async def test_find_value_miss_continues_and_returns_none(self):
        nodes = await self.network(4)
        found = await nodes[0].find_value(bytes(range(32)))      # такой записи нет
        self.assertIsNone(found.record)
        self.assertGreaterEqual(found.trace["rpc_count"], 1)

    async def test_find_value_follows_contacts_to_the_holder(self):
        """Нет значения у опрошенного -> поиск идёт по ближайшим контактам."""
        nodes = await self.network(6)
        pub = nodes[5]
        key = key_of(pub)
        res = (await pub.publish_self())[0]
        finder = next(n for n in nodes if n.identity.node_id not in res.holders)
        found = await finder.find_value(key)
        self.assertIsNotNone(found.record)
        hits = [q for it in found.trace["iterations"] for q in it["queried"]
                if q.get("value")]
        self.assertTrue(hits)
        self.assertEqual(found.trace["kind"], "find_value")
        self.assertEqual(len(hits), len(found.holders))

    async def test_find_node_record_returns_owner_record(self):
        nodes = await self.network(5)
        await nodes[4].publish_self()
        found = await nodes[0].find_node_record(nodes[4].identity.node_id)
        self.assertEqual(found.record.node_id, nodes[4].identity.node_id)

    async def test_single_node_cannot_reach_two_acks(self):
        lonely = await self.spawn("lonely")
        res = (await lonely.publish_self())[0]
        self.assertEqual(len(res.holders), 1)
        self.assertFalse(res.success)

    async def test_two_nodes_are_enough_for_two_acks(self):
        nodes = await self.network(2)
        res = (await nodes[1].publish_self())[0]
        self.assertEqual(len(res.holders), 2)
        self.assertTrue(res.success)


class HolderFailure(Base):
    async def test_find_value_survives_loss_of_one_holder(self):
        """E3-5: остановка одного из трёх хранителей; адреса вручную не меняются."""
        nodes = await self.network(6)
        pub = nodes[5]
        key = key_of(pub)
        res = (await pub.publish_self())[0]
        victim = next(n for n in nodes
                      if n.identity.node_id in res.holders and n is not pub)
        finder = next(n for n in nodes if n.identity.node_id not in res.holders)
        await victim.stop()
        found = await finder.find_value(key)
        self.assertIsNotNone(found.record)
        self.assertEqual(found.record.sequence, res.sequence)
        self.assertNotIn(victim.identity.node_id, found.holders)
        self.assertGreaterEqual(found.trace["errors"] + found.trace["timeouts"], 1)

    async def test_republish_restores_three_replicas_on_live_nodes(self):
        nodes = await self.network(6)
        pub = nodes[5]
        first = (await pub.publish_self())[0]
        victim = next(n for n in nodes
                      if n.identity.node_id in first.holders and n is not pub)
        await victim.stop()
        self.clock.advance(5)
        second = (await pub.publish_self())[0]
        self.assertTrue(second.success)
        self.assertEqual(len(second.holders), 3)
        self.assertNotIn(victim.identity.node_id, second.holders)
        self.assertGreater(second.sequence, first.sequence)


class Attacks(Base):
    async def asyncSetUp(self):
        self.nodes_ = await self.network(5)
        self.pub = self.nodes_[4]
        self.key = key_of(self.pub)
        self.res = (await self.pub.publish_self())[0]
        self.holder = next(n for n in self.nodes_
                           if n.identity.node_id in self.res.holders and n is not self.pub)
        self.attacker = self.nodes_[0] if self.nodes_[0] is not self.holder else self.nodes_[1]
        self.good = self.holder.store.get(self.key, self.clock())

    async def push(self, record, key=None):
        contact = self.holder.self_contact
        return await self.attacker.store_rpc(contact, key or self.key, record)

    async def test_rollback_to_older_version_is_rejected(self):
        """E3-6: меньший sequence_number не заменяет актуальную версию."""
        old = dataclasses.replace(self.good)         # версия, которая сейчас актуальна
        self.clock.advance(3)
        await self.pub.publish_self()                # теперь актуальна более новая
        newest = self.holder.store.get(self.key, self.clock())
        self.assertGreater(newest.sequence, old.sequence)
        status, reason = await self.push(old)        # старая, но ещё не истёкшая запись
        self.assertEqual((status, reason), ("rejected", "rollback"))
        self.assertEqual(self.holder.store.get(self.key, self.clock()).sequence,
                         newest.sequence)

    async def test_forged_records_are_rejected_without_changing_store(self):
        """E3-2 по сети: каждый класс ошибки -> rejected с кодом, хранилище не меняется."""
        victim_rec = self.good
        other = self.nodes_[1].identity
        now = int(self.clock())
        cases = {
            "bad_signature": dataclasses.replace(
                victim_rec, addresses=("6.6.6.6:666",), sequence=victim_rec.sequence + 5),
            "id_mismatch": dataclasses.replace(
                NodeRecord.create(other, ["6.6.6.6:666"], 10**9, now, 60),
                node_id=victim_rec.node_id),
            "expired": NodeRecord.create(self.pub.identity, ["127.0.0.1:1"], 10**9,
                                         now - 100, 10),
            "bad_lifetime": NodeRecord.create(self.pub.identity, ["127.0.0.1:1"], 10**9,
                                              now, 3000),
            "bad_address": NodeRecord.create(self.pub.identity, ["not an address"],
                                             10**9, now, 60),
            "not_yet_valid": NodeRecord.create(self.pub.identity, ["127.0.0.1:1"], 10**9,
                                               now + 1000, 60),
        }
        before = self.holder.metrics["invalid_records"]
        for code, rec in cases.items():
            status, reason = await self.push(rec)
            self.assertEqual((status, reason), ("rejected", code), code)
        self.assertEqual(self.holder.metrics["invalid_records"], before + len(cases))
        self.assertEqual(self.holder.store.get(self.key, self.clock()), victim_rec)

    async def test_valid_record_under_foreign_key_is_rejected(self):
        status, reason = await self.push(self.good, key=bytes(32))
        self.assertEqual((status, reason), ("rejected", "key_mismatch"))

    async def test_malformed_record_body_is_rejected_not_crashed(self):
        broken = NodeRecord(b"\x00", b"\x00", (), 0, 0, 0)       # заведомо неверная форма
        status, reason = await self.push(broken)
        self.assertEqual((status, reason), ("rejected", "bad_format"))
        self.assertEqual(len(self.holder.store), 1)

    async def test_forged_record_returned_by_holder_is_ignored(self):
        """Чужим ответам не верим: подпись проверяется у получателя."""
        victim = self.pub.identity
        forged = dataclasses.replace(self.good, addresses=("6.6.6.6:666",))

        class Evil(Node):
            def _on_find_value(self_, conn, frame):
                body = decode_body(frame.payload)
                self_._observe_soon(self_._sender(conn, body))
                return self_._response(frame, MsgType.FIND_VALUE_RESPONSE, {
                    "sender": contact_to_wire(self_.self_contact),
                    "record": forged.to_wire()})

        evil = Evil(self.cfg("evil"), None, self.clock)
        await evil.start()
        self.nodes.append(evil)
        finder = self.nodes_[0]
        await finder.ping("127.0.0.1", evil.port)
        resp = await finder._find_value_rpc(evil.self_contact, self.key)
        self.assertIsNone(resp.value)
        self.assertEqual(resp.invalid, 1)
        self.assertGreaterEqual(finder.metrics["invalid_records"], 1)
        # end-to-end: даже если злоумышленник в числе опрошенных, результат корректен
        await evil.bootstrap([("127.0.0.1", self.nodes_[2].port)])
        await finder.lookup(finder.identity.node_id)
        found = await finder.find_value(self.key)
        self.assertEqual(found.record.addresses, self.good.addresses)
        self.assertNotIn(evil.identity.node_id, found.holders)
        self.assertEqual(found.record.node_id, victim.node_id)


class Lifetime(Base):
    async def test_expired_record_is_not_served_and_is_purged(self):
        """E3-6/E3-7: TTL на управляемых часах, очистка по TTL."""
        nodes = await self.network(5)
        pub = nodes[4]
        key = key_of(pub)
        res = (await pub.publish_self())[0]                     # ttl = 60
        finder = next(n for n in nodes if n.identity.node_id not in res.holders)
        self.clock.advance(59)
        self.assertIsNotNone((await finder.find_value(key)).record)
        self.clock.advance(2)                                  # t = +61: срок вышел
        self.assertIsNone((await finder.find_value(key)).record)
        holders = [n for n in nodes if key in n.store]
        self.assertEqual(len(holders), 3)                       # ещё лежат на диске
        for n in nodes:
            await n.maintenance_once()
        self.assertEqual(sum(len(n.store) for n in nodes), 0)   # очищены по TTL
        persisted = (Path(holders[0].cfg.state_dir) / "store.json").read_text()
        self.assertEqual(persisted.strip(), "{}")

    async def test_owner_republishes_at_half_of_ttl(self):
        """E3-7: переопубликование не позже TTL/2; запись живёт дольше исходного TTL."""
        nodes = await self.network(5, publish_self=True)
        pub = nodes[4]
        key = key_of(pub)
        finder = nodes[0]
        self.assertEqual(pub.cfg.republish_every, 30)
        await pub.maintenance_once()                              # первая публикация
        holder_view = lambda: next(                              # noqa: E731
            n.store.get(key, self.clock()) for n in nodes if key in n.store)
        first = holder_view()
        self.clock.advance(20)
        await pub.maintenance_once()                              # < TTL/2: не публикует
        self.assertEqual(holder_view().sequence, first.sequence)
        self.clock.advance(11)                                    # t = +31 >= TTL/2
        await pub.maintenance_once()
        second = holder_view()
        self.assertGreater(second.sequence, first.sequence)
        self.clock.advance(35)                                    # t = +66 > исходного TTL
        self.assertIsNotNone((await finder.find_value(key)).record)

    async def test_background_loop_purges_on_a_node_that_does_not_publish(self):
        """Фоновый цикл узла чистит истёкшие записи и при publish_self=False
        (запуск именно через CLI проверяет tests/test_cli.py)."""
        nodes = await self.network(3)
        pub, holder = nodes[2], nodes[0]
        key = key_of(pub)
        rec = pub.make_own_record()
        self.assertTrue(holder._accept_record(key, rec.to_wire())[0] == "stored")
        self.assertFalse(holder.cfg.publish_self)
        holder.cfg = dataclasses.replace(holder.cfg, maintenance_interval=0.05)
        self.clock.advance(61)                      # срок записи (60 с) истёк
        holder.start_background()
        for _ in range(40):
            await asyncio.sleep(0.05)
            if len(holder.store) == 0:
                break
        self.assertEqual(len(holder.store), 0)

    async def test_store_survives_node_restart(self):
        nodes = await self.network(4)
        pub = nodes[3]
        key = key_of(pub)
        res = (await pub.publish_self())[0]
        holder = next(n for n in nodes if n.identity.node_id in res.holders)
        state_dir = holder.cfg.state_dir
        await holder.stop()
        reborn = Node(self.cfg(holder.cfg.name, state_dir=state_dir), None, self.clock)
        self.assertIsNotNone(reborn.store.get(key, self.clock()))
        self.assertEqual(reborn.identity.node_id, holder.identity.node_id)


class Aliases(Base):
    async def test_alias_is_published_and_resolved_with_normalization(self):
        nodes = await self.network(5)
        alice = nodes[4]
        alice.cfg = dataclasses.replace(alice.cfg, alias="Alice")
        results = await alice.publish_self()
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r.success for r in results))
        found = await nodes[0].resolve_alias("  ALICE ")
        self.assertEqual(found.record.node_id, alice.identity.node_id)
        self.assertEqual(found.record.alias, "alice")

    async def test_second_owner_cannot_take_an_occupied_alias(self):
        nodes = await self.network(6)
        alice, mallory = nodes[4], nodes[5]
        alice.cfg = dataclasses.replace(alice.cfg, alias="alice")
        mallory.cfg = dataclasses.replace(mallory.cfg, alias="ALICE")
        self.assertTrue(all(r.success for r in await alice.publish_self()))
        self.clock.advance(2)
        results = await mallory.publish_self()
        self.assertTrue(results[0].success)                       # собственная запись — можно
        self.assertFalse(results[1].success)                      # чужой псевдоним — нельзя
        self.assertTrue(any("alias_conflict" in why for _, why in results[1].failed))
        found = await nodes[0].resolve_alias("alice")
        self.assertEqual(found.record.node_id, alice.identity.node_id)
        akey = dht_key_for_alias("alice")                    # нигде нет записи самозванца
        owners = {n.store.get(akey, self.clock()).node_id for n in nodes
                  if n.store.get(akey, self.clock()) is not None}
        self.assertEqual(owners, {alice.identity.node_id})

    async def test_alias_key_differs_from_node_key(self):
        nodes = await self.network(2)
        a = nodes[1]
        self.assertNotEqual(key_of(a), dht_key_for_alias("alice"))


if __name__ == "__main__":
    unittest.main()
