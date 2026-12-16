"""E2-2, E2-4, E2-5, E2-6, E2-7: реальные узлы по TCP на localhost."""
import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from overlay.config import Config
from overlay.security.pki import LabCA
from overlay.dht.contact import Contact
from overlay.dht.ids import bucket_index, xor_distance
from overlay.identity.identity import Identity
from overlay.node import Node, RpcError
from overlay.protocol.messages import Flags, MsgType
from overlay.protocol.wire import contact_to_wire
from overlay.transport.endpoint import Endpoint
from overlay.transport.framing import Frame


class Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ca = LabCA()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.nodes: list[Node] = []

    async def asyncTearDown(self):
        for n in self.nodes:
            await n.stop()
        self._tmp.cleanup()

    def cfg(self, name, **kw) -> Config:
        base = dict(name=name, host="127.0.0.1", port=0,
                    state_dir=str(self.tmp / name), request_timeout=1.0,
                    connect_timeout=1.0, dump_table=False, trace_lookups=False)
        base.update(kw)
        cfg = Config(**base)
        self.ca.issue(cfg)
        return cfg

    async def spawn(self, name, identity=None, node_cls=Node, **kw) -> Node:
        if identity is not None:  # фиксированные ключи сценария LRU
            identity._save(self.tmp / name / "identity.key")
        node = node_cls(self.cfg(name, **kw), identity)
        await node.start()
        self.nodes.append(node)
        return node


class RpcTests(Base):
    async def test_ping_teaches_both_sides(self):
        a, b = await self.spawn("a"), await self.spawn("b")
        res = await a.ping("127.0.0.1", b.port)
        await a.settle(); await b.settle()
        self.assertEqual(res.contact.node_id, b.identity.node_id)
        self.assertIn(b.identity.node_id, a.table)
        self.assertIn(a.identity.node_id, b.table)
        self.assertGreater(res.rtt, 0)

    async def test_find_node_limit_and_xor_order(self):
        m = await self.spawn("m", node_id_bits=16, find_node_limit=3)
        c = await self.spawn("c", node_id_bits=16)
        for _ in range(40):
            i = Identity.generate(16)
            m.table.observe(Contact(i.node_id, i.public_key, "127.0.0.1", 9))
        self.assertGreaterEqual(len(m.table), 6)
        target = bytes.fromhex("1234")
        # Ожидание считаем ДО запроса: после ответа m проверит отправителя
        # и может вытеснить недоступный выдуманный контакт из полной корзины.
        expected = m.table.closest(target, 3, exclude={c.identity.node_id})
        resp = await c.find_node(m.self_contact, target)
        await m.settle()
        self.assertLessEqual(len(resp.contacts), 3)
        self.assertEqual(len(resp.contacts), 3)
        dists = [xor_distance(x.node_id, target) for x in resp.contacts]
        self.assertEqual(dists, sorted(dists))
        self.assertEqual([x.node_id for x in resp.contacts],
                         [x.node_id for x in expected])

    async def test_forged_contact_in_response_is_rejected(self):
        a, d = await self.spawn("a"), await self.spawn("d")
        victim = Identity.generate()
        other = Identity.generate()
        fine = Contact(victim.node_id, victim.public_key, "127.0.0.1", 9)
        forged = Contact(other.node_id, victim.public_key, "127.0.0.1", 9)

        class Evil(Node):
            def _contacts_for_response(self, target, requester_id):
                return [fine, forged]

        evil = await self.spawn("evil", node_cls=Evil)
        res = await a.ping("127.0.0.1", evil.port)
        resp = await a.find_node(res.contact, bytes(32))
        self.assertEqual([c.node_id for c in resp.contacts], [victim.node_id])
        self.assertEqual(resp.invalid, 1)
        self.assertNotIn(other.node_id, a.table)

    async def test_bad_payloads_get_error_and_node_survives(self):
        a = await self.spawn("a")
        ep = Endpoint(self.cfg("probe"))
        conn = await ep.connect("127.0.0.1", a.port)
        for ftype, payload in [(MsgType.PING, b"garbage"),
                               (MsgType.PING, b'{"sender": 5}'),
                               (MsgType.FIND_NODE_REQUEST, b'{"target": "zz"}'),
                               (MsgType.STORE_REQUEST, b"{}")]:
            resp = await conn.request(ftype, payload)
            self.assertEqual(resp.type, MsgType.ERROR, ftype)
            self.assertTrue(resp.flags & Flags.ERROR)
        b = await self.spawn("b")
        await b.ping("127.0.0.1", a.port)           # узел жив
        await conn.close(); await ep.stop()

    async def test_ping_with_wrong_nodeid_binding_is_rejected(self):
        a = await self.spawn("a")
        victim, other = Identity.generate(), Identity.generate()
        forged = Contact(other.node_id, victim.public_key, "127.0.0.1", 1)
        ep = Endpoint(self.cfg("probe"))
        conn = await ep.connect("127.0.0.1", a.port)
        from overlay.protocol.wire import encode_body
        resp = await conn.request(
            MsgType.PING, encode_body({"sender": contact_to_wire(forged)}))
        self.assertEqual(resp.type, MsgType.ERROR)
        await a.settle()
        self.assertEqual(len(a.table), 0)
        await conn.close(); await ep.stop()


class LruTests(Base):
    """E2-4: сценарии с реальными узлами; 8-битные NodeID, k = 2."""

    async def asyncSetUp(self):
        def ident_in_bucket(local_id, idx, avoid):
            while True:
                i = Identity.generate(8)
                if (i.node_id not in avoid and i.node_id != local_id
                        and bucket_index(local_id, i.node_id) == idx):
                    return i
        t_id = Identity.generate(8)
        used = {t_id.node_id}
        ids = []
        for _ in range(3):
            i = ident_in_bucket(t_id.node_id, 7, used)
            used.add(i.node_id)
            ids.append(i)
        kw = dict(node_id_bits=8, k_bucket_size=2)
        self.t = await self.spawn("t", t_id, **kw)
        self.a, self.b, self.c = [await self.spawn(n, i, **kw)
                                  for n, i in zip("abc", ids)]
        self.t.table.observe(self.a.self_contact)      # a — LRU
        self.t.table.observe(self.b.self_contact)

    def members(self):
        return {c.node_id for c in self.t.table.all_contacts()}

    async def test_live_lru_is_kept_after_ping(self):
        status = await self.t.observe(self.c.self_contact)
        self.assertEqual(status.value, "full")
        self.assertEqual(self.members(),
                         {self.a.identity.node_id, self.b.identity.node_id})
        # a стал самым свежим: следующий кандидат на проверку — b
        res = self.t.table.observe(self.c.self_contact)
        self.assertEqual(res.lru.node_id, self.b.identity.node_id)

    async def test_dead_lru_is_replaced_by_new_contact(self):
        await self.a.stop()                             # LRU недоступен
        await self.t.observe(self.c.self_contact)
        self.assertEqual(self.members(),
                         {self.b.identity.node_id, self.c.identity.node_id})


class LookupTests(Base):
    async def test_target_found_through_intermediate_node(self):
        a, b, c = await self.spawn("a"), await self.spawn("b"), await self.spawn("c")
        await a.ping("127.0.0.1", b.port)
        await b.ping("127.0.0.1", c.port)
        await a.settle(); await b.settle()
        self.assertNotIn(c.identity.node_id, a.table)   # цель инициатору неизвестна
        res = await a.lookup(c.identity.node_id)
        await a.settle()
        self.assertTrue(res.found)
        self.assertEqual(res.trace["found_via"], b.identity.node_id.hex())
        self.assertIn(c.identity.node_id, a.table)      # узнали через b
        self.assertGreaterEqual(res.trace["iteration_count"], 2)

    async def test_lookup_trace_written_to_jsonl(self):
        a = await self.spawn("a", trace_lookups=True)
        b = await self.spawn("b")
        await a.ping("127.0.0.1", b.port)
        await a.lookup(b.identity.node_id)
        lines = (Path(a.cfg.state_dir) / "lookups.jsonl").read_text().splitlines()
        trace = json.loads(lines[-1])
        self.assertEqual(trace["target"], b.identity.node_id.hex())
        self.assertTrue(trace["result"]["found"])

    async def test_table_dump_is_valid_json(self):
        a = await self.spawn("a", dump_table=True)
        b = await self.spawn("b")
        await a.ping("127.0.0.1", b.port)
        await a.stop()
        data = json.loads((Path(a.cfg.state_dir) / "routing_table.json").read_text())
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["k"], 4)
        self.assertEqual(data["buckets"][0]["capacity"], 4)


class BootstrapTests(Base):
    async def test_join_without_center_seed_can_be_stopped(self):
        """E2-7: 5 узлов; после присоединения seed останавливается."""
        seed = await self.spawn("n1")
        joined = []
        for i in range(2, 6):
            n = await self.spawn(f"n{i}", seeds=(("127.0.0.1", seed.port),))
            await n.bootstrap()
            joined.append(n)
        await seed.stop()                                # остановка seed
        # контрольный поиск: n5 ищет n2, seed больше недоступен
        res = await joined[3].lookup(joined[0].identity.node_id)
        self.assertTrue(res.found)
        self.assertNotIn(seed.identity.node_id.hex(), res.trace["result"]["closest"])
        # новый узел присоединяется через НЕ-seed узел и тоже находит цель
        newcomer = await self.spawn("n6", seeds=(("127.0.0.1", joined[1].port),))
        await newcomer.bootstrap()
        res2 = await newcomer.lookup(joined[2].identity.node_id)
        self.assertTrue(res2.found)

    async def test_bootstrap_fills_tables(self):
        seed = await self.spawn("n1")
        nodes = []
        for i in range(2, 6):
            n = await self.spawn(f"n{i}", seeds=(("127.0.0.1", seed.port),))
            await n.bootstrap()
            nodes.append(n)
        for n in nodes:
            self.assertGreaterEqual(len(n.table), 2)

    async def test_bootstrap_without_reachable_seed_fails_cleanly(self):
        from overlay.node import BootstrapError
        n = await self.spawn("n", seeds=(("127.0.0.1", 1),),
                             bootstrap_retries=1, bootstrap_retry_delay=0.05)
        with self.assertRaises(BootstrapError):
            await n.bootstrap()


if __name__ == "__main__":
    unittest.main()
