"""Этап 5. Отрицательные тесты и настоящий обмен через TCP на localhost."""
import asyncio
import dataclasses
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from overlay.app.console import command
from overlay.app.messages import History

from overlay.config import Config, load_config
from overlay.dht.contact import Contact
from overlay.node import Node
from overlay.protocol.messages import Flags, MsgType as M
from overlay.protocol.wire import encode_body
from overlay.security.pki import prepare_group
from overlay.security.tls import AuthenticationError
from overlay.tunnel.end_to_end import EndToEnd
from overlay.tunnel.route import Plan, TunnelError
from overlay.tunnel.router import State


class RouteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        cfgs = [Config(name=x, state_dir=str(self.root / x), port=9100+i) for i, x in enumerate("abcd")]
        prepare_group(cfgs)
        self.nodes = [Node(c) for c in cfgs]
        self.route = [Contact(n.identity.node_id, n.identity.public_key, n.cfg.host, n.cfg.port)
                      for n in self.nodes]
        self.cfg = self.nodes[0].cfg
        self.plan = Plan.create(self.route, self.cfg)

    def test_config_preserves_stage4_parameters(self):
        cfg = load_config(Path(__file__).resolve().parents[1] / "config/node1.toml")
        self.assertEqual((cfg.k_bucket_size, cfg.alpha, cfg.replication_factor), (4, 3, 3))
        self.assertEqual(cfg.relay_count, 2)
        for kw in (dict(relay_count=1), dict(max_hops=2), dict(tunnel_ttl=0),
                   dict(tunnel_timeout=float("nan")), dict(max_message_bytes=65536)):
            with self.assertRaises(ValueError):
                dataclasses.replace(cfg, **kw)

    def test_hop_count_and_loops(self):
        a,b,c,d = self.route
        for route in ((a,d), (a,b,d), (a,b,b,d), (a,b,c,a),
                      (a,b,dataclasses.replace(c, port=b.port),d)):
            with self.assertRaises(TunnelError):
                Plan.create(route, self.cfg)
        with self.assertRaises(TunnelError):
            dataclasses.replace(self.plan, max_hops=2).validate(self.cfg)

    def test_only_configured_subnets_permitted(self):
        changed = [*self.route[:-1], dataclasses.replace(self.route[-1], host="192.0.2.9")]
        with self.assertRaises(TunnelError):
            Plan.create(changed, self.cfg)
        cfg = dataclasses.replace(self.cfg, tunnel_networks=("127.0.0.0/8", "192.0.2.0/24"))
        Plan.create(changed, cfg)

    def test_expired_excessive_or_invalid_ttl(self):
        for end in (None, True, 0, int(time.time()*1000)+9999999):
            with self.assertRaises(TunnelError):
                dataclasses.replace(self.plan, expires_ms=end).validate(self.cfg)

    def test_proof_chain_binds_route_and_tunnel_id(self):
        proofs = []
        for n in self.nodes:
            proofs = self.plan.sign(n.identity, proofs)
        plan = Plan.parse(self.plan.wire(), self.cfg)
        plan.verify(proofs, 4)
        for altered in (proofs[:-1], proofs[::-1], proofs[:2]+["00"*64]+proofs[3:]):
            with self.assertRaises(TunnelError):
                plan.verify(altered, 4)
        with self.assertRaises(TunnelError):
            Plan.create(self.route, self.cfg).verify(proofs, 4)

    def test_offline_history_is_persistent_and_scoped_by_sender(self):
        history = History(self.root)
        def store(sender, body):
            return History(self.root).save("in", sender, "01", body, "a", [], "received")
        self.assertTrue(store("bob", "hello"))
        self.assertFalse(store("bob", "hello"))
        with self.assertRaises(ValueError):
            store("bob", "changed")
        self.assertTrue(store("alice", "hello"))
        self.assertEqual(len(history.read()), 2)


class LiveNetwork(unittest.IsolatedAsyncioTestCase):
    async def network(self, count=6, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        configs = [Config(name=f"n{i}", alias=f"member{i}", port=0,
                          state_dir=str(Path(tmp.name) / str(i)), dump_table=False,
                          trace_lookups=False, **kw) for i in range(count)]
        prepare_group(configs)
        self.nodes = [Node(c) for c in configs]
        self.addAsyncCleanup(self.cleanup)
        self.a, self.b = self.nodes[-2:]
        self.alias = self.b.cfg.alias
        for i, node in enumerate(self.nodes):
            await node.start()
            if i:
                await node.bootstrap([self.nodes[0].self_contact.addr])
        publication = await self.b.publish_self()
        self.assertTrue(all(r.success for r in publication))
        self.by_id = {n.identity.node_id.hex(): n for n in self.nodes}

    async def cleanup(self):
        await asyncio.gather(*(n.stop() for n in self.nodes))

    def events(self, node):
        return [json.loads(x) for x in (node.state_path/"tunnels.jsonl").read_text().splitlines()]

    async def test_no_spare_after_failure(self):
        await self.network(count=4)
        s = await self.a.build_tunnel(self.alias)
        await self.by_id[s["route"][1]].stop()
        with self.assertRaises(TunnelError):
            await self.a.send_via_tunnel(s["tunnel_id"], "отказ без резерва")
        self.assertIsNone(self.a.tunnels.active)
        self.assertEqual(self.b.message_history(), [])
        self.assertEqual(self.a.message_history()[-1]["status"], "unconfirmed")

    async def test_inner_tls_rejects_wrong_endpoint_from_same_ca(self):
        await self.network()
        plan = Plan.create([self.a.self_contact, self.nodes[0].self_contact,
                            self.nodes[1].self_contact, self.b.self_contact], self.a.cfg)
        sender = self.a.tunnels._inner(plan, server=False)
        impostor = self.nodes[2].tunnels._inner(plan, server=True)

        async def exchange(data):
            return impostor.respond(data, lambda *_: self.fail("unexpected plaintext"))

        with self.assertRaisesRegex(AuthenticationError, "unexpected peer NodeID"):
            await sender.open(exchange)
        self.assertFalse(sender.ready)

    async def test_real_route_e2e_and_reuse(self):
        await self.network()
        seen = {}
        def observe(s, data, reverse):
            seen.setdefault((s.index,reverse), []).append(data)
        for node in self.nodes:
            node.tunnels.observe_tls = observe
        text = "Сквозная передача. STAGE5_MESSAGE_cdc191"
        first = await self.a.send_message(self.alias, text)
        warm = await self.a.send_message(self.b.identity.node_id.hex(), "Второе сообщение")
        self.assertTrue(first["first_message"])
        self.assertFalse(warm["first_message"])
        self.assertEqual(first["tunnel_id"], warm["tunnel_id"])
        self.assertEqual(first["confirmed"], first["route"])
        self.assertEqual(len(set(first["route"])), 4)
        self.assertEqual(first["ack"], "APP_ACK")
        self.assertEqual(first["tls"], "TLSv1.3")
        self.assertNotEqual(first["message_id"], warm["message_id"])
        self.assertIn("find_value", [t["kind"] for t in self.a.lookup_traces])
        for reverse in [False, True]:
            self.assertEqual(seen[1,reverse], seen[2,reverse])
            self.assertGreaterEqual(len(seen[1,reverse]), 4)
            self.assertNotIn(text.encode(), b"".join(seen[1,reverse]))
        for peer in first["route"][1:-1]:
            relay = self.by_id[peer]
            segment = relay.tunnels.segments[first["tunnel_id"]]
            self.assertIsNone(segment.inner)
            self.assertEqual(relay.message_history(), [])
            self.assertNotIn("STAGE5_MESSAGE", str(self.events(relay)))
        self.assertEqual(self.b.message_history()[0]["text"], text)
        self.assertEqual(len(self.a.message_history()), 2)
        self.assertTrue(all(x["status"] == "delivered" for x in self.a.message_history()))

    async def test_loss_of_ack_after_acceptance_does_not_duplicate(self):
        await self.network()
        initial = await self.a.build_tunnel(self.alias)
        forward = self.b.tunnels.transfer
        lost = False

        async def lose_once(s, data):
            nonlocal lost
            answer = await forward(s, data)
            if not lost and self.b.message_history():
                lost = True
                raise TunnelError("ACK lost")
            return answer

        with patch.object(self.b.tunnels, "transfer", lose_once):
            result = await self.a.send_via_tunnel(initial["tunnel_id"], "Записать один раз")
        self.assertTrue(lost)
        self.assertEqual(result["attempts"], 2)
        self.assertNotEqual(result["tunnel_id"], initial["tunnel_id"])
        self.assertEqual([x["message_id"] for x in self.b.message_history()], [result["message_id"]])
        self.assertIn("DUPLICATE", [e["event"] for e in self.events(self.b)])

    async def test_relay_cannot_change_text(self):
        await self.network()
        initial = await self.a.build_tunnel(self.alias)
        relay = self.by_id[initial["route"][1]]
        forward = relay.tunnels.exchange
        tampered = False

        async def corrupt(s, data):
            nonlocal tampered
            if not tampered:
                tampered = True
                data = data[:-1] + bytes([data[-1] ^ 1])
            return await forward(s, data)

        with patch.object(relay.tunnels, "exchange", corrupt):
            receipt = await self.a.send_via_tunnel(initial["tunnel_id"], "Оригинал")
        self.assertTrue(tampered)
        self.assertEqual(receipt["attempts"], 2)
        self.assertNotEqual(receipt["tunnel_id"], initial["tunnel_id"])
        self.assertEqual([r["text"] for r in self.b.message_history()], ["Оригинал"])
        self.assertEqual(self.b.message_history()[0]["tunnel_id"], receipt["tunnel_id"])

    async def test_real_second_hop_failure_and_states(self):
        await self.network()
        first = await self.a.send_message(self.alias, "До")
        victim = first["route"][2]
        await self.by_id[victim].stop()
        result = await self.a.send_via_tunnel(first["tunnel_id"], "После")
        self.assertNotIn(victim, result["route"])
        self.assertNotEqual(result["tunnel_id"], first["tunnel_id"])
        self.assertEqual([x["text"] for x in self.b.message_history()], ["До","После"])
        events = [e["event"] for e in self.events(self.a) if e["tunnel_id"] == first["tunnel_id"]]
        self.assertEqual([e for e in events if e in State.__members__], list(State))

    async def test_idle_heartbeat_replaces_failed_first_relay(self):
        await self.network(heartbeat_interval=0.12)
        first = await self.a.build_tunnel(self.alias)
        victim = first["route"][1]
        await self.by_id[victim].stop()
        async with asyncio.timeout(5):
            while not (self.a.tunnels.active and self.a.tunnels.active.tid != first["tunnel_id"]):
                await asyncio.sleep(.03)
        fresh = self.a.tunnels.active
        self.assertNotIn(victim, fresh.plan.ids)
        self.assertEqual(self.b.message_history(), [])
        receipt = await self.a.send_via_tunnel(fresh.tid, "После проверки связи")
        self.assertEqual(receipt["attempts"], 1)

    async def test_ttl_expires(self):
        await self.network(tunnel_ttl=1.0, heartbeat_interval=.15)
        first = await self.a.build_tunnel(self.alias)
        async with asyncio.timeout(4):
            while any(first["tunnel_id"] in n.tunnels.segments for n in self.nodes):
                await asyncio.sleep(.05)
        with self.assertRaises(TunnelError):
            await self.a.send_via_tunnel(first["tunnel_id"], "old")
        self.assertEqual(self.b.message_history(), [])

    async def test_close_releases_all_segments(self):
        await self.network()
        s = await self.a.build_tunnel(self.alias)
        await self.a.close_tunnel(s["tunnel_id"])
        self.assertTrue(all(s["tunnel_id"] not in n.tunnels.segments for n in self.nodes))
        with self.assertRaises(TunnelError):
            await self.a.send_via_tunnel(s["tunnel_id"], "old")
        self.assertEqual(self.b.message_history(), [])

    async def test_no_direct_fallback_when_only_one_relay(self):
        await self.network(count=3)
        with self.assertRaises(TunnelError):
            await self.a.send_message(self.alias, "не отправлять напрямую")
        self.assertFalse(self.b.message_history())
        self.assertEqual(self.a.message_history()[0]["status"], "failed")

    async def test_receiving_direct_app_is_forbidden(self):
        await self.network()
        conn = await self.a._connection_to(*self.b.self_contact.addr, self.b.self_contact)
        answer = await conn.request(M.APP_MESSAGE, b"direct")
        self.assertEqual(answer.type, M.ERROR)
        self.assertTrue(answer.flags & Flags.ERROR)
        self.assertEqual(self.b.message_history(), [])

    async def test_forged_build_and_wrong_incoming_channel(self):
        await self.network()
        info = await self.a.build_tunnel(self.alias)
        first = self.by_id[info["route"][1]]
        conn = await self.a._connection_to(*first.self_contact.addr)
        tid = bytes.fromhex(info["tunnel_id"])
        for kind in (M.TUNNEL_DATA, M.TUNNEL_CLOSE):
            response = await conn.request(kind, tid)
            self.assertEqual(response.type, M.ERROR)
        plan = self.a.tunnels.active.plan
        for p,proofs in ((plan,self.a.tunnels.active.proofs[:1]),
                         (Plan.create(plan.route, self.a.cfg), ["00"*64])):
            response = await conn.request(M.TUNNEL_BUILD,
                                          encode_body(dict(plan=p.wire(), proofs=proofs)))
            self.assertEqual(response.type, M.TUNNEL_BUILD_FAIL)
        self.assertEqual((await self.a.send_via_tunnel(info["tunnel_id"], "ok"))["ack"], "APP_ACK")

    async def test_corrupt_delivery_ack_is_not_success(self):
        await self.network()
        with patch.object(EndToEnd, "request", return_value=b"wrong"):
            with self.assertRaises(TunnelError):
                await self.a.send_message(self.alias, "ACK?")
        self.assertEqual(self.a.message_history()[-1]["status"], "unconfirmed")

    async def test_unknown_recipient_empty_text_and_size_limit(self):
        await self.network(max_message_bytes=10)
        for text in ("", "  ", "д"*6):
            with self.assertRaises(ValueError):
                await self.a.send_message(self.alias, text)
        with self.assertRaises(TunnelError):
            await self.a.send_message("no-such-alias", "test")
        self.assertFalse(self.b.message_history())
        await self.a.send_message(self.alias, "д"*5)
        self.assertEqual(self.b.message_history()[0]["text"], "д"*5)

    async def test_parallel_sends_share_one_tunnel_and_handle_multiple_records(self):
        await self.network(max_message_bytes=32768, relay_count=3)
        messages = ["Я"*15000] + [str(n) for n in range(5)]
        info = await self.a.build_tunnel(self.alias)
        tasks = [self.a.send_via_tunnel(info["tunnel_id"], text) for text in messages]
        result = await asyncio.gather(*tasks)
        self.assertEqual({r["relay_count"] for r in result}, {3})
        self.assertEqual({r["tunnel_id"] for r in result}, {info["tunnel_id"]})
        self.assertEqual([r["text"] for r in self.b.message_history()], messages)

    async def test_console_commands_and_reverse_direction(self):
        await self.network()
        await command(self.a, "publish")
        await command(self.a, "build " + self.alias)
        await command(self.a, "say Привет!")
        await command(self.b, "send " + self.a.identity.node_id.hex() + " Ответ")
        history = await command(self.a, "history")
        self.assertEqual([r["text"] for r in history], ["Привет!", "Ответ"])
        self.assertIsNone((await command(self.a, "close"))["tunnel"])
