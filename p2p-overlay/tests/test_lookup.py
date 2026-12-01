"""E2-6: алгоритм итеративного lookup на симулированной сети (без сокетов)."""
import asyncio
import random
import unittest

from overlay.dht.contact import Contact
from overlay.dht.ids import xor_distance
from overlay.dht.lookup import QueryResponse, iterative_find_node

BITS = 16


def contact(i: int) -> Contact:
    return Contact(i.to_bytes(2, "big"), bytes(32), "sim", i)


class SimNet:
    """Таблицы как в Kademlia: у каждого узла до k=4 контактов из каждого bucket
    (подпространства по старшему отличающемуся биту), выбранных случайно."""

    def __init__(self, n=60, k=4, seed=3):
        rng = random.Random(seed)
        self.ids = rng.sample(range(1, 65_536), n)
        self.known = {}
        for i in self.ids:
            buckets: dict[int, list[int]] = {}
            for j in self.ids:
                if j != i:
                    buckets.setdefault((i ^ j).bit_length() - 1, []).append(j)
            peers = []
            for members in buckets.values():
                peers += rng.sample(members, min(k, len(members)))
            self.known[i] = sorted(peers)
        self.dead: set[int] = set()
        self.in_flight = 0
        self.max_in_flight = 0

    def query_for(self, target: bytes, k=4, delay=0.005):
        async def query(c: Contact) -> QueryResponse:
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
            try:
                await asyncio.sleep(delay)
                if c.port in self.dead:
                    raise asyncio.TimeoutError()
                near = sorted(self.known[c.port],
                              key=lambda j: xor_distance(j.to_bytes(2, "big"), target))
                return QueryResponse([contact(j) for j in near[:k]])
            finally:
                self.in_flight -= 1
        return query


def run(net: SimNet, start: int, target_id: int, **kw):
    target = target_id.to_bytes(2, "big")
    params = dict(local_id=start.to_bytes(2, "big"), target=target,
                  initial=[contact(j) for j in net.known[start][:2]],
                  query=net.query_for(target), k=4, alpha=3, max_iterations=20)
    params.update(kw)
    return asyncio.run(iterative_find_node(**params))


class LookupTests(unittest.TestCase):
    def test_finds_targets_through_intermediate_nodes(self):
        net = SimNet()
        rng = random.Random(1)
        for _ in range(30):
            start, target = rng.sample(net.ids, 2)
            res = run(net, start, target)
            self.assertTrue(res.found, f"{start} -> {target}")
            self.assertEqual(res.closest[0].port, target)

    def test_alpha_limits_parallelism(self):
        net = SimNet()
        run(net, net.ids[0], net.ids[5])
        self.assertLessEqual(net.max_in_flight, 3)
        self.assertGreaterEqual(net.max_in_flight, 2)      # параллелизм реально есть

    def test_timeouts_are_recorded_and_lookup_continues(self):
        net = SimNet()
        start, target = net.ids[0], net.ids[7]
        net.dead = set(random.Random(5).sample(
            [i for i in net.ids if i not in (start, target)], 8))
        failures = []
        res = run(net, start, target, on_failure=failures.append)
        self.assertTrue(res.found)
        self.assertEqual(res.trace["timeouts"], len(failures))
        self.assertTrue(all(c.port in net.dead for c in failures))
        self.assertFalse({c.port for c in res.closest} & net.dead)

    def test_no_initial_contacts(self):
        net = SimNet()
        res = run(net, net.ids[0], net.ids[1], initial=[])
        self.assertFalse(res.found)
        self.assertEqual(res.trace["termination"], "no_candidates")
        self.assertEqual(res.trace["rpc_count"], 0)

    def test_max_iterations_guard(self):
        net = SimNet()
        res = run(net, net.ids[0], net.ids[1], max_iterations=1, alpha=1)
        self.assertEqual(res.trace["iteration_count"], 1)
        self.assertEqual(res.trace["termination"], "max_iterations")

    def test_trace_contents(self):
        net = SimNet()
        res = run(net, net.ids[0], net.ids[9])
        t = res.trace
        for key in ("lookup_id", "initiator", "target", "iterations", "rpc_count",
                    "iteration_count", "timeouts", "errors", "result",
                    "duration_ms", "termination", "discovered"):
            self.assertIn(key, t)
        self.assertEqual(t["rpc_count"], sum(len(i["queried"]) for i in t["iterations"]))
        self.assertEqual(t["iteration_count"], len(t["iterations"]))
        self.assertTrue(all(len(i["queried"]) <= 3 for i in t["iterations"]))
        self.assertEqual(t["termination"], "converged")

    def test_each_node_queried_at_most_once(self):
        net = SimNet()
        res = run(net, net.ids[0], net.ids[3])
        ids = [q["id"] for it in res.trace["iterations"] for q in it["queried"]]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()
