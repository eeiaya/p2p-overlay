"""E2-3, E2-4: XOR-метрика, k-bucket, LRU-политика (чистая таблица, без сети)."""
import json
import random
import unittest

from overlay.dht.contact import Contact
from overlay.dht.ids import bucket_index, sort_by_distance, xor_distance
from overlay.dht.routing import ObserveStatus, RoutingTable


def nid(n: int) -> bytes:
    return n.to_bytes(32, "big")


def mk(n: int) -> Contact:
    return Contact(nid(n), bytes(32), "127.0.0.1", 1000 + n)


class MetricVectors(unittest.TestCase):
    def test_xor_distance(self):
        self.assertEqual(xor_distance(nid(5), nid(5)), 0)
        self.assertEqual(xor_distance(nid(1), nid(3)), 2)
        self.assertEqual(xor_distance(nid(0b1010), nid(0b0110)), 0b1100)
        self.assertEqual(xor_distance(nid(7), nid(2)), xor_distance(nid(2), nid(7)))

    def test_bucket_index(self):
        self.assertEqual(bucket_index(nid(0), nid(1)), 0)
        self.assertEqual(bucket_index(nid(0), nid(2)), 1)
        self.assertEqual(bucket_index(nid(0), nid(3)), 1)
        self.assertEqual(bucket_index(nid(0), nid(255)), 7)
        self.assertEqual(bucket_index(nid(0), nid(1 << 255)), 255)
        with self.assertRaises(ValueError):
            bucket_index(nid(9), nid(9))

    def test_sort_by_distance_vector(self):
        # расстояния до 5: 4->1, 7->2, 1->4, 13->8
        ids = [nid(13), nid(1), nid(7), nid(4)]
        self.assertEqual(sort_by_distance(ids, nid(5)), [nid(4), nid(7), nid(1), nid(13)])


class BucketTests(unittest.TestCase):
    def setUp(self):
        self.t = RoutingTable(nid(0), k=3)      # ids 4..7 -> bucket 2

    def test_self_and_duplicates_not_stored(self):
        self.assertEqual(self.t.observe(mk(0)).status, ObserveStatus.SELF)
        self.assertEqual(len(self.t), 0)
        self.assertEqual(self.t.observe(mk(4)).status, ObserveStatus.ADDED)
        self.assertEqual(self.t.observe(mk(4)).status, ObserveStatus.UPDATED)
        self.assertEqual(len(self.t), 1)

    def test_capacity_limit(self):
        for n in (4, 5, 6):
            self.assertEqual(self.t.observe(mk(n)).status, ObserveStatus.ADDED)
        res = self.t.observe(mk(7))
        self.assertEqual(res.status, ObserveStatus.FULL)
        self.assertEqual(res.lru.node_id, nid(4))
        self.assertEqual(len(self.t), 3)
        self.assertNotIn(nid(7), self.t)

    def test_lru_order_follows_recent_observation(self):
        for n in (4, 5, 6):
            self.t.observe(mk(n))
        self.t.observe(mk(4))                   # 4 стал самым свежим
        self.assertEqual(self.t.observe(mk(7)).lru.node_id, nid(5))

    def test_live_lru_is_kept(self):
        """E2-4, сценарий 1: LRU ответил на PING -> остаётся, новичок отброшен."""
        for n in (4, 5, 6):
            self.t.observe(mk(n))
        res = self.t.observe(mk(7))
        self.t.keep_lru(res.lru.node_id)
        ids = {c.node_id for c in self.t.all_contacts()}
        self.assertEqual(ids, {nid(4), nid(5), nid(6)})
        self.assertEqual(self.t.observe(mk(7)).lru.node_id, nid(5))  # 4 теперь свежий

    def test_dead_lru_is_replaced(self):
        """E2-4, сценарий 2: LRU не ответил -> заменяется новым контактом."""
        for n in (4, 5, 6):
            self.t.observe(mk(n))
        res = self.t.observe(mk(7))
        self.assertTrue(self.t.replace(res.lru.node_id, mk(7)))
        ids = {c.node_id for c in self.t.all_contacts()}
        self.assertEqual(ids, {nid(5), nid(6), nid(7)})

    def test_closest_sorted_limited_and_excludes(self):
        for n in (1, 2, 3, 4, 5, 6):
            self.t.observe(mk(n))
        got = [c.node_id for c in self.t.closest(nid(5), 3)]
        self.assertEqual(got, [nid(5), nid(4), nid(6)])     # d = 0, 1, 3
        got = [c.node_id for c in self.t.closest(nid(5), 3, exclude={nid(5)})]
        self.assertEqual(got, [nid(4), nid(6), nid(1)])     # d = 1, 3, 4

    def test_remove(self):
        self.t.observe(mk(4))
        self.assertTrue(self.t.remove(nid(4)))
        self.assertFalse(self.t.remove(nid(4)))

    def test_bucket_capacity_never_exceeded_random(self):
        rng = random.Random(7)
        table = RoutingTable(rng.randbytes(2), k=4, id_bits=16)
        for _ in range(500):
            table.observe(Contact(rng.randbytes(2), bytes(32), "h", 1))
        for b in table.export()["buckets"]:
            self.assertLessEqual(b["size"], 4)
            self.assertEqual(b["capacity"], 4)
        self.assertEqual(table.export()["total"], len(table))

    def test_export_is_json_with_buckets(self):
        for n in (1, 4, 5):
            self.t.observe(mk(n))
        data = json.loads(json.dumps(self.t.export()))
        self.assertEqual(data["total"], 3)
        self.assertEqual([b["index"] for b in data["buckets"]], [0, 2])


if __name__ == "__main__":
    unittest.main()
