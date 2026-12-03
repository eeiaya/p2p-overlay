"""E3-6, E3-7: хранилище записей: монотонность версий, TTL, конфликты, диск."""
import dataclasses
import json
import tempfile
import unittest
from pathlib import Path

from overlay.dht.record import NodeRecord, RecordError, validate_record
from overlay.dht.store import (
    ALIAS_CONFLICT, ROLLBACK, STALE, STORE_FULL, PutStatus, RecordStore,
)
from overlay.identity.identity import Identity

T0 = 1_700_000_000
KEY = bytes(range(32))
KEY2 = bytes(range(1, 33))
ALICE = Identity.from_seed(bytes(range(32)))
BOB = Identity.from_seed(bytes(range(1, 33)))


def rec(ident=ALICE, seq=1, issued=T0, ttl=60, addr="127.0.0.1:9001", alias=""):
    return NodeRecord.create(ident, [addr], seq, issued, ttl, alias)


class Monotonicity(unittest.TestCase):
    def setUp(self):
        self.s = RecordStore()

    def test_store_get_and_duplicate(self):
        r = rec()
        self.assertEqual(self.s.put(KEY, r, T0).status, PutStatus.STORED)
        self.assertEqual(self.s.get(KEY, T0), r)
        res = self.s.put(KEY, r, T0)
        self.assertEqual(res.status, PutStatus.DUPLICATE)
        self.assertTrue(res.ok)
        self.assertEqual(len(self.s), 1)

    def test_newer_sequence_replaces(self):
        self.s.put(KEY, rec(seq=1), T0)
        self.assertEqual(self.s.put(KEY, rec(seq=2), T0).status, PutStatus.STORED)
        self.assertEqual(self.s.get(KEY, T0).sequence, 2)

    def test_rollback_is_rejected_and_current_kept(self):
        self.s.put(KEY, rec(seq=5), T0)
        res = self.s.put(KEY, rec(seq=4), T0)
        self.assertEqual((res.status, res.reason), (PutStatus.REJECTED, ROLLBACK))
        self.assertFalse(res.ok)
        self.assertEqual(self.s.get(KEY, T0).sequence, 5)

    def test_rollback_rejected_even_with_later_issue_time(self):
        self.s.put(KEY, rec(seq=5, issued=T0), T0)
        res = self.s.put(KEY, rec(seq=4, issued=T0 + 30), T0 + 30)
        self.assertEqual(res.reason, ROLLBACK)

    def test_equal_sequence_converges_in_any_order(self):
        a = rec(seq=5, addr="10.0.0.1:1")
        b = rec(seq=5, addr="10.0.0.2:1")
        s1, s2 = RecordStore(), RecordStore()
        s1.put(KEY, a, T0); r1 = s1.put(KEY, b, T0)
        s2.put(KEY, b, T0); r2 = s2.put(KEY, a, T0)
        self.assertEqual(s1.get(KEY, T0), s2.get(KEY, T0))
        self.assertIn(STALE, (r1.reason, r2.reason))

    def test_other_owner_cannot_take_occupied_key(self):
        self.s.put(KEY, rec(alias="alice"), T0)
        res = self.s.put(KEY, rec(BOB, seq=99, alias="alice"), T0)
        self.assertEqual((res.status, res.reason), (PutStatus.REJECTED, ALIAS_CONFLICT))
        self.assertEqual(self.s.get(KEY, T0).node_id, ALICE.node_id)

    def test_key_is_freed_after_owner_record_expires(self):
        self.s.put(KEY, rec(alias="alice", ttl=60), T0)
        res = self.s.put(KEY, rec(BOB, alias="alice", issued=T0 + 61), T0 + 61)
        self.assertEqual(res.status, PutStatus.STORED)
        self.assertEqual(self.s.get(KEY, T0 + 61).node_id, BOB.node_id)

    def test_limit_on_record_count(self):
        s = RecordStore(max_records=1)
        s.put(KEY, rec(), T0)
        self.assertEqual(s.put(KEY2, rec(BOB), T0).reason, STORE_FULL)
        self.assertEqual(s.put(KEY, rec(seq=2), T0).status, PutStatus.STORED)  # обновление можно


class Expiry(unittest.TestCase):
    def test_expired_record_is_not_returned(self):
        s = RecordStore()
        s.put(KEY, rec(ttl=60), T0)                       # expires_at = T0 + 60
        self.assertIsNotNone(s.get(KEY, T0 + 59))
        self.assertIsNone(s.get(KEY, T0 + 60))
        self.assertIsNone(s.get(KEY, T0 + 600))
        self.assertEqual(len(s), 1)                       # ещё не очищена

    def test_purge_removes_only_expired_and_reports_them(self):
        s = RecordStore()
        s.put(KEY, rec(ttl=30), T0)
        s.put(KEY2, rec(BOB, ttl=120), T0)
        self.assertEqual(s.purge(T0 + 29), [])
        gone = s.purge(T0 + 30)
        self.assertEqual([k for k, _ in gone], [KEY])
        self.assertEqual(len(s), 1)
        self.assertIsNotNone(s.get(KEY2, T0 + 30))

    def test_new_publication_after_expiry_is_accepted(self):
        s = RecordStore()
        s.put(KEY, rec(seq=10, ttl=30), T0)
        res = s.put(KEY, rec(seq=11, issued=T0 + 40), T0 + 40)
        self.assertEqual(res.status, PutStatus.STORED)


class Persistence(unittest.TestCase):
    def validator(self, now):
        return lambda key, r: validate_record(r, now=now)

    def test_survives_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "store.json"
            s = RecordStore(path)
            s.put(KEY, rec(seq=3), T0)
            s2 = RecordStore(path)
            self.assertEqual(s2.load(self.validator(T0 + 1), 256), 0)
            self.assertEqual(s2.get(KEY, T0 + 1).sequence, 3)

    def test_expired_and_tampered_entries_are_dropped_on_load(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "store.json"
            s = RecordStore(path)
            s.put(KEY, rec(ttl=10), T0)
            s.put(KEY2, rec(BOB, ttl=100), T0)
            data = json.loads(path.read_text())
            data[KEY2.hex()]["addresses"] = ["6.6.6.6:666"]      # подмена на диске
            path.write_text(json.dumps(data))
            s2 = RecordStore(path)
            self.assertEqual(s2.load(self.validator(T0 + 50), 256), 2)
            self.assertEqual(len(s2), 0)

    def test_garbage_file_means_empty_store(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "store.json"
            path.write_text("{not json")
            s = RecordStore(path)
            self.assertEqual(s.load(self.validator(T0), 256), 0)
            self.assertEqual(len(s), 0)


if __name__ == "__main__":
    unittest.main()
