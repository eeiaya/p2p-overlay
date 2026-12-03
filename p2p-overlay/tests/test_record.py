"""E3-1, E3-2, E3-8: формат NodeRecord, валидация (по тесту на каждый класс ошибки),
нормализация псевдонимов, ключи DHT, разрешение конфликтов."""
import dataclasses
import json
import unittest
from pathlib import Path

from overlay.dht.ids import dht_key_for_alias, dht_key_for_node
from overlay.dht.record import (
    BAD_ADDRESS, BAD_ALIAS, BAD_FORMAT, BAD_LIFETIME, BAD_SIGNATURE, EXPIRED,
    ID_MISMATCH, NOT_YET_VALID, TOO_LARGE, NodeRecord, RecordError, RecordLimits,
    normalize_alias, parse_address, select_best_record, validate_record,
)
from overlay.identity.identity import Identity

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
IDENT = Identity.from_seed(SEED)
T0 = 1_700_000_000
NOW = T0 + 100


def make(ident=IDENT, **kw) -> NodeRecord:
    args = dict(addresses=["127.0.0.1:9001"], sequence=7, issued_at=T0, ttl=180,
                alias="alice")
    args.update(kw)
    return NodeRecord.create(ident, **args)


def code_of(rec: NodeRecord, now=NOW, **kw) -> str | None:
    try:
        validate_record(rec, now=now, **kw)
    except RecordError as exc:
        return exc.code
    return None


class CanonicalFormat(unittest.TestCase):
    EXPECTED_SIGNING = (
        "5032502d4f5645524c41592f4e6f64655265636f72642f763100"        # DOMAIN
        "20" "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9"
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        "0000000000000007" "000000006553f100" "000000006553f1b4"
        "0005" "616c696365"                                            # alias
        "01" "000e" "3132372e302e302e313a39303031")                    # 1 адрес
    EXPECTED_SIGNATURE = (
        "10b265908595a8f5f4dc8923fe73d233b0bf9fd1e12b7b62aca2a9245878ec30"
        "80d05679d5f3af642b44cf91fdb769f7459ecf0d6d66818a75897e1c5ba5500d")

    def test_signing_bytes_vector(self):
        self.assertEqual(make().signing_bytes().hex(), self.EXPECTED_SIGNING)

    def test_signature_vector_is_deterministic(self):
        self.assertEqual(make().signature.hex(), self.EXPECTED_SIGNATURE)

    def test_json_formatting_does_not_affect_signature(self):
        rec = make()
        wire = json.loads(json.dumps(rec.to_wire(), indent=4, sort_keys=False))
        again = NodeRecord.from_wire(wire)
        self.assertEqual(again, rec)
        self.assertIsNone(code_of(again))

    def test_documentation_example_is_valid(self):
        path = Path(__file__).resolve().parent.parent / "docs/examples/node_record_example.json"
        rec = NodeRecord.from_wire(json.loads(path.read_text(encoding="utf-8")))
        self.assertIsNone(code_of(rec))
        self.assertEqual(rec, make())

    def test_wire_roundtrip(self):
        rec = make()
        self.assertEqual(NodeRecord.from_wire(rec.to_wire()), rec)


class Validation(unittest.TestCase):
    def test_valid_record_passes(self):
        self.assertIsNone(code_of(make()))
        self.assertIsNone(code_of(make(alias="")))

    def test_every_signed_field_is_covered_by_signature(self):
        rec = make()
        mutations = {
            "addresses": dict(addresses=("127.0.0.1:9002",)),
            "sequence": dict(sequence=8),
            "issued_at": dict(issued_at=T0 + 1),
            "expires_at": dict(expires_at=rec.expires_at - 1),
            "alias": dict(alias="alicf"),
        }
        for name, change in mutations.items():
            self.assertEqual(code_of(dataclasses.replace(rec, **change)),
                             BAD_SIGNATURE, name)

    def test_bad_signatures(self):
        rec = make()
        flipped = bytes([rec.signature[0] ^ 1]) + rec.signature[1:]
        for sig in (flipped, bytes(64), b"", rec.signature[:-1]):
            self.assertEqual(code_of(dataclasses.replace(rec, signature=sig)),
                             BAD_SIGNATURE)

    def test_signature_by_other_key_rejected(self):
        other = Identity.generate()
        forged = dataclasses.replace(make(), signature=other.sign(make().signing_bytes()))
        self.assertEqual(code_of(forged), BAD_SIGNATURE)

    def test_node_id_must_match_public_key(self):
        other = Identity.generate()
        # чужой NodeID при своём ключе и корректной подписи
        rec = NodeRecord(other.node_id, IDENT.public_key, ("127.0.0.1:9001",), 1,
                         T0, T0 + 60)
        rec = dataclasses.replace(rec, signature=IDENT.sign(rec.signing_bytes()))
        self.assertEqual(code_of(rec), ID_MISMATCH)
        # подделка записи жертвы: NodeID жертвы, но ключ и подпись атакующего
        rec = NodeRecord(IDENT.node_id, other.public_key, ("127.0.0.1:9001",), 1,
                         T0, T0 + 60)
        rec = dataclasses.replace(rec, signature=other.sign(rec.signing_bytes()))
        self.assertEqual(code_of(rec), ID_MISMATCH)

    def test_size_limit(self):
        self.assertEqual(code_of(make(), limits=RecordLimits(max_size=100)), TOO_LARGE)
        size = len(make().signing_bytes()) + 64
        self.assertIsNone(code_of(make(), limits=RecordLimits(max_size=size)))
        self.assertEqual(code_of(make(), limits=RecordLimits(max_size=size - 1)),
                         TOO_LARGE)

    def test_bad_addresses(self):
        bad = ["", "noport", "host:0", "host:65536", "host:abc", "host:+80",
               "host: 80", "ex ample.com:80", "[::1:80", "[gggg]:80", "ex\u00e9.com:80",
               "-bad.com:80", ":80", "1.2.3.4:", "[::1]80", "a" * 300 + ":80"]
        for a in bad:
            self.assertEqual(code_of(make(addresses=[a])), BAD_ADDRESS, repr(a))
        self.assertEqual(code_of(make(addresses=[])), BAD_ADDRESS)
        self.assertEqual(code_of(make(addresses=["1.1.1.1:1"] * 2)), BAD_ADDRESS)
        five = [f"10.0.0.{i}:80" for i in range(5)]
        self.assertEqual(code_of(make(addresses=five)), BAD_ADDRESS)

    def test_good_addresses(self):
        for a in ("127.0.0.1:1", "example.com:65535", "node-1.local:80", "[::1]:9000",
                  "[2001:db8::1]:443", "localhost:9001"):
            self.assertIsNone(code_of(make(addresses=[a])), a)
        self.assertEqual(parse_address("[::1]:9000"), ("::1", 9000))

    def test_expiry_boundaries(self):
        rec = make()                                   # expires_at = T0 + 180
        self.assertIsNone(code_of(rec, now=rec.expires_at - 1))
        self.assertEqual(code_of(rec, now=rec.expires_at), EXPIRED)
        self.assertEqual(code_of(rec, now=rec.expires_at + 1000), EXPIRED)

    def test_issued_in_future(self):
        rec = make(issued_at=NOW + 31)
        self.assertEqual(code_of(rec), NOT_YET_VALID)
        self.assertIsNone(code_of(make(issued_at=NOW + 30)))   # ровно допуск — можно

    def test_lifetime_limits(self):
        self.assertIsNone(code_of(make(ttl=300)))
        self.assertEqual(code_of(make(ttl=301)), BAD_LIFETIME)
        self.assertEqual(code_of(make(ttl=0)), BAD_LIFETIME)
        self.assertEqual(code_of(make(ttl=-5)), BAD_LIFETIME)

    def test_alias_must_be_normalized(self):
        for a in ("Alice", " alice", "al", "алиса", "a b c", "x" * 33):
            self.assertEqual(code_of(make(alias=a)), BAD_ALIAS, repr(a))


class WireFormat(unittest.TestCase):
    def bad(self, wire):
        with self.assertRaises(RecordError) as cm:
            NodeRecord.from_wire(wire)
        self.assertEqual(cm.exception.code, BAD_FORMAT)

    def test_shape_errors(self):
        good = make().to_wire()
        self.bad([]); self.bad("x"); self.bad(None)
        self.bad({k: v for k, v in good.items() if k != "alias"})
        self.bad({**good, "extra": 1})
        for field, value in [("sequence", True), ("sequence", -1), ("sequence", 2 ** 63),
                             ("sequence", 1.0), ("sequence", "7"),
                             ("issued_at", None), ("expires_at", [1]),
                             ("node_id", "ab"), ("node_id", "zz" * 32),
                             ("public_key", "00" * 31), ("signature", "00" * 63),
                             ("alias", 5), ("alias", "x" * 300),
                             ("addresses", "127.0.0.1:1"), ("addresses", [1]),
                             ("addresses", ["a:1"] * 65)]:
            self.bad({**good, field: value})


class AliasAndKeys(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize_alias("Alice"), "alice")
        self.assertEqual(normalize_alias("  ALICE\n"), "alice")
        self.assertEqual(normalize_alias("\uff21\uff2c\uff29\uff23\uff25"), "alice")  # ＡＬＩＣＥ
        self.assertEqual(normalize_alias("a.b_c-9"), "a.b_c-9")
        for bad in ("ab", "", "-abc", "al ice", "алиса", "a@b.c", "x" * 33, 5):
            with self.assertRaises(RecordError, msg=repr(bad)):
                normalize_alias(bad)

    def test_equivalent_spellings_share_one_dht_key(self):
        keys = {dht_key_for_alias(normalize_alias(a))
                for a in ("alice", "Alice", " ALICE ", "\uff41lice")}
        self.assertEqual(len(keys), 1)

    def test_key_vectors_and_domain_separation(self):
        self.assertEqual(dht_key_for_node(IDENT.node_id).hex(),
                         "49dea0cdef52a1e06b8fcb826bb7295b35a3c5a5affc77b057d566ba7396f7de")
        self.assertEqual(dht_key_for_alias("alice").hex(),
                         "9a70d45331fbf1dd8c5d627d84ee81683e7e816d3ac11088a32dea572f6ae6af")
        self.assertNotEqual(dht_key_for_alias("alice"), dht_key_for_node(b"alice"))
        self.assertEqual(len(dht_key_for_node(IDENT.node_id, 16)), 2)

    def test_record_keys(self):
        self.assertEqual(len(make().dht_keys()), 2)
        self.assertEqual(len(make(alias="").dht_keys()), 1)


class ConflictResolution(unittest.TestCase):
    def test_same_owner_highest_sequence_wins(self):
        recs = [make(sequence=s) for s in (3, 9, 5)]
        self.assertEqual(select_best_record(recs).sequence, 9)
        self.assertEqual(select_best_record(reversed(recs)).sequence, 9)

    def test_same_owner_same_sequence_is_order_independent(self):
        a = make(sequence=5, addresses=["10.0.0.1:1"])
        b = make(sequence=5, addresses=["10.0.0.2:1"])
        self.assertEqual(select_best_record([a, b]), select_best_record([b, a]))

    def test_different_owners_earlier_claim_wins(self):
        bob = Identity.generate()
        early = make(issued_at=T0)
        late = make(bob, issued_at=T0 + 5)
        self.assertEqual(select_best_record([late, early]).node_id, IDENT.node_id)
        self.assertEqual(select_best_record([early, late]).node_id, IDENT.node_id)

    def test_equal_claim_time_smaller_node_id_wins(self):
        bob = Identity.generate()
        a, b = make(), make(bob)
        winner = select_best_record([a, b])
        self.assertEqual(winner.node_id, min(a.node_id, b.node_id))
        self.assertEqual(select_best_record([b, a]), winner)

    def test_empty(self):
        self.assertIsNone(select_best_record([]))


if __name__ == "__main__":
    unittest.main()
