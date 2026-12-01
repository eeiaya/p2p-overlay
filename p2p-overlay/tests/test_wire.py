"""E2-2 и устойчивость: строгая валидация контактов и тел сообщений."""
import unittest

from overlay.dht.contact import Contact
from overlay.identity.identity import Identity
from overlay.protocol.wire import (
    WireError, contact_to_wire, decode_body, encode_body, parse_contact, parse_target,
)


def good(bits=256):
    i = Identity.generate(bits)
    return Contact(i.node_id, i.public_key, "127.0.0.1", 9000)


class ContactValidation(unittest.TestCase):
    def test_roundtrip(self):
        c = good()
        self.assertEqual(parse_contact(contact_to_wire(c), 256), c)

    def test_key_not_matching_node_id_rejected(self):
        a, b = good(), good()
        forged = contact_to_wire(Contact(a.node_id, b.public_key, "h", 1))
        with self.assertRaisesRegex(WireError, "does not match"):
            parse_contact(forged, 256)

    def test_malformed_fields_rejected(self):
        w = contact_to_wire(good())
        cases = [
            {**w, "id": "zz" * 32}, {**w, "id": w["id"][:-2]}, {**w, "pk": "00"},
            {**w, "port": 0}, {**w, "port": 70000}, {**w, "port": True},
            {**w, "port": "9000"}, {**w, "host": ""}, {**w, "host": 5},
            {k: v for k, v in w.items() if k != "id"}, [], "x", None,
        ]
        for bad in cases:
            with self.assertRaises(WireError, msg=str(bad)):
                parse_contact(bad, 256)

    def test_id_bits_respected(self):
        c = good(16)
        self.assertEqual(parse_contact(contact_to_wire(c), 16), c)
        with self.assertRaises(WireError):
            parse_contact(contact_to_wire(c), 256)


class BodyTests(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(decode_body(encode_body({"a": 1})), {"a": 1})

    def test_garbage_rejected(self):
        for raw in (b"\xff\xfe", b"not json", b"[1,2]", b"123", b"", b"{" * 5000):
            with self.assertRaises(WireError):
                decode_body(raw)

    def test_target(self):
        self.assertEqual(parse_target("ab" * 32, 256), bytes.fromhex("ab" * 32))
        with self.assertRaises(WireError):
            parse_target("ab", 256)


if __name__ == "__main__":
    unittest.main()
