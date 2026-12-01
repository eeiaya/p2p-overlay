"""E2-1, E2-2: устойчивая идентичность и связь ключа с NodeID."""
import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser

from overlay.dht.ids import node_id_from_public_key
from overlay.identity.identity import KEY_FILE, Identity, IdentityError

# Тест-вектор: закрытый/открытый ключ из RFC 8032 (раздел 7.1, TEST 1).
RFC_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC_PUB = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC_NODE_ID = bytes.fromhex(
    "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9")


class NodeIdTests(unittest.TestCase):
    def test_vector(self):
        ident = Identity.from_seed(RFC_SEED)
        self.assertEqual(ident.public_key, RFC_PUB)
        self.assertEqual(ident.node_id, RFC_NODE_ID)
        self.assertEqual(ident.node_id, hashlib.sha256(RFC_PUB).digest())

    def test_truncated_id(self):
        self.assertEqual(node_id_from_public_key(RFC_PUB, 16), RFC_NODE_ID[:2])

    def test_bad_bits_rejected(self):
        with self.assertRaises(ValueError):
            node_id_from_public_key(RFC_PUB, 12)


class PersistenceTests(unittest.TestCase):
    def test_same_state_dir_same_node_id(self):
        with tempfile.TemporaryDirectory() as d:
            first = Identity.load_or_create(d)
            second = Identity.load_or_create(d)
            self.assertTrue(first.created)
            self.assertFalse(second.created)
            self.assertEqual(first.node_id, second.node_id)
            self.assertEqual(first.public_key, second.public_key)
            self.assertTrue((Path(d) / KEY_FILE).exists())

    def test_different_dirs_different_ids(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            self.assertNotEqual(Identity.load_or_create(a).node_id,
                                Identity.load_or_create(b).node_id)

    def test_corrupted_key_is_not_silently_replaced(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / KEY_FILE
            path.write_bytes(b"not a key")
            with self.assertRaises(IdentityError):
                Identity.load_or_create(d)
            self.assertEqual(path.read_bytes(), b"not a key")

    def test_private_key_never_logged(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertLogs("overlay.identity", level="DEBUG") as cm:
                ident = Identity.load_or_create(d)
                Identity.load_or_create(d)
            text = "\n".join(cm.output) + repr(ident)
            raw = ident._private_key.private_bytes(
                ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
            for secret in (raw.hex(), base64.b64encode(raw).decode()):
                self.assertNotIn(secret, text)
            self.assertNotIn("PRIVATE KEY", text)


if __name__ == "__main__":
    unittest.main()
