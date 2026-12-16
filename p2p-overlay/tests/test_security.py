"""Этап 4. Реальные TLS-контексты OpenSSL, затем сетевые проверки на localhost."""
import asyncio
import dataclasses
import ssl
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from overlay.config import Config
from overlay.identity.identity import Identity
from overlay.node import Node, RpcError
from overlay.protocol.messages import Flags, MsgType
from overlay.protocol.wire import contact_to_wire, encode_body
from overlay.security.pki import LabCA, prepare_group
from overlay.security.tls import ALPN, AuthenticationError, TLSContexts
from overlay.transport.endpoint import Endpoint
from overlay.transport.framing import Frame, FrameDecoder, ReplayError, encode_frame


class Pair:
    """OpenSSL получает настоящие байты TLS. Обе стороны принадлежат этому тесту."""

    def __init__(self, client, server, *, hostname="127.0.0.1", change_hello=False):
        self.c_in, self.c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.s_in, self.s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = client.wrap_bio(self.c_in, self.c_out, server_hostname=hostname)
        self.server = server.wrap_bio(self.s_in, self.s_out, server_side=True)
        for _ in range(10):
            for side, out, incoming in ((self.client, self.c_out, self.s_in),
                                        (self.server, self.s_out, self.c_in)):
                try:
                    side.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                data = out.read()
                if change_hello and data and side is self.client:
                    # TLS record (5), handshake (4), legacy_version (2), ClientHello.random.
                    if data[0] != 22 or data[5] != 1:
                        raise AssertionError("ClientHello missing")
                    data = data[:11] + bytes([data[11] ^ 1]) + data[12:]
                    change_hello = False
                if data:
                    incoming.write(data)
            if self.server.version() and self.client.version():
                return
        raise AssertionError("handshake did not finish")

    def protect(self, data):
        self.client.write(data)
        return self.c_out.read()

    def receive(self, record):
        self.s_in.write(record)
        return self.server.read(65536)


class Credentials(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.a, self.b, self.other = [
            Config(name=n, state_dir=str(self.root / n), port=0) for n in "abc"]
        prepare_group([self.a, self.b])
        self.client = TLSContexts(self.a).client
        self.server = TLSContexts(self.b).server

    def test_strict_tls_and_no_session_tickets(self):
        pair = Pair(self.client, self.server)
        for side in [pair.client, pair.server]:
            self.assertEqual(side.version(), "TLSv1.3")
            self.assertEqual(side.selected_alpn_protocol(), ALPN)
            self.assertTrue(side.getpeercert(binary_form=True))
            self.assertFalse(side.session_reused)
        self.assertEqual(self.server.num_tickets, 0)
        self.assertFalse(pair.client.session.has_ticket)
        for ctx in (self.client, self.server):
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
            self.assertEqual(ctx.maximum_version, ssl.TLSVersion.TLSv1_3)
            self.assertIsNone(ctx.keylog_filename)
        self.assertTrue(self.client.check_hostname)

    def test_old_tls_refused(self):
        self.client.minimum_version = self.client.maximum_version = ssl.TLSVersion.TLSv1_2
        with self.assertRaises(ssl.SSLError):
            Pair(self.client, self.server)

    def test_client_without_certificate_refused(self):
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(cafile=str(self.root / "a/ca.crt"))
        client.set_alpn_protocols([ALPN])
        with self.assertRaisesRegex(ssl.SSLError, "PEER_DID_NOT_RETURN_A_CERTIFICATE"):
            Pair(client, self.server)

    def test_untrusted_client_identity_refused(self):
        LabCA().issue(self.other)
        self.client.load_cert_chain(str(self.root / "c/node.crt"),
                                    str(self.root / "c/identity.key"))
        with self.assertRaises(ssl.SSLCertVerificationError):
            Pair(self.client, self.server)

    def test_server_signed_by_unknown_ca_refused(self):
        LabCA().issue(self.other)
        with self.assertRaises(ssl.SSLCertVerificationError):
            Pair(self.client, TLSContexts(self.other).server)

    def test_wrong_address_refused(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            Pair(self.client, self.server, hostname="192.0.2.1")

    def test_changed_client_hello_rejected(self):
        with self.assertRaises(ssl.SSLError):
            Pair(self.client, self.server, change_hello=True)

    def assert_bad_record(self, pair, record):
        # Имя локальной ошибки зависит от OpenSSL. Проверяем также ответный TLS alert.
        with self.assertRaises(ssl.SSLError) as error:
            pair.receive(record)
        self.assertEqual(error.exception.errno, ssl.SSL_ERROR_SSL)
        self.assertGreater(pair.s_out.pending, 0)
        pair.c_in.write(pair.s_out.read())
        with self.assertRaisesRegex(ssl.SSLError, "BAD_RECORD_MAC"):
            pair.client.read()

    def test_modified_ciphertext_cannot_be_read(self):
        pair = Pair(self.client, self.server)
        record = pair.protect(b"protected message")
        self.assertNotIn(b"protected message", record)
        damaged = record[:-1] + bytes([record[-1] ^ 1])
        self.assert_bad_record(pair, damaged)

    def test_replay_within_session(self):
        pair = Pair(self.client, self.server)
        record = pair.protect(b"deliver once")
        self.assertEqual(pair.receive(record), b"deliver once")
        self.assert_bad_record(pair, record)

    def test_replay_from_closed_session_at_same_position(self):
        pair = Pair(self.client, self.server)
        record = pair.protect(b"deliver once")
        self.assertEqual(pair.receive(record), b"deliver once")
        with self.assertRaises(ssl.SSLWantReadError):
            pair.client.unwrap()
        pair.s_in.write(pair.c_out.read())
        pair.server.unwrap()
        pair.c_in.write(pair.s_out.read())
        pair.client.unwrap()
        fresh = Pair(self.client, self.server)
        self.assert_bad_record(fresh, record)

    def test_missing_credentials_no_plaintext_fallback(self):
        with self.assertRaises(AuthenticationError):
            Endpoint(self.other)

    def test_bad_certificate_nodeid_rejected(self):
        with patch("overlay.security.pki.ID_URI", "urn:p2p-overlay:node:ff"):
            LabCA().issue(self.other)
        with self.assertRaisesRegex(AuthenticationError, "NodeID"):
            TLSContexts(self.other)

    def test_regeneration_preserves_existing_keys(self):
        saved = (self.root / "a/identity.key").read_bytes()
        ca = (self.root / "a/ca.crt").read_bytes()
        prepare_group([self.a, self.b])
        self.assertEqual(ca, (self.root / "a/ca.crt").read_bytes())
        with self.assertRaises(ValueError):
            prepare_group([self.a, self.other])
        prepare_group([self.a, self.b], renew=True)
        self.assertNotEqual(ca, (self.root / "a/ca.crt").read_bytes())
        self.assertEqual(saved, (self.root / "a/identity.key").read_bytes())
        self.assertEqual(TLSContexts(self.a).local.node_id,
                         Identity.load_or_create(self.a.state_dir).node_id)

    def test_lost_key_not_silently_regenerated(self):
        path = self.root / "a/identity.key"
        path.unlink()
        with self.assertRaises(AuthenticationError):
            Node(self.a)
        with self.assertRaises(ValueError):
            prepare_group([self.a, self.b], renew=True)
        self.assertFalse(path.exists())

    def test_mixed_ca_and_leaf_fail_at_startup(self):
        LabCA().issue(self.other)
        (self.root / "a/ca.crt").write_bytes((self.root / "c/ca.crt").read_bytes())
        with self.assertRaises(AuthenticationError):
            Node(self.a)

    def test_certified_port(self):
        cfg = dataclasses.replace(self.other, port=9001)
        LabCA().issue(cfg)
        peer = TLSContexts(cfg).local
        peer.check(None, port=9001)
        with self.assertRaises(AuthenticationError):
            peer.check(None, port=9002)

    def test_local_identity_must_match_certificate(self):
        with self.assertRaises(AuthenticationError):
            Node(self.a, Identity.generate())

    def test_session_prefix_fragmentation_and_sequence(self):
        sid = bytes(range(16))
        dec = FrameDecoder(session_id=sid)
        frame = Frame(type=MsgType.APP_MESSAGE, payload=bytes(65536))
        data = sid + bytes(8) + encode_frame(frame)
        self.assertEqual(dec.feed(data[:23]), [])
        self.assertEqual(dec.feed(data[23:47]), [])
        self.assertEqual(dec.feed(data[47:] + sid + struct.pack("!Q", 1) +
                                  encode_frame(frame)), [frame, frame])
        with self.assertRaises(ReplayError):
            dec.feed(data)
        with self.assertRaises(ReplayError):
            FrameDecoder(session_id=bytes(16)).feed(data)


class NetworkSecurity(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        a, b = [Config(name=x, state_dir=str(Path(tmp.name) / x), port=0,
                       dump_table=False, trace_lookups=False) for x in "ab"]
        prepare_group([a, b])
        self.a, self.b = Node(a), Node(b)
        for n in (self.a, self.b):
            await n.start()
            self.addAsyncCleanup(n.stop)
        self.addr = self.b.self_contact.addr

    async def test_unexpected_peer_on_new_and_pooled_connections(self):
        wrong = dataclasses.replace(self.b.self_contact, node_id=bytes(32))
        for pooled in (False, True):
            if pooled:
                await self.a.ping(*self.addr)
            before = self.b.metrics["rpc_received"]
            with self.assertRaisesRegex(RpcError, "unexpected peer NodeID"):
                await self.a.find_node(wrong, bytes(32))
            wrong_key = dataclasses.replace(self.b.self_contact, public_key=bytes(32))
            with self.assertRaisesRegex(RpcError, "unexpected peer identity key"):
                await self.a.find_node(wrong_key, bytes(32))
            self.assertEqual(self.b.metrics["rpc_received"], before)

    async def test_valid_but_foreign_sender_rejected_before_observe(self):
        # Валидная пара ID/ключ третьего лица не совпадает с mTLS-клиентом.
        impostor = Identity.generate()
        contact = dataclasses.replace(self.a.self_contact, node_id=impostor.node_id,
                                      public_key=impostor.public_key)
        conn = await self.a._connection_to(*self.addr)
        reply = await conn.request(MsgType.PING, encode_body({"sender": contact_to_wire(contact)}))
        self.assertEqual(reply.type, MsgType.ERROR)
        self.assertIn(b"TLS peer", reply.payload)
        await self.b.settle()
        self.assertEqual(len(self.b.table), 0)

    async def test_wrong_sender_in_pong_is_not_trusted(self):
        impostor = Identity.generate()
        contact = dataclasses.replace(self.b.self_contact, node_id=impostor.node_id,
                                      public_key=impostor.public_key)

        def forged(conn, frame):
            return self.b._response(frame, MsgType.PONG, {"sender": contact_to_wire(contact)})

        with patch.object(self.b, "_on_ping", forged):
            with self.assertRaisesRegex(RpcError, "TLS peer"):
                await self.a.ping(*self.addr)
        self.assertEqual(len(self.a.table), 0)

    async def test_duplicate_request_not_dispatched_after_reconnect(self):
        msg = encode_body({"sender": contact_to_wire(self.a.self_contact)})
        conn = await self.a._connection_to(*self.addr)
        response = await conn.request(MsgType.PING, msg)
        self.assertEqual(response.type, MsgType.PONG)
        first = conn.session.session_id
        for reconnect in (False, True):
            if reconnect:
                await conn.close()
                conn = await self.a._connection_to(*self.addr)
                self.assertNotEqual(first, conn.session.session_id)
            duplicate = await conn.request(MsgType.PING, msg, request_id=response.request_id)
            self.assertEqual(duplicate.type, MsgType.ERROR)
            self.assertTrue(duplicate.flags & Flags.ERROR)
            self.assertEqual(duplicate.payload, b"duplicate request_id")
            self.assertEqual(self.b.metrics["rpc_received"], 1)
        await self.a.ping(*self.addr)
        self.assertEqual(self.b.metrics["rpc_received"], 2)

    async def test_plain_tcp_does_not_invoke_handler(self):
        loop = asyncio.get_running_loop()
        # В debug-режиме asyncio сообщает о сознательно неверном ClientHello.
        old = loop.get_exception_handler()
        self.addCleanup(loop.set_exception_handler, old)

        def expected_denial(loop, ctx):
            if not isinstance(ctx.get("exception"), ssl.SSLError):
                loop.default_exception_handler(ctx)

        loop.set_exception_handler(expected_denial)
        reader, writer = await asyncio.open_connection(*self.addr)
        try:
            writer.write(encode_frame(Frame(type=MsgType.PING, payload=b"not TLS")))
            await writer.drain()
            try:
                self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
            except ConnectionResetError:
                pass
        finally:
            writer.close()
        self.assertEqual(self.b.metrics["rpc_received"], 0)
        await self.a.ping(*self.addr)
        self.assertEqual(self.b.metrics["rpc_received"], 1)


if __name__ == "__main__":
    unittest.main()
