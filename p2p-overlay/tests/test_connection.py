"""E1-3, E1-6, E1-7: два узла по TCP, корреляция request_id, устойчивость."""
import asyncio
import struct
import unittest

from overlay.config import Config
from overlay.transport.endpoint import Endpoint
from overlay.protocol.messages import Flags, MsgType
from overlay.transport.connection import RequestTimeout
from overlay.transport.framing import HEADER_FORMAT, Frame, encode_frame


def cfg(name: str, **kw) -> Config:
    return Config(name=name, host="127.0.0.1", port=0, request_timeout=1.0,
                  frame_timeout=0.5, idle_timeout=0.5, **kw)


class TwoNodes(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.a = Endpoint(cfg("a"))
        self.b = Endpoint(cfg("b"))
        await self.a.start()
        await self.b.start()

    async def asyncTearDown(self):
        await self.a.stop()
        await self.b.stop()

    async def test_ping_pong_between_two_nodes(self):
        conn = await self.b.connect("127.0.0.1", self.a.port)
        rtt = await self.b.ping(conn, b"hello")
        self.assertGreater(rtt, 0)
        await conn.close()

    async def test_concurrent_requests_are_correlated(self):
        conn = await self.b.connect("127.0.0.1", self.a.port)
        payloads = [f"p{i}".encode() for i in range(50)]
        results = await asyncio.gather(
            *(conn.request(MsgType.PING, p) for p in payloads))
        self.assertEqual([r.payload for r in results], payloads)
        await conn.close()

    async def test_unknown_type_does_not_kill_connection(self):
        conn = await self.b.connect("127.0.0.1", self.a.port)
        resp = await conn.request(200, b"???")
        self.assertEqual(resp.type, MsgType.ERROR)
        self.assertTrue(resp.flags & Flags.ERROR)
        await self.b.ping(conn)  # соединение живо
        await conn.close()

    async def test_idle_timeout_closes_connection(self):
        conn = await self.b.connect("127.0.0.1", self.a.port)
        await asyncio.wait_for(conn.wait_closed(), 3)
        self.assertEqual(conn.close_reason, "idle timeout")

    async def test_one_bad_connection_does_not_kill_node(self):
        r, w = await asyncio.open_connection("127.0.0.1", self.a.port)
        w.write(struct.pack(HEADER_FORMAT, 1, 1, 0, bytes(16), 4_000_000_000))
        await w.drain()
        data = await asyncio.wait_for(r.read(1000), 2)  # получили ERROR и закрытие
        self.assertTrue(data)
        w.close()
        conn = await self.b.connect("127.0.0.1", self.a.port)  # узел жив
        await self.b.ping(conn)
        await conn.close()

    async def test_half_frame_then_stall_is_dropped(self):
        r, w = await asyncio.open_connection("127.0.0.1", self.a.port)
        w.write(encode_frame(Frame(type=MsgType.PING, payload=b"abc"))[:10])
        await w.drain()
        await asyncio.wait_for(r.read(1000), 3)  # ERROR/закрытие по frame timeout
        w.close()

    async def test_peer_disconnect_inside_frame(self):
        r, w = await asyncio.open_connection("127.0.0.1", self.a.port)
        w.write(encode_frame(Frame(type=MsgType.PING, payload=b"abc" * 10))[:30])
        await w.drain()
        w.close()
        await asyncio.sleep(0.2)
        conn = await self.b.connect("127.0.0.1", self.a.port)  # узел жив
        await self.b.ping(conn)
        await conn.close()


class RequestIdCorrelation(unittest.IsolatedAsyncioTestCase):
    async def test_response_with_foreign_request_id_is_not_accepted(self):
        """Ответ с иным request_id не засчитывается как ожидаемый."""
        async def evil_server(reader, writer):
            await reader.read(24 + 4)  # получили запрос
            bogus = Frame(type=MsgType.PONG, payload=b"x",
                          flags=Flags.RESPONSE)  # другой random request_id
            writer.write(encode_frame(bogus))
            await writer.drain()
            await asyncio.sleep(2)
            writer.close()

        server = await asyncio.start_server(evil_server, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        node = Endpoint(cfg("client"))
        conn = await node.connect("127.0.0.1", port)
        with self.assertRaises(RequestTimeout):
            await conn.request(MsgType.PING, b"real", timeout=0.5)
        await conn.close()
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
