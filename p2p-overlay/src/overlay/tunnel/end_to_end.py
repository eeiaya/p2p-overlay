"""Внутренний TLS 1.3. Обмен байтами реализуется только через TUNNEL_DATA/ACK."""
from __future__ import annotations

import ssl

from cryptography import x509

from ..protocol.messages import Flags, MsgType
from ..security.tls import Peer, TLSContexts
from ..transport.framing import Frame, FrameDecoder, encode_frame
from .route import Plan, check, TunnelError

E2E_ALPN = "p2p-message/1"


class EndToEnd:
    def __init__(self, contexts: TLSContexts, plan: Plan, *, server: bool):
        self.plan = plan
        self.server = server
        self.bits = contexts.bits
        self.peer = plan.route[0 if server else -1]
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        ctx = contexts.server if server else contexts.client
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing, server_side=server,
                                server_hostname=None if server else self.peer.host)
        self.ready = False

    def handshake(self):
        try:
            self.tls.do_handshake()
        except ssl.SSLWantReadError:
            return
        check(self.tls.version() == "TLSv1.3" and not self.tls.session_reused
              and self.tls.selected_alpn_protocol() == E2E_ALPN, "wrong inner TLS protocol")
        cert = x509.load_der_x509_certificate(self.tls.getpeercert(binary_form=True))
        Peer.from_cert(cert, self.bits).check(self.peer.node_id, self.peer.public_key,
                                               self.peer.port)
        self.ready = True

    def _write(self, data: bytes):
        check(self.ready and self.tls.write(data) == len(data), "incomplete TLS write")

    def _read(self) -> bytes:
        # Одна операция запроса/ответа может содержать несколько TLS-записей.
        clear = bytearray()
        while True:
            try:
                part = self.tls.read(65536)
            except ssl.SSLWantReadError:
                break
            check(part, "inner TLS closed")
            clear.extend(part)
        check(clear, "missing inner TLS response")
        return bytes(clear)

    async def open(self, exchange):
        for _ in range(6):
            self.handshake()
            flight = self.outgoing.read()
            check(flight, "incomplete inner handshake")
            self.incoming.write(await exchange(flight))
            if self.ready:
                check(self._read() == b"READY" + self.plan.binding, "wrong route binding")
                return
        raise TunnelError("inner handshake limit")

    def frame(self, data: bytes) -> Frame:
        dec = FrameDecoder()
        frames = dec.feed(data)
        dec.finish()
        check(len(frames) == 1, "expected one inner frame")
        f = frames[0]
        check(f.payload[:32] == self.plan.binding, "wrong route binding")
        return f

    def respond(self, data: bytes, receive) -> bytes:
        self.incoming.write(data)
        if not self.ready:
            self.handshake()
            if self.ready:
                self._write(b"READY" + self.plan.binding)
            return self.outgoing.read()
        frame = self.frame(self._read())
        check(not frame.flags, "expected an inner request")
        if frame.type == MsgType.PING:
            check(len(frame.payload) == 32, "invalid probe")
            kind, body = MsgType.PONG, b""
        elif frame.type == MsgType.APP_MESSAGE:
            kind = MsgType.APP_ACK
            body = receive(frame.request_id, frame.payload[32:])
        else:
            raise TunnelError("unknown inner message")
        self._write(encode_frame(Frame(kind, self.plan.binding + body, frame.request_id,
                                       flags=Flags.RESPONSE)))
        return self.outgoing.read()

    async def request(self, exchange, kind, expected, mid, body=b"") -> bytes:
        self._write(encode_frame(Frame(kind, self.plan.binding + body, mid)))
        self.incoming.write(await exchange(self.outgoing.read()))
        reply = self.frame(self._read())
        check(reply.type == expected and reply.flags == Flags.RESPONSE
              and reply.request_id == mid, "invalid end-to-end ACK")
        return reply.payload[32:]
