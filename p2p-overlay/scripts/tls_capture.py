"""Локальный стенд. Сохраняет записи TLS без расшифровки в Wireshark Exported PDU."""
from __future__ import annotations

import asyncio
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path

LOOPBACK = "127.0.0.1"


@dataclass(frozen=True)
class Record:
    timestamp_ns: int
    src: int
    dst: int
    data: bytes


def _tag(code: int, value: bytes) -> bytes:
    return struct.pack("!HH", code, len(value)) + value


def write_pcap(path: Path, records: list[Record]) -> None:
    """LINKTYPE_WIRESHARK_UPPER_PDU (252), одна запись TLS на PDU."""
    ip = socket.inet_aton(LOOPBACK)
    common = (_tag(12, b"tls\0") + _tag(20, ip) + _tag(21, ip)
              + _tag(24, struct.pack("!I", 2)))  # EXP_PDU_PT_TCP
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 252))
        for r in records:
            pdu = (common + _tag(25, struct.pack("!I", r.src))
                   + _tag(26, struct.pack("!I", r.dst)) + _tag(0, b"") + r.data)
            sec, usec = divmod(r.timestamp_ns // 1000, 1_000_000)
            stream.write(struct.pack("<IIII", sec, usec, len(pdu), len(pdu)))
            stream.write(pdu)


class Capture:
    """Один тестовый TCP-поток на loopback. У наблюдателя нет ключей TLS."""

    def __init__(self, receiver_port: int, records: list[Record]):
        self.receiver_port = receiver_port
        self.records = records
        self.done = asyncio.Event()
        self.connected = False
        self.client_records: list[int] = []

    async def __aenter__(self):
        self.server = await asyncio.start_server(self._relay, LOOPBACK, 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *args):
        self.server.close()
        if self.connected:
            self.upstream.close()
            self.downstream.close()
            await asyncio.wait_for(self.done.wait(), 3)
        await self.server.wait_closed()

    async def _relay(self, client_reader, client_writer):
        self.server.close()
        server_reader, self.upstream = await asyncio.open_connection(LOOPBACK, self.receiver_port)
        self.downstream = client_writer
        self.source = self.upstream.get_extra_info("sockname")[1]
        self.connected = True
        tasks = [asyncio.create_task(self._pump(client_reader, self.upstream, True)),
                 asyncio.create_task(self._pump(server_reader, self.downstream, False))]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self.upstream.close()
            self.downstream.close()
            self.done.set()

    async def _pump(self, reader, writer, to_server):
        while True:
            header = await reader.readexactly(5)
            data = header + await reader.readexactly(int.from_bytes(header[3:5], "big"))
            if to_server:
                self.client_records.append(len(self.records))
                self.records.append(Record(time.time_ns(), self.source, self.receiver_port, data))
            else:
                self.records.append(Record(time.time_ns(), self.receiver_port, self.source, data))
            writer.write(data)
            await writer.drain()

    async def repeat(self, index: int) -> int:
        """Контрольный повтор одной уже записанной TLS-записи только на этом стенде."""
        data = self.records[index].data
        self.records.append(Record(time.time_ns(), self.source, self.receiver_port, data))
        number = len(self.records)
        self.upstream.write(data)
        await self.upstream.drain()
        return number
