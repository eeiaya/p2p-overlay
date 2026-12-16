"""Этап 4. Передача, захват TLS и контроль replay на двух локальных узлах."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import platform
import ssl
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from overlay.config import Config
from overlay.node import Node
from overlay.protocol.messages import Flags, MsgType
from overlay.security.pki import prepare_group
from overlay.transport.framing import Frame
from scripts.tls_capture import Capture, LOOPBACK, write_pcap

MARKER = b"STAGE4_ONLY_ONCE_42e6cd407b75"


class Receiver(Node):
    """Только контрольная нагрузка этапа 4. Рабочий Node не принимает прямой чат."""

    def __init__(self, cfg):
        super().__init__(cfg)
        self.received = []

    async def _handle(self, conn, frame):
        if frame.type != MsgType.APP_MESSAGE:
            return await super()._handle(conn, frame)
        digest = hashlib.sha256(frame.payload).digest()
        self.received.append(digest)
        return Frame(type=MsgType.APP_ACK, flags=Flags.RESPONSE,
                     request_id=frame.request_id, payload=digest)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


async def replay(tap, record, conn, receiver):
    target = next(c for c in receiver._endpoint._conns if not c.closed)
    number = await tap.repeat(record)
    await asyncio.wait_for(target.wait_closed(), 3)
    await asyncio.wait_for(conn.wait_closed(), 3)
    require(target.tls_failed,
            f"expected TLS rejection, got {target.close_reason}")
    require(len(receiver.received) == 1, "replay repeated the action")
    return {"pcap_frame": number, "rejected": True, "reason": target.close_reason,
            "deliveries": len(receiver.received)}


async def run(output: Path, pause=False):
    output.mkdir(parents=True, exist_ok=False)
    records = []
    summary = {"started_utc": datetime.now(timezone.utc).isoformat(),
               "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
               "marker": MARKER.decode("ascii"), "sessions": []}
    with tempfile.TemporaryDirectory() as tmp:
        configs = [Config(name=x, state_dir=str(Path(tmp) / x), port=0,
                          dump_table=False, trace_lookups=False) for x in ("alice", "bob")]
        prepare_group(configs)
        alice, bob = Node(configs[0]), Receiver(configs[1])
        try:
            await alice.start()
            await bob.start()
            if pause:
                print(f"Capture filter: tcp port {bob.port} and host {LOOPBACK}")
                input("Start Wireshark on loopback, then press Enter... ")
            summary.update(sender=alice.identity.node_id.hex(),
                           receiver=bob.identity.node_id.hex(), receiver_port=bob.port)

            async def connect(tap):
                c = await alice._endpoint.connect(
                    LOOPBACK, tap.port, expected_id=bob.identity.node_id,
                    expected_key=bob.identity.public_key)
                peer = next(x for x in bob._endpoint._conns if not x.closed)
                peer.session.peer.check(alice.identity.node_id, alice.identity.public_key)
                require(c.session.session_id == peer.session.session_id, "session mismatch")
                summary["sessions"].append({"session_id": c.session.session_id.hex(),
                                            "version": c.session.version, "cipher": c.session.cipher})
                return c

            async def duplicate(c, msg_id):
                result = await c.request(MsgType.APP_MESSAGE, MARKER, request_id=msg_id)
                require(result.type == MsgType.ERROR and result.flags & Flags.ERROR
                        and result.payload == b"duplicate request_id", "duplicate accepted")
                require(len(bob.received) == 1, "repeated action")
                return result.payload.decode()

            async with Capture(bob.port, records) as tap:
                conn = await connect(tap)
                before = len(tap.client_records)
                ack = await conn.request(MsgType.APP_MESSAGE, MARKER)
                digest = hashlib.sha256(MARKER).digest()
                require(ack.type == MsgType.APP_ACK and ack.payload == digest
                        and bob.received == [digest], "initial delivery failed")
                sent = tap.client_records[before:]
                require(len(sent) == 1 and records[sent[0]].data[0] == 23,
                        "expected one encrypted app record")
                captured = sent[0]
                summary.update(message_id=ack.request_id.hex(), ack="APP_ACK",
                               original_pcap_frame=captured + 1, received_sha256=digest.hex())
                summary["same_id_current"] = await duplicate(conn, ack.request_id)
                summary["replay_current"] = await replay(tap, captured, conn, bob)

            async with Capture(bob.port, records) as tap:
                conn = await connect(tap)
                summary["replay_previous"] = await replay(tap, captured, conn, bob)

            async with Capture(bob.port, records) as tap:
                conn = await connect(tap)
                summary["same_id_new"] = await duplicate(conn, ack.request_id)
                await conn.close()
            require(len({x["session_id"] for x in summary["sessions"]}) == 3,
                    "session_id reused")
            summary["deliveries"] = len(bob.received)
        finally:
            await alice.stop()
            await bob.stop()

    pcap = output / "stage4.pcap"
    write_pcap(pcap, records)
    raw = pcap.read_bytes()
    clear = MARKER in raw or any(MARKER in b"".join(
        r.data for r in records if (r.dst == summary["receiver_port"]) == direction)
        for direction in (False, True))
    require(not clear and summary["deliveries"] == 1, "acceptance check failed")
    summary.update(pcap_format="LINKTYPE_WIRESHARK_UPPER_PDU (252), TLS records",
                   pcap_frames=len(records), pcap_sha256=hashlib.sha256(raw).hexdigest(),
                   plaintext_found=clear, ok=True)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pause", action="store_true", help="пауза для запуска Wireshark")
    args = parser.parse_args()
    logging.basicConfig(level=logging.ERROR)
    out = ROOT / "runs" / datetime.now().strftime("security_%Y%m%d_%H%M%S_%f")
    result = asyncio.run(run(out, args.pause))
    print(json.dumps(result, indent=2))
    print(f"Results: {out}")
