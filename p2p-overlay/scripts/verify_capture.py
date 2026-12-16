"""Независимая сверка сохранённой пары stage4.pcap и summary.json без ключей TLS."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path


def check(condition, message):
    if not condition:
        raise ValueError(message)


def parse_pcap(raw):
    magic, major, minor, _, _, snap, link = struct.unpack_from("<IHHIIII", raw)
    check((magic, major, minor, link) == (0xA1B2C3D4, 2, 4, 252), "unexpected pcap format")
    offset = 24
    while offset < len(raw):
        _, _, captured, size = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        check(captured == size <= snap and offset + size <= len(raw), "truncated PDU")
        pdu = raw[offset:offset + size]
        offset += size
        pos, tags = 0, {}
        while True:
            code, length = struct.unpack_from("!HH", pdu, pos)
            pos += 4
            if code == 0:
                check(length == 0, "bad end tag")
                break
            tags[code] = pdu[pos:pos + length]
            pos += (length + 3) & ~3
        check(tags[12].rstrip(b"\0") == b"tls", "unexpected dissector")
        data = pdu[pos:]
        check(len(data) >= 5 and len(data) == 5 + int.from_bytes(data[3:5], "big"),
              "invalid TLS record length")
        yield int.from_bytes(tags[25], "big"), int.from_bytes(tags[26], "big"), data


def verify(directory: Path):
    info = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
    raw = (directory / "stage4.pcap").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == info["pcap_sha256"], "pcap SHA-256 mismatch")
    marker = info["marker"].encode("ascii")
    check(hashlib.sha256(marker).hexdigest() == info["received_sha256"], "wrong receipt")
    check(marker not in raw and not info["plaintext_found"], "cleartext found")
    packets = list(parse_pcap(raw))
    check(len(packets) == info["pcap_frames"], "wrong record count")
    ids = [info["original_pcap_frame"], info["replay_current"]["pcap_frame"],
           info["replay_previous"]["pcap_frame"]]
    check(1 <= ids[0] < ids[1] < ids[2] <= len(packets), "invalid replay positions")
    first, same, previous = (packets[i - 1] for i in ids)
    check(first == same and first[1:] == previous[1:] and first[2][0] == 23,
          "TLS record copies differ")
    check(first[1] == info["receiver_port"], "wrong receiver")
    hellos = [i for i, (_, dst, data) in enumerate(packets, start=1)
              if dst == first[1] and data[0] == 22 and data[5:6] == b"\x01"]
    check(len(hellos) == 3 and hellos[0] < ids[0] < ids[1] < hellos[1] < ids[2] < hellos[2],
          "ClientHello and replay order mismatch")
    check(len({s["session_id"] for s in info["sessions"]}) == 3, "session_id reused")
    check(info["ok"] and info["ack"] == "APP_ACK" and info["deliveries"] == 1
          and all(info[k]["rejected"] and info[k]["deliveries"] == 1
                  for k in ("replay_current", "replay_previous"))
          and info["same_id_current"] == info["same_id_new"] == "duplicate request_id",
          "inconsistent delivery report")
    return {"ok": True, "records": len(packets), "client_hello": hellos,
            "identical_ciphertext": ids, "plaintext_found": False,
            "deliveries_in_report": info["deliveries"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="каталог с PCAP и JSON демонстрации")
    print(json.dumps(verify(parser.parse_args().directory), indent=2))
