"""Сверка журнала маршрутов и экспортов внутреннего TLS без ключей и работающей сети."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.verify_capture import check, parse_pcap


def verify(directory: Path) -> dict:
    summary = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
    events = [json.loads(line) for line in
              (directory / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    first, second, restored = summary["receipts"]
    old, new = first["tunnel_id"], restored["tunnel_id"]
    check(first["route"] == second["route"] and second["tunnel_id"] == old != new,
          "reuse or replacement mismatch")
    names = summary["names"]
    check(summary["stopped"] in [names[x] for x in first["route"][1:-1]] and
          summary["stopped"] not in [names[x] for x in restored["route"]], "wrong failed relay")
    check(any(e["event"] == "REBUILT" and e["previous"] == old and e["tunnel_id"] == new
              for e in events), "no REBUILT")
    delivered = [r["message_id"] for r in summary["receipts"]]
    check(len(set(delivered)) == summary["deliveries"] == 3, "unexpected message IDs")
    for event in ("RECEIVED", "DELIVERED"):
        check([e["message_id"] for e in events if e["event"] == event] == delivered,
              f"{event} entries inconsistent")
    for r in summary["receipts"]:
        for event, pos in (("RECEIVED", -1), ("DELIVERED", 0)):
            check(any(e["event"] == event and e["message_id"] == r["message_id"] and
                      e["node"] == r["route"][pos] and e["tunnel_id"] == r["tunnel_id"]
                      for e in events), f"wrong endpoint for {event}")
        check(r["ack"] == "APP_ACK" and r["tls"] == "TLSv1.3", "no delivery ACK or TLS")
    records = []
    check(len(summary["captures"]) == 2, "expected two captures")
    for cap, r, filename in zip(summary["captures"], [first, restored],
                                ["initial.pcap", "restored.pcap"]):
        route = r["route"]
        check(len(set(route)) == len(route) == summary["relay_count"] + 2 >= 4
              and r["confirmed"] == route, "invalid tunnel route")
        check(cap["file"] == filename and cap["tunnel_id"] == r["tunnel_id"], "wrong capture")
        path_events = [e for e in events if e["tunnel_id"] == r["tunnel_id"]]
        check(all(e["route"] == route and e["node"] == route[e["index"]] for e in path_events),
              "inconsistent route")
        check({e["node"] for e in path_events if e["event"] == "ACTIVE"} == set(route),
              "confirmation missing")
        raw = (directory / filename).read_bytes()
        check(hashlib.sha256(raw).hexdigest() == cap["sha256"], "pcap SHA-256 mismatch")
        packets = list(parse_pcap(raw))
        check(len(packets) == cap["records"] and packets[0][2][0] == 22,
              "bad TLS handshake or record count")
        records.append(len(packets))
        for marker in summary["test_messages"]:
            check(marker.encode() not in raw and marker.encode() not in
                  b"".join(packet[2] for packet in packets), "plaintext in capture")

        # Один пакет TUNNEL_DATA/ACK может содержать целую группу записей TLS.
        for kind, port in (("FORWARD", packets[0][0]), ("HOP_ACK", packets[0][1])):
            stream = b"".join(p[2] for p in packets if p[0] == port)
            hops = [[(e["size"], e["tls_sha256"]) for e in path_events
                     if e["index"] == i and e["event"] == kind] for i in range(1,len(route)-1)]
            required = 2 + sum(x["tunnel_id"] == r["tunnel_id"] for x in summary["receipts"])
            for hop in hops:
                check(len(hop) >= required and hop == hops[0][:len(hop)], "different relay streams")
            offset = 0
            for size, digest in hops[0]:
                check(hashlib.sha256(stream[offset:offset+size]).hexdigest() == digest,
                      "relay hash does not match PCAP")
                offset += size
            check(offset == len(stream), "unlogged traffic")
    return dict(ok=True, deliveries=len(delivered), relays=summary["relay_count"],
                before=[names[n] for n in first["route"]], after=[names[n] for n in restored["route"]],
                tls_records=records, plaintext_found=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(verify(parser.parse_args().directory), indent=2))
