"""Проверки по сырым данным. Рабочие узлы и их закрытые ключи не требуются."""
from __future__ import annotations

import math

from overlay.dht.ids import dht_key_for_node
from overlay.dht.record import NodeRecord, validate_record
from scripts.verify_capture import check
from .network import bootstrap
from .trials import contacts, eligible, schedule


def table_check(tables, ids, k):
    check(set(tables) == ids, "missing routing table")
    for local, table in tables.items():
        check(local == table["node_id"] and table["k"] == k, "wrong table owner or k")
        members = contacts(table)
        check(members <= ids - {local} and len(members) == table["total"] ==
              sum(b["size"] for b in table["buckets"]), "duplicate or unknown contact")
        for b in table["buckets"]:
            check(0 < b["size"] == len(b["contacts"]) <= b["capacity"] == k, "bucket capacity")
            for c in b["contacts"]:
                check((int(c["id"], 16) ^ int(local, 16)).bit_length() - 1 == b["index"],
                      "wrong XOR bucket")


def trace_check(t, alpha):
    batches = t["iterations"]
    queries = [q for step in batches for q in step["queried"]]
    check(t["iteration_count"] == len(batches) and t["alpha"] == alpha and
          all(1 <= len(step["queried"]) <= alpha for step in batches), "bad iterations")
    check(t["rpc_count"] == len(queries) == len({q["id"] for q in queries}), "bad RPC count")
    check(t["errors"] == sum(q["outcome"] == "error" for q in queries) and
          t["timeouts"] == sum(q["outcome"] == "timeout" for q in queries), "bad RPC outcomes")
    check(0 <= t["duration_ms"] < math.inf, "lookup time")
    success = {q["id"]: q for q in queries if q["outcome"] == "ok"}
    target = t["target"]
    check(t["result"]["found"] == (target in success), "target did not answer")
    if target in success:
        via = success[target]["via"]
        check(t["found_via"] == via == t["discovered"][target] and
              (not via or via in success), "wrong lookup predecessor")
    return queries


def check_failure(d, nodes, start, end):
    victim = d["node"]
    check(victim in nodes and d["exit_code"] != 0 and
          any(s["pid"] == d["pid"] for s in nodes[victim]["starts"]), "no real process exit")
    check(start < d["sent_ns"] <= d["exited_ns"] <= d["cleared_ns"] <= end,
          "invalid failure timeline")
    check(set(d["survivors"]) == set(nodes) - {victim}, "other processes missing")
    check(set(d["observers"]) == set(d["witnesses"]) != set(), "missing failure detection")
    for nid, event in d["observers"].items():
        check(nid in d["survivors"] and event["peer"] == victim and
              d["sent_ns"] <= event["removed_ns"] <= d["cleared_ns"], "wrong detection time")
    if "restart" in d:
        restart = d["restart"]
        check(restart["joined_ns"] >= d["cleared_ns"] and
              any(s["pid"] == restart["pid"] and d["exited_ns"] < s["ready_ns"]
                  <= restart["joined_ns"] for s in nodes[victim]["starts"]),
              "restart not recorded")


def storage_check(s, ids, traces):
    owner, reader, pub = s["owner"], s["reader"], s["publish"]
    key = dht_key_for_node(bytes.fromhex(owner))
    closest = sorted(ids, key=lambda x: int(x, 16) ^ int.from_bytes(key, "big"))[:3]
    check(pub["holders"] == closest and pub["key"] == key.hex() and pub["success"]
          and reader not in closest and reader != owner and s["seed"]["node"] not in closest,
          "replication is not on three closest nodes")
    check(traces[pub["lookup_id"]]["target"] == pub["key"], "missing STORE lookup")
    lost = s["holder"]["node"]
    check(lost in closest and lost != owner, "wrong replica failure")
    record = s["original"]["record"]
    check(record["node_id"] == owner and record["sequence"] == pub["sequence"], "wrong record")
    for phase in ("original", "read_without_seed", "read_without_holder"):
        entry = s[phase]
        t = traces[entry["lookup_id"]]
        allowed = set(closest) - ({lost} if phase == "read_without_holder" else set())
        check(t["initiator"] == reader and t["target"] == pub["key"] and
              entry["record"] == record and set() < set(entry["holders"]) <= allowed and
              t["value"]["holders"] == entry["holders"] and t["value"]["found"] and
              t["value"]["best_sequence"] == pub["sequence"], "wrong FIND_VALUE result")
        # Оцениваем срок на момент опыта, чтобы архив не устарел через три минуты.
        validate_record(NodeRecord.from_wire(record), now=int(t["started_at"]))
    lookup = traces[s["lookup"]["lookup_id"]]
    check(lookup["result"]["found"] and lookup["initiator"] == reader
          and lookup["target"] == owner, "FIND_NODE without seed failed")


def chat_check(chat, events, cfg, params):
    built, rows, inbox = chat["built"], chat["receipts"], chat["inbox"]
    old, new = built["tunnel_id"], rows[-1]["tunnel_id"]
    check(len(rows) == len(inbox) == cfg["warm_messages"] + 2 and old != new,
          "missing message observations or new tunnel")
    victim = chat["relay"]["node"]
    check(victim in built["route"][1:-1] and victim not in rows[-1]["route"],
          "failed relay still on path")
    check(all(r["tunnel_id"] == old and r["route"] == built["route"] for r in rows[:-1])
          and rows[0]["first_message"] and not any(r["first_message"] for r in rows[1:-1]),
          "cold/warm separation")
    for i, row in enumerate(rows):
        route = row["route"]
        check(route[0] == chat["sender"] and route[-1] == chat["receiver"] and
              len(route) == len(set(route)) == params["relay_count"] + 2 >= 4
              and route == row["confirmed"] and row["tls"] == "TLSv1.3"
              and row["ack"] == "APP_ACK" and 0 <= row["delivery_ms"] < math.inf,
              "bad route, TLS or ACK")
        check(inbox[i] == dict(message_id=row["message_id"], tunnel_id=row["tunnel_id"],
                               status="received", peer=chat["sender"]), "wrong inbox")
    mids = [r["message_id"] for r in rows]
    check(len(set(mids)) == len(mids), "duplicate message")
    for kind, node in (("RECEIVED", chat["receiver"]), ("DELIVERED", chat["sender"])):
        check([e["message_id"] for e in events if e["event"] == kind and e["node"] == node]
              == mids, "wrong delivery log")
    check(any(e["event"] == "REBUILT" and e["previous"] == old
              and e["tunnel_id"] == new for e in events), "no rebuild")
    for row, count in ((rows[0], len(rows)-1), (rows[-1], 1)):
        path = [e for e in events if e["tunnel_id"] == row["tunnel_id"]]
        for index, relay in enumerate(row["route"][1:-1], 1):
            for kind in ("FORWARD", "HOP_ACK"):
                check(sum(e["event"] == kind and e["node"] == relay and e["index"] == index
                          for e in path) >= count + 2, "missing relay traffic")


def validate(data, meta):
    cfg, params = meta["options"], meta["parameters"]
    nodes = {n["id"]: n for n in data["nodes"]}
    ids = set(nodes)
    count = cfg["nodes"]
    check(len(nodes) == len(data["nodes"]) == count and
          len({n["port"] for n in nodes.values()}) == count, "wrong N or repeated port")
    check([n["seed"] for n in data["nodes"]] == bootstrap(data["scheme"], count),
          "bootstrap graph mismatch")
    check(data["code_sha256"] == meta["code_sha256"] and not data.get("failure"),
          "incomplete run or different code")
    traces = {t["lookup_id"]: t for t in data["lookups"]}
    check(len(traces) == len(data["lookups"]), "nonunique lookup id")
    for t in traces.values():
        trace_check(t, params["alpha"])
    plan = [tuple(p) for p in data["plan"]]
    check(plan == schedule(list(nodes), data["seed"]), "control plan changed")
    rounds = data["rounds"]
    check(eligible(rounds, cfg["window"]), "no convergence")
    for previous, current in zip(rounds, rounds[1:]):
        samples = current["window_samples"]
        check(len(samples) == 3 and all(previous["at_ns"] <= s["at_ns"] <= current["at_ns"]
              for s in samples), "missing observation window")
    for r in rounds:
        runs = [traces[i] for i in r["ids"]]
        check([(t["initiator"], t["target"]) for t in runs] == plan and
              r["success"] == sum(t["result"]["found"] for t in runs)/len(runs)
              and sum(r["counts"].values()) == r["contacts"], "invalid convergence round")
    k = params["k_bucket_size"]
    table_check(data["tables"], ids, k)
    check(rounds[-1]["counts"] == {i: t["total"] for i, t in data["tables"].items()},
          "table counts differ")
    small = meta["mode"] == "small"
    primary = data["small_failure"] if small else data["storage"]["seed"]
    seed = data["nodes"][0]["id"]
    check(primary["node"] == seed, "wrong seed")
    after = data["after"] if small else data["storage"]["after_seed"]
    table_check(after, ids - {seed}, k)
    losses = [primary]
    if small:
        check(set(primary["observers"]) == {i for i, ids_before in data["small_before"].items()
                                           if seed in ids_before}, "small observer mismatch")
        check(traces[primary["lookup"]["lookup_id"]]["result"]["found"],
              "small network failed after seed loss")
    else:
        store, interrupted, chat = data["storage"], data["interrupted"], data["chat"]
        losses.extend([store["holder"], interrupted["candidate"], chat["relay"]])
        table_check(store["before_seed"], ids, k)
        check({i for i, t in store["before_seed"].items() if seed in contacts(t)}
              == set(primary["observers"]), "observer selection mismatch")
        partial = sum(t["total"] < count - 1 for t in data["tables"].values())
        check(partial / count >= .8, "DHT degenerate, less than 80% partial tables")
        controls = [traces[i] for i in data["controls"]]
        check(len(controls) == cfg["controls"] == len({(t["initiator"], t["target"])
                                                       for t in controls}) and len(controls) >= 30,
              "too few distinct lookups")
        for t in controls:
            check(t["kind"] == "find_node" and t["result"]["found"] and t["found_via"]
                  and t["iteration_count"] >= 2, "target not reached via intermediate node")
        storage_check(store, ids, traces)
        t = traces[interrupted["lookup"]["lookup_id"]]
        signal, victim = interrupted["in_flight"], interrupted["candidate"]
        check(t["initiator"] == signal["source"] == interrupted["source"] and
              t["target"] == signal["target"] == interrupted["target"] and
              t["target"] not in interrupted["initial"] and t["found_via"] and
              t["result"]["found"] and signal["at_ns"] <= victim["sent_ns"] and
              any(q["id"] == victim["node"] and q["outcome"] in ("timeout", "error")
                  for q in t["iterations"][0]["queried"]), "candidate was not lost during lookup")
        chat_check(chat, data["tunnel_events"], cfg, params)
        for past, later in zip(losses, losses[1:]):
            check(past["restart"]["joined_ns"] <= later["sent_ns"], "overlapping failures")
        for down in (store["holder"], chat["relay"]):
            check(down["exited_ns"] <= down["ack_ns"] <= data["finished_ns"], "early ACK")
    for loss in losses:
        check_failure(loss, nodes, data["started_ns"], data["finished_ns"])
    for nid, event in primary["observers"].items():
        trace = traces[event["lookup_id"]]
        check(event["removed_ns"] <= event["refresh_ns"] <= primary["cleared_ns"]
              and trace["initiator"] == nid and trace["target"] == seed
              and trace["result"]["closest"] and not trace["result"]["found"],
              "DHT refresh missing")
    return traces
