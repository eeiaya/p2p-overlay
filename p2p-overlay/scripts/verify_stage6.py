"""Повторная проверка результатов этапа 6 по сырым JSON, без работающих узлов."""
from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from scripts.experiment.checks import validate
from scripts.run_stage6 import parameters, version
from scripts.verify_capture import check, verify as verify_capture


def stats(values):
    rows = sorted(values)
    n = len(rows)
    def rounded(x):
        return round(x, 6)
    return dict(n=n, minimum=rounded(min(rows)), maximum=rounded(max(rows)),
                median=rounded(statistics.median(rows)), mean=rounded(statistics.mean(rows)),
                p95=rounded(rows[math.ceil(.95 * n) - 1]) if n >= 20 else "")


def load_run(folder, label):
    path = folder / (label + ".json")
    packed = folder / (label + ".json.gz")
    check(path.exists() != packed.exists(), f"expected exactly one raw file for {label}")
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    with gzip.open(packed, "rt", encoding="utf-8") as f:
        return json.load(f)


def elapsed(start, end):
    return round((end - start) / 1e6, 6)


def measure(data, traces, tables):
    tags = dict(scheme=data["scheme"], run=data["repetition"])
    small = "small_failure" in data
    seed = data["small_failure"] if small else data["storage"]["seed"]
    observations = []
    for nid, event in seed["observers"].items():
        row = dict(**tags, node=nid, cause=event["cause"],
                   detected_ms=elapsed(seed["sent_ns"], event["removed_ns"]),
                   refreshed_ms=elapsed(seed["sent_ns"], event["refresh_ns"]),
                   refresh_lookup_id=event["lookup_id"])
        observations.append(row)
    tables["observers"].extend(observations)
    partial = sum(t["total"] < len(data["nodes"])-1 for t in data["tables"].values())
    row = dict(**tags, nodes=len(data["nodes"]), partial_tables=partial,
               convergence_ms=elapsed(data["started_ns"], data["rounds"][-1]["at_ns"]),
               rounds=len(data["rounds"]), contacts=data["rounds"][-1]["contacts"],
               observers=len(observations),
               seed_detection_ms=max(x["detected_ms"] for x in observations),
               seed_refresh_ms=max(x["refreshed_ms"] for x in observations))
    tables["trials"].append(row)
    if small:
        return
    chat = data["chat"]
    holder = data["storage"]["holder"]
    relay = chat["relay"]
    rows = chat["receipts"]
    interrupted = traces[data["interrupted"]["lookup"]["lookup_id"]]
    row.update(holder_read_ms=elapsed(holder["sent_ns"], holder["ack_ns"]),
               interrupted_lookup_ms=interrupted["duration_ms"],
               tunnel_build_ms=chat["built"]["build_ms"],
               first_message_ms=rows[0]["delivery_ms"],
               recovery_ms=elapsed(relay["sent_ns"], relay["ack_ns"]))
    for key in data["controls"]:
        t = traces[key]
        tables["lookups"].append(dict(**tags, lookup_id=key, source=t["initiator"],
            target=t["target"], via=t["found_via"], lookup_ms=t["duration_ms"],
            rpc_count=t["rpc_count"], iterations=t["iteration_count"],
            timeouts=t["timeouts"], errors=t["errors"], success=int(t["result"]["found"])))
    for i, receipt in enumerate(rows):
        phase = "first" if i == 0 else "recovery" if i == len(rows) - 1 else "warm"
        tables["messages"].append(dict(**tags, phase=phase, message_id=receipt["message_id"],
            tunnel_id=receipt["tunnel_id"], delivery_ms=receipt["delivery_ms"],
            attempts=receipt["attempts"], ack=receipt["ack"]))


def csv_text(rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


def exports(tables, directory, write):
    for scheme in ("star", "ring"):
        metrics = defaultdict(list)
        for t in tables["trials"]:
            if t["scheme"] == scheme:
                for k, v in t.items():
                    if k.endswith("_ms") or k in ("partial_tables", "contacts"):
                        metrics[k].append(v)
        for t in tables["lookups"]:
            if t["scheme"] == scheme:
                for k in ("lookup_ms", "rpc_count", "iterations", "success"):
                    metrics[k].append(t[k])
        for t in tables["messages"]:
            if t["scheme"] == scheme and t["phase"] == "warm":
                metrics["warm_message_ms"].append(t["delivery_ms"])
        for name, values in metrics.items():
            tables["summary"].append(dict(scheme=scheme, metric=name, **stats(values)))
    for name, rows in tables.items():
        if not rows:
            continue
        path = directory / (name + ".csv")
        expected = csv_text(rows)
        if write:
            path.write_text(expected, encoding="utf-8", newline="")
        else:
            check(path.read_text(encoding="utf-8") == expected, f"CSV differs from JSON: {name}")


def verify(directory, write=False):
    meta = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    check(meta["format"] == 1 and meta["mode"] in ("demo", "small", "full"), "unknown manifest")
    _, cfg, params = parameters(directory / "stage6.toml", meta["mode"])
    check(cfg == meta["options"] and json.loads(json.dumps(params)) == meta["parameters"],
          "configuration mismatch")
    if meta["mode"] != "small":
        verify_capture(directory / "security")
        tests = (directory / "security-tests.txt").read_text(encoding="utf-8")
        check(tests.rstrip().endswith("OK") and all(
            any(line.startswith(name+" ") and line.endswith("... ok") for line in tests.splitlines())
            for name in ("test_untrusted_client_identity_refused", "test_modified_ciphertext_cannot_be_read",
                         "test_replay_within_session", "test_replay_from_closed_session_at_same_position")),
            "negative security tests missing")
    tables = defaultdict(list)
    for i in range(1, cfg["repetitions"]+1):
        previous = None
        for scheme in ("star", "ring"):
            label = f"{scheme}-{i:02d}"
            data = load_run(directory, label)
            check(data["scheme"] == scheme and data["repetition"] == i and
                  data["seed"] == cfg["seed"] + i - 1, f"mislabeled run {label}")
            traces = validate(data, meta)
            if previous is not None:
                check(previous == data["plan"], "identity or plan changed within a pair")
            previous = data["plan"]
            measure(data, traces, tables)
    exports(tables, directory, write)
    return dict(ok=True, mode=meta["mode"], runs=len(tables["trials"]),
                code_matches=meta["code_sha256"] == version(), nodes=cfg["nodes"],
                controls=len(tables["lookups"]),
                warm_messages=sum(t["phase"] == "warm" for t in tables["messages"]),
                schemes=["star", "ring"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(verify(parser.parse_args().directory), indent=2))
