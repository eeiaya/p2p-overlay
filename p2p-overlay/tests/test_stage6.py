"""Проверки реальных процессов, протокола измерений и повторного анализа."""
from __future__ import annotations

import asyncio
import dataclasses
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

from overlay.config import Config
from overlay.dht.contact import Contact
from overlay.dht.routing import RoutingTable
from overlay.dht.maintenance import RoutingMaintenance
from overlay.node import Node
from scripts.experiment.checks import validate
from scripts.experiment.network import bootstrap
from scripts.experiment.trials import eligible, schedule
from scripts.run_stage6 import ROOT, collect, parameters
from scripts.plot_stage6 import render
from scripts.verify_stage6 import load_run, stats, verify


class DesignTests(unittest.TestCase):
    def test_graphs_are_closed_or_centered(self):
        self.assertEqual(bootstrap("ring", 6), [5, 0, 1, 2, 3, 4])
        self.assertEqual(bootstrap("star", 6), [None, 0, 0, 0, 0, 0])
        with self.assertRaises(ValueError):
            bootstrap("other", 6)

    def test_seed_controls_pairs_not_identity(self):
        plan = schedule(list(range(20)), 93)
        self.assertEqual(plan, schedule(list(range(20)), 93))
        self.assertNotEqual(plan, schedule(list(range(20)), 94))
        self.assertTrue(all(source != target for source, target in plan))
        self.assertEqual(set(x for x, _ in plan), set(range(20)))

    def test_control_window(self):
        first = dict(at_ns=0, success=.95, contacts=100)
        last = dict(at_ns=1_000_000_000, success=1, contacts=110, window_samples=[])
        self.assertTrue(eligible([first, last], 1))
        self.assertFalse(eligible([first], 1))
        self.assertFalse(eligible([first, last], 1.1))
        for kw in (dict(success=.94), dict(contacts=111),
                   dict(window_samples=[dict(contacts=89)])):
            self.assertFalse(eligible([first, dict(last, **kw)], 1))

    def test_p95_requires_twenty_values(self):
        self.assertEqual(stats(range(1, 20))["p95"], "")
        self.assertEqual(stats(range(1, 21))["p95"], 19)
        self.assertNotIn("p99", stats(range(100)))
        self.assertEqual(stats([1, 2, 3, 7])["median"], 2.5)

    def test_bad_refresh_intervals(self):
        for opt in ("probe_interval", "refresh_interval"):
            for value in (0, -1, float("inf"), float("nan")):
                with self.assertRaises(ValueError):
                    Config(**{opt: value})

    def test_toml_and_modes(self):
        path = ROOT / "config/stage6.toml"
        _, full, conf = parameters(path, "full")
        self.assertEqual((full["nodes"], full["repetitions"]), (20, 5))
        self.assertEqual((conf["k_bucket_size"], conf["alpha"], conf["replication_factor"]),
                         (4, 3, 3))
        self.assertEqual(parameters(path, "small")[1]["nodes"], 6)
        self.assertEqual(parameters(path, "demo")[1]["repetitions"], 1)
        with tempfile.TemporaryDirectory() as tmp:
            modified = Path(tmp) / "short.toml"
            modified.write_text(path.read_text(encoding="utf-8").replace(
                "controls = 30", "controls = 29"), encoding="utf-8")
            with self.assertRaises(ValueError):
                parameters(modified, "full")


class MaintenanceTests(unittest.IsolatedAsyncioTestCase):
    async def test_settle_removes_already_finished_tasks(self):
        # Имитируем состояние до вызова отложенного callback discard.
        task = asyncio.create_task(asyncio.sleep(0))
        await task
        class Jobs(set):
            iterations = 0

            def __iter__(self):
                self.iterations += 1
                if self.iterations > 1:
                    raise AssertionError("gather loop over completed tasks")
                return super().__iter__()

        node = object.__new__(Node)
        node._tasks = Jobs([task])
        await node.settle()
        self.assertFalse(node._tasks)

    async def test_failed_probe_does_not_remove_new_address(self):
        node = object.__new__(Node)
        node.cfg = Config(dump_table=False)
        node.table = RoutingTable(bytes(32), 4)
        peer = Contact(b"x"*32, b"y"*32, "127.0.0.1", 9101)
        updated = dataclasses.replace(peer, port=9102)
        node.table.observe(peer)
        node.table.observe(updated)
        monitor = RoutingMaintenance(node)
        self.assertFalse(monitor.forget(peer, "PING"))
        self.assertEqual(node.table.get(peer.node_id), updated)
        node._is_alive = AsyncMock(return_value=True)
        await monitor.probe()
        self.assertIn(peer.node_id, node.table)
        node._is_alive.return_value = False
        await monitor.probe()
        self.assertNotIn(peer.node_id, node.table)
        self.assertEqual(monitor.events[0]["cause"], "PING")

    async def test_six_process_failures_and_csv_integrity(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample"
            await collect(path, ROOT / "config/stage6.toml", "small")
            report = verify(path, write=True)
            self.assertEqual(report["runs"], 2)
            self.assertEqual(report["nodes"], 6)
            self.assertTrue(report["code_matches"])
            self.assertEqual(report, verify(path))
            render(path)
            self.assertNotIn("__DATA__", (path / "stage6.html").read_text(encoding="utf-8"))
            self.assertFalse(list(path.rglob("*.key")))
            file = path / "observers.csv"
            file.write_text("changed", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "CSV differs"):
                verify(path)


class EvidenceTests(unittest.TestCase):
    folder = ROOT / "experiments" / "stage6"

    def test_complete_series(self):
        summary = verify(self.folder)
        self.assertEqual((summary["mode"], summary["runs"]), ("full", 10))
        self.assertEqual((summary["controls"], summary["warm_messages"]), (300, 300))

    def test_invalid_claims_rejected(self):
        import json
        meta = json.loads((self.folder / "manifest.json").read_text(encoding="utf-8"))
        for attack in ("relay", "candidate", "confirmation", "detection", "replica", "table"):
            with self.subTest(case=attack):
                data = load_run(self.folder, "star-01")
                if attack == "relay":
                    data["chat"]["relay"]["node"] = data["chat"]["sender"]
                elif attack == "candidate":
                    data["interrupted"]["in_flight"]["at_ns"] = data["finished_ns"]
                elif attack == "confirmation":
                    data["chat"]["receipts"][3]["ack"] = "TUNNEL_ACK"
                elif attack == "detection":
                    data["storage"]["seed"]["observers"].popitem()
                elif attack == "replica":
                    data["storage"]["publish"]["holders"].pop()
                else:
                    next(iter(data["tables"].values()))["total"] += 1
                with self.assertRaises(ValueError):
                    validate(data, meta)
