"""Приёмка анализа по архиву, включая восстановление без работающей сети."""
from __future__ import annotations

import gzip
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from statistics import median
from xml.etree import ElementTree

from scripts.metrics.charts import generate
from scripts.metrics.series import LABELS, SCHEMES, compare, require_full, split_messages
from scripts.run_stage7 import EXAMPLE, build, check


class MetricTests(unittest.TestCase):
    def test_paired_differences_not_difference_of_medians(self):
        a, b = [2, 4, 20], [3, 10, 4]
        result = compare(a, b)
        self.assertNotEqual(result["median_delta"], median(b) - median(a))
        self.assertEqual(result["median_delta"], 1)
        self.assertEqual(result["ring_lower"], 1)
        self.assertEqual(result["star_lower"], 2)
        self.assertEqual(compare(a, a)["equal"], 3)
        with self.assertRaises(ValueError):
            compare(a, b[:-1])

    def test_messages_only_in_same_active_session(self):
        messages = [dict(phase=phase, tunnel_id="A" if i < 3 else "B",
                         ack="APP_ACK", message_id=str(i), delivery_ms=t)
                    for i, (phase, t) in enumerate(
                        [("first", 80), ("warm", 2), ("warm", 3), ("recovery", 60)])]
        self.assertEqual(split_messages(messages, 2), [2, 3])
        for i, fields in [(0, dict(phase="warm")), (1, dict(tunnel_id="B")),
                          (3, dict(tunnel_id="A")), (2, dict(message_id="1")),
                          (1, dict(ack="ERROR")), (1, dict(delivery_ms=float("nan")))]:
            altered = list(messages)
            altered[i] = dict(messages[i], **fields)
            with self.subTest(i=i, fields=fields), self.assertRaises(ValueError):
                split_messages(altered, 2)

    def test_demo_cannot_be_submitted_as_full(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            meta = json.loads((EXAMPLE / "source" / path.name).read_text(encoding="utf-8"))
            for mode, reps in [("small", 1), ("demo", 1), ("full", 4)]:
                meta["mode"] = mode
                meta["options"]["repetitions"] = reps
                path.write_text(json.dumps(meta), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "полная серия"):
                    require_full(path.parent)


class SeriesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = check(EXAMPLE)

    def test_sample_sizes_and_percentiles(self):
        a = self.a
        self.assertEqual(len(a.runs), 10)
        self.assertEqual(len(a.routes), 10)
        self.assertEqual(len(a.messages), 320)
        self.assertEqual(len(a.lookup_rows), 300)
        for scheme in SCHEMES:
            self.assertEqual(sum(r["n"] for r in a.depth if r["scheme"] == scheme), 150)
            for key in LABELS:
                stats = a.summary[key][scheme]
                if key in ("lookup_ms", "rpc_count", "iterations", "warm_message_ms"):
                    self.assertEqual(stats["n"], 150)
                    self.assertEqual(stats["p95"], sorted(a.samples[key][scheme])[142])
                else:
                    self.assertEqual(stats["n"], 5)
                    self.assertEqual(stats["p95"], "")
                self.assertEqual(a.paired[key]["pairs"], 5)
        for row in a.routes:
            self.assertIn(row["stopped"], row["original"])
            self.assertNotIn(row["stopped"], row["restored"])
            self.assertEqual(row["acknowledged"], 32)

    def test_charts_standalone(self):
        html = (EXAMPLE / "stage7.html").read_text(encoding="utf-8")
        figures = generate(self.a)
        self.assertEqual(len(figures), len(LABELS) + 2)
        self.assertNotIn("<script", html)
        self.assertEqual(html.count("<details"), len(figures))
        for file, svg in figures.items():
            with self.subTest(file=file):
                self.assertTrue(ElementTree.fromstring(svg).tag.endswith("}svg"))
                self.assertIn(svg, html)

    def test_rebuild_from_mixed_json_and_gzip_without_overwriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            origin = Path(tmp) / "input"
            shutil.copytree(EXAMPLE / "source", origin)
            packed = origin / "star-01.json.gz"
            raw = packed.with_suffix("")
            raw.write_bytes(gzip.decompress(packed.read_bytes()))
            packed.unlink()
            local = origin / "private.key"
            local.write_bytes(b"fixture")
            output = Path(tmp) / "output"
            build(output, origin)
            self.assertFalse((output / "source" / local.name).exists())
            self.assertTrue(raw.exists())
            with self.assertRaises(FileExistsError):
                build(output, origin)
            self.assertEqual((output / "analysis.md").read_text(encoding="utf-8"),
                             (EXAMPLE / "analysis.md").read_text(encoding="utf-8"))
            check(output)
            chart = output / "charts" / "lookup_ms.svg"
            chart.write_text("changed", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "lookup_ms.svg"):
                check(output)

    def test_inconsistent_measurements_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            shutil.copytree(EXAMPLE / "source", path / "source")
            csv = path / "source" / "trials.csv"
            csv.write_text(csv.read_text(encoding="utf-8").replace("star,1,", "star,9,"),
                           encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "CSV differs"):
                check(path)


if __name__ == "__main__":
    unittest.main()
