"""Этап 4. Сверка файла, полученного в реальном локальном обмене."""
import tempfile
import unittest
from pathlib import Path

from scripts.run_security_demo import run
from scripts.verify_capture import verify


class CaptureTest(unittest.IsolatedAsyncioTestCase):
    async def test_captured_replays_and_single_delivery(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "demo"
            summary = await run(out)
            self.assertTrue(summary["ok"])
            self.assertEqual({p.name for p in out.iterdir()}, {"stage4.pcap", "summary.json"})
            evidence = verify(out)
            self.assertEqual(evidence["deliveries_in_report"], 1)
            capture = out / "stage4.pcap"
            capture.write_bytes(capture.read_bytes()[:-1])
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                verify(out)
