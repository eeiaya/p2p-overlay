"""Полная демонстрация с отдельными процессами и независимой проверкой файлов."""
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from scripts.run_tunnel_demo import run
from scripts.verify_tunnel import verify


class TunnelDemoTests(unittest.IsolatedAsyncioTestCase):
    async def test_process_failure_and_capture_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "evidence"
            with redirect_stdout(io.StringIO()):
                result = await run(out, 6, 2)
            report = verify(out)
            self.assertEqual(report["deliveries"], 3)
            self.assertIn(result["stopped"], report["before"][1:-1])
            self.assertNotIn(result["stopped"], report["after"])
            self.assertFalse(report["plaintext_found"])
            self.assertEqual({p.name for p in out.iterdir()},
                             {"summary.json", "events.jsonl", "initial.pcap", "restored.pcap"})
            path = out / "restored.pcap"
            damaged = bytearray(path.read_bytes())
            damaged[-1] ^= 1
            path.write_bytes(damaged)
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                verify(out)
