"""Проверки запуска узлов через промежуточный процесс виртуального окружения."""
from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from overlay.config import Config
from overlay.security.pki import LabCA
from overlay.transport.endpoint import Endpoint
from scripts.experiment.network import Worker, free_ports


class LauncherTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.node = Worker(Path(tmp.name), 4, "", free_ports(1)[0], LabCA())
        self.addAsyncCleanup(self.node.stop)

    async def test_forwarded_stdio_with_distinct_launcher_pid(self):
        # Имитируем перенаправление стандартных потоков запускателем venv.
        create = asyncio.create_subprocess_exec

        async def launch(*args, **kwargs):
            command = "import subprocess,sys; sys.exit(subprocess.call(sys.argv[1:]))"
            return await create(sys.executable, "-c", command, *args, **kwargs)

        with patch("asyncio.create_subprocess_exec", launch):
            await self.node.start()
            first = self.node.starts[0]
            self.assertNotEqual(first["pid"], first["launcher_pid"])
            self.assertEqual(self.node.proc.pid, first["launcher_pid"])
            self.assertEqual((await self.node.ask("snapshot"))["node_id"], self.node.node_id)
            crash = await self.node.kill()
            self.assertEqual(crash["exit_code"], 73)
            self.assertEqual(crash["pid"], first["pid"])
            self.assertEqual(crash["launcher_pid"], first["launcher_pid"])
            self.assertFalse(self.node.alive)
            await self.node.start()
            self.assertEqual(self.node.worker_pid, self.node.starts[-1]["pid"])
            self.assertEqual(self.node.starts[-1]["node_id"], first["node_id"])
            self.assertEqual(self.node.starts[-1]["port"], first["port"])
            await self.node.stop()
            self.assertEqual(self.node.proc.returncode, 0)

    async def reject(self, key, wrong_value, reason):
        read = self.node.read

        async def altered_hello():
            message = await read()
            message[key] = wrong_value
            return message

        with patch.object(self.node, "read", altered_hello):
            with self.assertRaisesRegex(RuntimeError, reason):
                await self.node.start()
        self.assertEqual(self.node.starts, [])
        self.assertIsNone(self.node.worker_pid)

    async def test_wrong_identity_still_rejected(self):
        await self.reject("node_id", "00" * 32, "n04 NodeID mismatch")

    async def test_wrong_port_still_rejected(self):
        await self.reject("port", 0, "n04 port mismatch")

    async def test_invalid_pid_still_rejected(self):
        await self.reject("pid", False, "n04 invalid worker PID")

    async def test_bound_port_available_while_connections_are_draining(self):
        cfg = Config(state_dir=str(self.node.directory / "extra"), port=0)
        LabCA().issue(cfg)
        endpoint = Endpoint(cfg)
        await endpoint.start()
        self.addAsyncCleanup(endpoint.stop)
        port = endpoint.port
        self.assertGreater(port, 0)
        endpoint._server.close()
        self.assertEqual(endpoint.port, port)
