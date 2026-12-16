"""Регрессия: узел, запущенный через CLI, сам очищает истёкшие записи по TTL,
даже если он ничего не публикует (раньше фоновая очистка включалась только
при publish_self)."""
import argparse
import json
import tempfile
import time
import unittest
from pathlib import Path

from overlay.cli import amain
from overlay.config import load_config
from overlay.security.pki import LabCA
from overlay.dht.ids import dht_key_for_node
from overlay.dht.record import NodeRecord
from overlay.identity.identity import Identity


class CliMaintenance(unittest.IsolatedAsyncioTestCase):
    async def test_cli_node_purges_expired_records_without_publishing(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "state"
            state.mkdir()
            owner = Identity.generate()
            now = int(time.time())
            rec = NodeRecord.create(owner, ["127.0.0.1:9"], 1, now, 1)   # живёт ~1 с
            key = dht_key_for_node(owner.node_id)
            (state / "store.json").write_text(json.dumps({key.hex(): rec.to_wire()}))
            cfg = Path(d) / "node.toml"
            cfg.write_text(f'''[node]
name = "cli-test"
port = 0
state_dir = "{state.as_posix()}"

[records]
ttl = 1
maintenance_interval = 0.2
publish_self = false
''')
            LabCA().issue(load_config(cfg))
            ns = argparse.Namespace(config=str(cfg), bootstrap=None, ping=None, count=1,
                                    lookup=None, publish=False, alias=None,
                                    find_record=None, find_alias=None, run_for=2.6)
            self.assertEqual(json.loads((state / "store.json").read_text()).keys(),
                             {key.hex()})                    # до запуска запись есть
            await amain(ns)
            self.assertEqual(json.loads((state / "store.json").read_text()), {})


if __name__ == "__main__":
    unittest.main()
