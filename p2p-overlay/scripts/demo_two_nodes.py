"""Одна команда для E1-3: два независимых процесса на разных портах.

    python scripts/demo_two_nodes.py

node1 слушает порт из config/node1.toml; node2 (другой процесс, другой порт)
подключается, делает несколько PING/PONG и завершает соединение.
Журналы обоих узлов пишутся в logs/ и печатаются в конце.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from overlay.config import load_config
from overlay.security.pki import prepare_group

env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
logs = ROOT / "logs"
logs.mkdir(exist_ok=True)

# В обоих процессах пути state_dir отсчитываются от ROOT.
os.chdir(ROOT)
prepare_group([load_config(f"config/node{i}.toml") for i in (1, 2)])
py = [sys.executable, "-m", "overlay.cli"]
with open(logs / "node1.log", "w") as l1, open(logs / "node2.log", "w") as l2:
    n1 = subprocess.Popen(py + ["--config", "config/node1.toml"],
                          cwd=ROOT, env=env, stdout=l1, stderr=subprocess.STDOUT)
    time.sleep(1.0)  # ждём, пока node1 начнёт слушать
    n2 = subprocess.run(py + ["--config", "config/node2.toml",
                              "--ping", "127.0.0.1:9001", "--count", "5"],
                        cwd=ROOT, env=env, stdout=l2, stderr=subprocess.STDOUT)
    time.sleep(0.3)
    n1.terminate()
    n1.wait(timeout=5)

for name in ("node1", "node2"):
    print(f"===== {name}.log =====")
    print((logs / f"{name}.log").read_text())
sys.exit(n2.returncode)
