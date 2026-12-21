"""Этап 7. Новая серия, обработка готовых данных или проверка отчёта."""
from __future__ import annotations

import argparse
import asyncio
import gzip
import logging
import shutil
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from scripts.metrics import charts, report
from scripts.metrics.series import Analysis, SCHEMES, require_full
from scripts.run_stage6 import collect
from scripts.verify_stage6 import verify

EXAMPLE = ROOT / "experiments" / "stage7"
CONFIG = ROOT / "config" / "stage6.toml"


def artifacts(a):
    pictures = charts.generate(a)
    return {**a.exports(), **pictures, **report.render(a, pictures)}


def copy_source(origin, dest):
    """Переносим только проверенные протоколы испытаний и конфигурацию."""
    meta = require_full(origin)
    verify(origin)
    dest.mkdir()
    (dest / "security").mkdir()
    for name in ("manifest.json", "stage6.toml", "security-tests.txt", "security/summary.json",
                 "security/stage4.pcap", "trials.csv", "messages.csv", "lookups.csv",
                 "observers.csv", "summary.csv"):
        shutil.copyfile(origin / name, dest / name)
    for i in range(1, meta["options"]["repetitions"] + 1):
        for scheme in SCHEMES:
            name = f"{scheme}-{i:02d}.json"
            if not (origin / name).is_file():
                name += ".gz"
            shutil.copyfile(origin / name, dest / name)


def build(output, origin=None, config=CONFIG):
    if origin is not None:
        require_full(origin)
    output.mkdir(parents=True, exist_ok=False)
    source = output / "source"
    if origin is None:
        asyncio.run(collect(source, config, "full"))
        verify(source, write=True)
    else:
        copy_source(origin, source)
    # Сжимаем только собственную копию. Сохраняем исходные байты JSON.
    for scheme in SCHEMES:
        for path in source.glob(scheme + "-*.json"):
            path.with_suffix(".json.gz").write_bytes(gzip.compress(path.read_bytes(), mtime=0))
            path.unlink()
    a = Analysis(source)
    for name, content in artifacts(a).items():
        target = output / name
        target.parent.mkdir(exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    return a


def check(directory):
    a = Analysis(directory / "source")
    for name, expected in artifacts(a).items():
        if (directory / name).read_text(encoding="utf-8") != expected:
            raise ValueError(f"Файл расходится с измерениями — {name}")
    return a


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--input", type=Path, help="каталог полной серии этапа 6")
    mode.add_argument("--check", type=Path, nargs="?", const=EXAMPLE,
                      help="проверить отчёт без запуска сети, по умолчанию experiments/stage7")
    parser.add_argument("--out", type=Path, help="новая папка для результатов")
    parser.add_argument("--config", type=Path, help="TOML для нового эксперимента")
    args = parser.parse_args()
    if args.check and args.out or args.config and (args.check or args.input):
        parser.error("--out задаёт новую папку, --config доступен только при запуске сети")
    try:
        if args.check:
            output = args.check
            a = check(output)
        else:
            output = args.out or ROOT / "runs" / datetime.now().strftime("stage7_%Y%m%d_%H%M%S_%f")
            a = build(output, args.input, args.config or CONFIG)
    except FileExistsError as exc:
        parser.error(f"Каталог уже существует. Выберите новый или уберите --out. {exc.filename}")
    except (ValueError, KeyError, OSError, EOFError) as exc:
        parser.error(str(exc))
    info = a.verification
    if not info["code_matches"]:
        print("Версия кода при сборе отличается от текущей. Исходная версия указана в manifest.json.")
    print(f"OK | этап 7 | запусков {info['runs']}, поисков {info['controls']}, "
          f"сообщений в активных сессиях {info['warm_messages']}.")
    print("Отчёт", (output / "stage7.html").resolve())


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    main()
