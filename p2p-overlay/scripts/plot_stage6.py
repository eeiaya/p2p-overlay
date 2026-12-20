"""Автономные графики по исходным результатам. Для просмотра нужен только браузер."""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from scripts.verify_stage6 import verify


def read(folder, name):
    with (folder / f"{name}.csv").open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def render(folder):
    trials = read(folder, "trials")
    summary = read(folder, "summary")
    labels = {
        "convergence_ms": ["Сходимость", "От запуска процессов до второго успешного раунда, включая окно наблюдения."],
        "seed_detection_ms": ["Обнаружение отказа", "От остановки n00 до удаления контакта последним из узлов, знавших его."],
        "seed_refresh_ms": ["Обновление DHT", "От остановки n00 до завершения повторного поиска последним наблюдателем."],
    }
    if "recovery_ms" in trials[0]:
        labels.update({
            "lookup_ms": ["Поиск узла", "Медиана времени поиска целей, отсутствовавших в таблице инициатора."],
            "tunnel_build_ms": ["Построение туннеля", "От начала построения цепочки до готовности сквозной TLS-сессии."],
            "first_message_ms": ["Первое сообщение", "От отправки первого текста по готовому туннелю до ответа получателя."],
            "warm_message_ms": ["Сообщения в сессии", "Медиана времени доставки последующих сообщений по установленной сессии."],
            "recovery_ms": ["Смена маршрута", "От остановки ретранслятора до подтверждения доставки через новый туннель."],
        })
        lookups = read(folder, "lookups")
        messages = read(folder, "messages")
        for t in trials:
            def match(row):
                return row["scheme"] == t["scheme"] and row["run"] == t["run"]
            t["lookup_ms"] = statistics.median(float(x["lookup_ms"]) for x in lookups if match(x))
            t["warm_message_ms"] = statistics.median(float(x["delivery_ms"]) for x in messages
                                                     if match(x) and x["phase"] == "warm")
    payload = dict(nodes=int(trials[0]["nodes"]), labels=labels,
                   trials=[{k: float(t[k]) for k in labels} | dict(scheme=t["scheme"],
                           run=int(t["run"]), observers=int(t["observers"])) for t in trials],
                   summary=[dict(key=r["metric"], n=int(r["n"]), scheme=r["scheme"],
                                 value=float(r["median"])) for r in summary if r["metric"] in labels])
    template = (ROOT / "scripts/experiment/report.html").read_text(encoding="utf-8")
    page = template.replace("__DATA__", json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c"))
    (folder / "stage6.html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    folder = parser.parse_args().directory
    verify(folder)
    render(folder)
    print(folder / "stage6.html")
