"""Проверка исходной серии и расчёт метрик. Сеть здесь не запускается."""
from __future__ import annotations

import csv
import json
import math
from collections import Counter
from pathlib import Path
from statistics import median

from scripts.verify_stage6 import csv_text, load_run, stats, verify

SCHEMES = ("star", "ring")
LABELS = {
    "convergence_ms": "Холодная сходимость",
    "lookup_ms": "Поиск FIND_NODE",
    "rpc_count": "RPC на поиск",
    "iterations": "Итерации на поиск",
    "success_pct": "Успешные поиски",
    "tunnel_build_ms": "Построение туннеля",
    "first_message_ms": "Первое сообщение",
    "warm_message_ms": "Сообщение в активной сессии",
    "recovery_ms": "Доставка после отказа ретранслятора",
    "seed_detection_ms": "Обнаружение отказа n00",
    "seed_refresh_ms": "Обновление таблиц после отказа n00",
    "holder_read_ms": "Чтение после отказа хранителя",
    "interrupted_lookup_ms": "Поиск с отказом кандидата",
}
GROUPED = {"lookup_ms", "rpc_count", "iterations", "success_pct", "warm_message_ms"}


def unit(key):
    return "мс" if key.endswith("_ms") else "%" if key == "success_pct" else "шт."


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def number(value):
    v = float(value)
    need(math.isfinite(v) and v >= 0, "Некорректное значение измерения")
    return v


def read_rows(directory, name):
    with (directory / (name + ".csv")).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def require_full(directory):
    meta = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    cfg = meta["options"]
    need(meta["mode"] == "full" and cfg["repetitions"] >= 5
         and cfg["controls"] >= 30 and cfg["warm_messages"] >= 30,
         "Для этапа 7 нужна полная серия. Выполните python scripts/run_stage7.py")
    return meta


def compare(star, ring):
    """Каждая разность относится к одной группе идентичностей."""
    need(len(star) == len(ring) > 0, "Неполные пары")
    diffs = [round(r - s, 9) for s, r in zip(star, ring)]
    return dict(pairs=len(diffs), median_delta=round(median(diffs), 9),
                min_delta=min(diffs), max_delta=max(diffs),
                ring_lower=sum(d < 0 for d in diffs), equal=diffs.count(0),
                star_lower=sum(d > 0 for d in diffs))


def split_messages(rows, expected):
    need([r["phase"] for r in rows] == ["first", *(["warm"] * expected), "recovery"],
         "Нарушена последовательность сообщений")
    need(len({r["message_id"] for r in rows}) == len(rows)
         and all(r["ack"] == "APP_ACK" for r in rows), "Ошибка подтверждения доставки")
    need(len({r["tunnel_id"] for r in rows[:-1]}) == 1
         and rows[0]["tunnel_id"] != rows[-1]["tunnel_id"], "Смена сессии внутри выборки")
    return [number(r["delivery_ms"]) for r in rows[1:-1]]


class Analysis:
    """Наблюдения, агрегаты внутри запусков и разности между схемами."""
    def __init__(self, directory: Path):
        self.meta = require_full(directory)
        self.verification = verify(directory)
        self.cfg = self.meta["options"]
        self.p = self.meta["parameters"]
        self.n = self.cfg["repetitions"]
        self.samples = {k: {s: [] for s in SCHEMES} for k in LABELS}
        self.runs, self.overlap, self.depth, self.routes = [], [], [], []
        self.warm_times = {}
        self.lookup_rows = read_rows(directory, "lookups")
        self.messages = read_rows(directory, "messages")
        trials = read_rows(directory, "trials")
        seen = set()
        for i in range(1, self.n + 1):
            pairs = []
            for scheme in SCHEMES:
                def match(r):
                    return r["scheme"] == scheme and int(r["run"]) == i
                trial, = filter(match, trials)
                rows = list(filter(match, self.lookup_rows))
                messages = list(filter(match, self.messages))
                data = load_run(directory, f"{scheme}-{i:02d}")
                roster = {node["id"] for node in data["nodes"]}
                if scheme == "star":
                    need(not seen.intersection(roster), "В разных повторах использованы общие NodeID")
                    seen.update(roster)
                pairs.append(self._one_run(trial, rows, messages, data))
            common = pairs[0] & pairs[1]
            self.overlap.append(dict(run=i, queries_per_scheme=len(pairs[0]), common=len(common)))
        self.summary = {k: {s: stats(v) for s, v in samples.items()}
                        for k, samples in self.samples.items()}
        self.paired = {k: compare(self.values(k, "star"), self.values(k, "ring"))
                       for k in LABELS}
        for s in SCHEMES:
            rows = [r for r in self.lookup_rows if r["scheme"] == s]
            counts = Counter(int(r["iterations"]) for r in rows)
            for it, count in sorted(counts.items()):
                batch = [r for r in rows if int(r["iterations"]) == it]
                self.depth.append(dict(scheme=s, iterations=it, n=count,
                    median_rpc=median(int(t["rpc_count"]) for t in batch),
                    median_ms=round(median(number(t["lookup_ms"]) for t in batch), 6)))

    def _one_run(self, trial, rows, messages, data):
        scheme, i = trial["scheme"], int(trial["run"])
        need(len(rows) == self.cfg["controls"], "Неполная серия поисков")
        warm = split_messages(messages, self.cfg["warm_messages"])
        self.warm_times[scheme, i] = warm
        tags = dict(scheme=scheme, run=i)
        result = dict(**tags, seed=data["seed"], contacts=int(trial["contacts"]),
                      partial_tables=int(trial["partial_tables"]), observers=int(trial["observers"]),
                      controls=len(rows), warm=len(warm))
        for k in LABELS:
            if k == "warm_message_ms":
                values = warm
            elif k == "success_pct":
                # Доли оцениваем по запускам. Знаменатель каждого указан явно.
                values = [100 * sum(int(r["success"]) for r in rows) / len(rows)]
            elif k in GROUPED:
                values = [number(r[k]) for r in rows]
            else:
                values = [number(trial[k])]
            self.samples[k][scheme].extend(values)
            result[k] = round(median(values), 9)
        self.runs.append(result)
        names = {node["id"]: node["name"] for node in data["nodes"]}

        def chain(route):
            return " / ".join(names[n] for n in route)

        chat = data["chat"]
        self.routes.append(dict(**tags, original=chain(chat["built"]["route"]),
                            stopped=names[chat["relay"]["node"]],
                            restored=chain(chat["receipts"][-1]["route"]),
                            acknowledged=len(chat["inbox"]), recovery_ms=result["recovery_ms"]))
        return {(r["source"], r["target"]) for r in rows}

    def values(self, metric, scheme):
        return [r[metric] for r in self.runs if r["scheme"] == scheme]

    def count(self, scheme, key):
        return self.summary[key][scheme]["n"]

    def med(self, scheme, key):
        return self.summary[key][scheme]["median"]

    def exports(self):
        summary, paired, differences = [], [], []
        for key in LABELS:
            for scheme in SCHEMES:
                summary.append(dict(metric=key, unit=unit(key), scheme=scheme,
                                    **self.summary[key][scheme]))
            u = "п.п." if key == "success_pct" else unit(key)
            paired.append(dict(metric=key, unit=u, **self.paired[key]))
            for run, (a, b) in enumerate(zip(self.values(key, "star"), self.values(key, "ring")), 1):
                differences.append(dict(metric=key, unit=u, run=run, star=a, ring=b,
                                        ring_minus_star=round(b-a, 9)))
        tables = {"statistics": summary, "by_run": self.runs, "pairs": differences,
                  "deltas": paired, "lookup_depth": self.depth,
                  "common_queries": self.overlap, "routes": self.routes}
        return {name + ".csv": csv_text(rows) for name, rows in tables.items()}
