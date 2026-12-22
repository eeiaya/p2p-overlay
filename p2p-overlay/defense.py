"""Демонстрация для защиты. Работает из корня проекта без настройки PYTHONPATH."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from scripts.run_stage6 import collect
from scripts.run_stage7 import CONFIG, EXAMPLE, build, check
from scripts.verify_stage6 import load_run, verify


def describe(d):
    """Вернуть наблюдения в обозначениях стенда, без адресов и ключей."""
    ids = {n["id"]: n["name"] for n in d["nodes"]}

    def names(group, sep=", "):
        return sep.join(ids[i] for i in group)

    traces = {t["lookup_id"]: t for t in d["lookups"]}
    controls = [traces[i] for i in d["controls"]]
    for t in controls:
        initial = [c["id"] for b in d["tables"][t["initiator"]]["buckets"] for c in b["contacts"]]
        if (t["target"] in initial or t["target"] == t["initiator"]
                or t["discovered"].get(t["target"]) != t["found_via"] or not t["found_via"]
                or not t["result"]["found"]):
            raise ValueError(f"Недостоверный косвенный поиск {t['lookup_id']}")
    t = controls[0]
    table = d["tables"][t["initiator"]]
    partial = sum(x["total"] < len(ids) - 1 for x in d["tables"].values())
    rows = [f"{d['scheme']}-{d['repetition']:02d}. Неполные таблицы у {partial}/{len(ids)} узлов.",
            f"У {ids[t['initiator']]} до серии {table['total']} контактов. Состав корзин"]
    for b in table["buckets"]:
        rows.append(f"  {b['index']} ({b['size']}/{b['capacity']})  "
                    + names(c["id"] for c in b["contacts"]))
    rows.append(f"FIND_NODE {t['lookup_id']}. У {ids[t['initiator']]} нет адреса "
                f"{ids[t['target']]}. Контакт сообщил {ids[t['found_via']]}.")
    for it in t["iterations"]:
        rows.append(f"  Раунд {it['n']}. Опрос " + names(q["id"] for q in it["queried"]))
    rows.append(f"Цель ответила. RPC {t['rpc_count']}, время {t['duration_ms']:.3f} мс. "
                f"Проверено косвенных поисков {len(controls)}.")
    s, failure, chat = d["storage"], d["interrupted"], d["chat"]
    rows += [f"STORE. Владелец {ids[s['owner']]}, хранители {names(s['publish']['holders'])}.",
             "Без n00 выполнились FIND_NODE и FIND_VALUE.",
             f"Остановка {ids[s['holder']['node']]}. {ids[s['reader']]} получил версию "
             f"{s['publish']['sequence']} от {names(s['read_without_holder']['holders'])}.",
             f"Во время другого поиска отключён {ids[failure['candidate']['node']]}. "
             f"Цель {ids[failure['target']]} найдена через {ids[failure['lookup']['via']]}.",
             f"До отказа     {names(chat['built']['route'], ' -> ')}",
             f"Отключён      {ids[chat['relay']['node']]}"]
    relay, last = chat["relay"], chat["receipts"][-1]
    delay = (relay["ack_ns"] - relay["sent_ns"]) / 1e6
    rows += [f"После отказа  {names(last['route'], ' -> ')}",
             f"{last['tls']}, {last['ack']} через {delay:.3f} мс после остановки. "
             f"В истории {len(chat['inbox'])} уникальных сообщений."]
    return "\n".join(rows)


def present(path, report):
    security = json.loads((path / "security/summary.json").read_text(encoding="utf-8"))
    print(f"Контрольный захват. Записей {security['pcap_frames']}, открытый маркер отсутствует. "
          f"После повторов доставок {security['deliveries']}.")
    count = 0
    for i in range(1, report["runs"] // 2 + 1):
        for scheme in report["schemes"]:
            d = load_run(path, f"{scheme}-{i:02d}")
            text = describe(d)
            count += len(d["controls"])
            if report["mode"] == "demo" or (i == 3 and scheme == "star"):
                print("\n" + text)
    if count != report["controls"]:
        raise ValueError("Разное число подтверждённых поисков")
    if not report["code_matches"]:
        print("Версия измерительного кода отличается от версии при сборе.")
    print(f"\nOK. Запусков {report['runs']}, поисков {count}, "
          f"сообщений в активных сессиях {report['warm_messages']}.")
    print("Исходные данные", path.resolve())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--archive", action="store_true", help="без сети, пример star-03 из записки")
    modes.add_argument("--full", action="store_true", help="все пять пар и новый HTML-отчёт")
    args = parser.parse_args()
    output = ROOT / "runs" / datetime.now().strftime("defense_%Y%m%d_%H%M%S_%f")
    if args.archive or args.full:
        if args.archive:
            output = EXAMPLE
            print("Проверка сохранённой серии. Новая сеть не запускается.")
        else:
            build(output)
        a = check(output)
        present(output / "source", a.verification)
        print("Отчёт", output / "stage7.html")
    else:
        print("Живой опыт. Две схемы по 20 процессов, один запуск каждой.", flush=True)
        asyncio.run(collect(output, CONFIG, "demo"))
        present(output, verify(output, write=True))


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    main()
