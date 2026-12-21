"""Одна холодная сеть. Все решения по планированию принимает оркестратор."""
from __future__ import annotations

import asyncio
import random
import time

from overlay.dht.ids import dht_key_for_node
from .network import require


def contacts(table):
    return {entry["id"] for b in table["buckets"] for entry in b["contacts"]}


def schedule(ids, seed):
    """Фиксируем до запуска процессов по одному запросу от каждого узла."""
    rng = random.Random(seed)
    plan = list(ids)
    rng.shuffle(plan)
    return list(zip(plan, plan[1:] + plan[:1]))


def eligible(rounds, window):
    if len(rounds) < 2:
        return False
    a, b = rounds[-2:]
    samples = [a["contacts"], *[v["contacts"] for v in b["window_samples"]], b["contacts"]]
    return (min(a["success"], b["success"]) >= .95 and a["contacts"] > 0
            and max(samples) - min(samples) <= a["contacts"] * .10
            and b["at_ns"] - a["at_ns"] >= window * 1e9)


async def converge(net, cfg, result):
    rounds = result["rounds"] = []
    plan = result["plan"]
    for _ in range(cfg["rounds_limit"]):
        window_samples = []
        if rounds:
            for _sample in range(3):
                await asyncio.sleep(cfg["window"] / 3)
                current = await net.all("events")
                total = sum(len(s["contacts"]) for s in current.values())
                window_samples.append(dict(at_ns=time.perf_counter_ns(), contacts=total))
        answers = await asyncio.gather(*(net.by_id[a].ask("lookup", b, False)
                                         for a, b in plan))
        tables = await net.all("snapshot")
        counts = {nid: t["total"] for nid, t in tables.items()}
        rounds.append(dict(at_ns=time.perf_counter_ns(), window_samples=window_samples,
                           counts=counts, contacts=sum(counts.values()),
                           success=sum(x["found"] for x in answers) / len(answers),
                           ids=[x["lookup_id"] for x in answers]))
        if eligible(rounds, cfg["window"]):
            result["tables"] = tables
            return
    raise RuntimeError("operational convergence not reached")


async def controls(net, result, cfg):
    tables = result["tables"]
    pairs = [(node, dst) for node, table in tables.items() for dst in tables
             if dst != node and dst not in contacts(table)]
    random.Random(cfg["seed"]).shuffle(pairs)
    rows = result["controls"] = []
    for node, dst in pairs:
        answer = await net.by_id[node].ask("lookup", dst, True)
        if answer is None:  # между снимком и вызовом цель уже попала в корзину
            continue
        rows.append(answer["lookup_id"])
        if len(rows) == cfg["controls"]:
            return
    raise RuntimeError(f"only {len(rows)} distinct absent targets, need {cfg['controls']}")


async def wait_clean(net, before, crash, limit, *, repair=False):
    """Узлам не сообщается о сбое. Наблюдаем изменения только через локальный IPC."""
    victim = crash["node"]
    witnesses = {nid for nid, snap in before.items() if victim in snap["contacts"]}
    crash["witnesses"] = sorted(witnesses)
    require(witnesses, "nobody had the failed contact")
    deadline = time.monotonic() + limit
    while True:
        states = await net.all("events")
        seen = {}
        for nid in witnesses:
            event = next((e for e in states[nid]["events"]
                          if e["peer"] == victim and e["removed_ns"] >= crash["sent_ns"]), None)
            if event and (not repair or event.get("answers", 0) > 0):
                seen[nid] = event
        if set(seen) == witnesses and not any(victim in s["contacts"] for s in states.values()):
            return dict(observers=seen, cleared_ns=time.perf_counter_ns(),
                        survivors=sorted(states))
        require(time.monotonic() < deadline,
                f"not all observers removed {victim[:8]} ({len(seen)}/{len(witnesses)})")
        await asyncio.sleep(.035)


def select_roles(net):
    # Выбираем запись, три ближайших хранителя которой не включают seed.
    # Названия и весь набор ID существуют только у оркестратора.
    ids = list(net.by_id)
    for owner in reversed(ids[1:]):
        key = int.from_bytes(dht_key_for_node(bytes.fromhex(owner)), "big")
        holders = sorted(ids, key=lambda x: int(x, 16) ^ key)[:3]
        readers = [i for i in ids[1:] if i != owner and i not in holders]
        if ids[0] not in holders and readers:
            return net.by_id[owner], net.by_id[readers[0]], holders
    raise RuntimeError("no independent reader for STORE")


async def storage(net, output, cfg):
    seed = net.nodes[0]
    owner, reader, expected = select_roles(net)
    trial = output["storage"] = dict(owner=owner.node_id, reader=reader.node_id)
    pub = trial["publish"] = await owner.ask("publish")
    require(pub["success"] and pub["holders"] == expected, "not the three closest replicas")
    trial["original"] = await reader.ask("read", owner.node_id)
    require(trial["original"]["record"], "original record missing")

    # Отказ точки входа. Участники сами замечают разрыв по PING или RPC.
    old = trial["before_seed"] = await net.all("snapshot")
    before = {k: {"contacts": list(contacts(v))} for k, v in old.items()}
    down = trial["seed"] = await seed.kill()
    down.update(await wait_clean(net, before, down, cfg["detection_limit"], repair=True))
    trial["after_seed"] = await net.all("snapshot")
    trial["lookup"] = await reader.ask("lookup", owner.node_id, False)
    trial["read_without_seed"] = await reader.ask("read", owner.node_id)
    require(trial["lookup"]["found"] and
            trial["read_without_seed"]["record"] == trial["original"]["record"],
            "lookup or read failed without bootstrap")
    down["restart"] = await net.restart(seed)

    # Отдельная инъекция отказа хранителя. Не даём владельцу повторить STORE.
    victim = net.by_id[next(x for x in pub["holders"] if x != owner.node_id)]
    before = await net.all("events")
    down = trial["holder"] = await victim.kill()
    trial["read_without_holder"] = await reader.ask("read", owner.node_id)
    down["ack_ns"] = time.perf_counter_ns()
    read = trial["read_without_holder"]
    require(read["record"] == trial["original"]["record"] and read["holders"]
            and set(read["holders"]) <= set(expected) - {victim.node_id},
            "read failed without one replica")
    down.update(await wait_clean(net, before, down, cfg["detection_limit"]))
    down["restart"] = await net.restart(victim)


async def interrupted_lookup(net, output, cfg):
    before = await net.all("events")
    # Первый кандидат из реального shortlist инициатора. Цели нет в его таблице.
    for source, state in before.items():
        targets = set(before) - {source} - set(state["contacts"])
        if targets and len(state["contacts"]) >= 3:
            target = min(targets)
            candidate = min(state["contacts"], key=lambda x: int(x, 16) ^ int(target, 16))
            break
    else:
        raise RuntimeError("no indirect lookup possible")
    victim = net.by_id[candidate]
    trial = output["interrupted"] = dict(source=source, target=target,
                                         initial=state["contacts"])
    await victim.ask("arm", source, target)
    lookup = asyncio.create_task(net.by_id[source].ask("lookup", target, True))
    try:
        rpc = trial["in_flight"] = await asyncio.wait_for(victim.read(), 4)
        require(rpc["event"] == "in_flight" and not lookup.done(), "missed RPC")
        down = trial["candidate"] = await victim.kill()
        reply = trial["lookup"] = await lookup
        require(reply and reply["absent"] and reply["found"] and reply["via"],
                "lookup did not recover")
    finally:
        if not lookup.done():
            lookup.cancel()
        await asyncio.gather(lookup, return_exceptions=True)
    down.update(await wait_clean(net, before, down, cfg["detection_limit"]))
    down["restart"] = await net.restart(victim)


async def messages(net, output, cfg):
    receiver = net.by_id[output["storage"]["owner"]]
    sender = net.by_id[output["storage"]["reader"]]
    trial = output["chat"] = dict(sender=sender.node_id, receiver=receiver.node_id)
    built = trial["built"] = await sender.ask("build", receiver.node_id)
    tid = built["tunnel_id"]
    texts = [f"stage6-{i:04d} Проверка маршрута" for i in range(cfg["warm_messages"] + 2)]
    receipts = trial["receipts"] = []
    for text in texts[:-1]:
        receipt = await sender.ask("send", tid, text)
        require(receipt["tunnel_id"] == tid and receipt["ack"] == "APP_ACK",
                "message did not use active tunnel")
        receipts.append(receipt)
    relay = net.by_id[built["route"][-2]]
    before = await net.all("events")
    down = trial["relay"] = await relay.kill()
    received = await sender.ask("send", tid, texts[-1])
    down["ack_ns"] = time.perf_counter_ns()
    receipts.append(received)
    require(received["tunnel_id"] != tid and received["ack"] == "APP_ACK"
            and relay.node_id not in received["route"], "route not replaced")
    await sender.ask("close", received["tunnel_id"])
    down.update(await wait_clean(net, before, down, cfg["detection_limit"]))
    history = await receiver.ask("history")
    require([m["text"] for m in history] == texts and
            [r["message_id"] for r in receipts] == [m["message_id"] for m in history],
            "missing or duplicated deliveries")
    trial["inbox"] = [dict(message_id=m["message_id"], tunnel_id=m["tunnel_id"],
                           status=m["status"], peer=m["peer"]) for m in history]


async def small(net, output, cfg):
    seed = net.nodes[0]
    before = await net.all("events")
    output["small_before"] = {nid: r["contacts"] for nid, r in before.items()}
    down = output["small_failure"] = await seed.kill()
    down.update(await wait_clean(net, before, down, cfg["detection_limit"], repair=True))
    down["lookup"] = await net.nodes[1].ask("lookup", net.nodes[-1].node_id, False)
    output["after"] = await net.all("snapshot")
    require(down["lookup"]["found"], "network failed without seed")


async def execute(net, cfg, data, short=False):
    data.update(plan=schedule(list(net.by_id), cfg["seed"]), started_ns=time.perf_counter_ns())
    await net.launch()
    await converge(net, cfg, data)
    if short:
        return await small(net, data, cfg)
    await controls(net, data, cfg)
    await storage(net, data, cfg)
    await interrupted_lookup(net, data, cfg)
    await messages(net, data, cfg)
