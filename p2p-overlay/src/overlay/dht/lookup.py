"""Итеративный поиск узлов (ТЗ 10.2; чек-лист E2-6).

Раундовый вариант Kademlia: на каждой итерации выбираются до ALPHA ещё не
опрошенных контактов из K ближайших известных кандидатов; запросы идут
параллельно; ответы объединяются в пул кандидатов.

Условия завершения (явно):
  * converged      — все K ближайших кандидатов, не помеченных недоступными,
                     уже опрошены (спрашивать больше некого, прогресса нет);
  * no_candidates  — у инициатора нет ни одного начального контакта;
  * max_iterations — достигнут предел итераций (защита от бесконечного поиска).
Тайм-аут или ошибка запроса помечают контакт недоступным: он выпадает из
K ближайших, и на его место попадает следующий кандидат.
"""
from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from .contact import Contact
from .ids import xor_distance


@dataclass
class QueryResponse:
    contacts: list[Contact]
    invalid: int = 0
    value: object | None = None     # значение, если узел вернул его (FIND_VALUE)


@dataclass
class LookupResult:
    target: bytes
    found: bool
    closest: list[Contact]
    trace: dict = field(default_factory=dict)
    values: list[tuple[bytes, object]] = field(default_factory=list)  # (узел, значение)


async def iterative_find_node(
    *,
    local_id: bytes,
    target: bytes,
    initial: list[Contact],
    query: Callable[[Contact], Awaitable[QueryResponse]],
    k: int,
    alpha: int,
    max_iterations: int = 20,
    rpc_timeout: float | None = None,
    on_failure: Callable[[Contact], None] | None = None,
    kind: str = "find_node",
) -> LookupResult:
    lookup_id = secrets.token_hex(6)
    started_at = time.time()
    t_start = time.perf_counter()

    cand: dict[bytes, Contact] = {}
    via: dict[bytes, bytes | None] = {}
    queried: set[bytes] = set()
    failed: set[bytes] = set()
    responded: set[bytes] = set()
    iterations: list[dict] = []
    values: list[tuple[bytes, object]] = []
    rpc_count = timeouts = errors = invalid_total = 0

    for c in initial:
        if c.node_id != local_id and c.node_id not in cand:
            cand[c.node_id] = c
            via[c.node_id] = None

    def shortlist() -> list[Contact]:
        live = [c for c in cand.values() if c.node_id not in failed]
        live.sort(key=lambda c: xor_distance(c.node_id, target))
        return live[:k]

    async def one(c: Contact):
        t0 = time.perf_counter()
        try:
            coro = query(c)
            resp = await (asyncio.wait_for(coro, rpc_timeout) if rpc_timeout else coro)
            return c, "ok", resp, (time.perf_counter() - t0) * 1000, None
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return c, "timeout", None, (time.perf_counter() - t0) * 1000, "timeout"
        except Exception as exc:  # noqa: BLE001  любая ошибка RPC = контакт недоступен
            return c, "error", None, (time.perf_counter() - t0) * 1000, str(exc)[:200]

    if not cand:
        termination = "no_candidates"
    else:
        termination = "converged"
        exhausted = True
        for n in range(1, max_iterations + 1):
            batch = [c for c in shortlist() if c.node_id not in queried][:alpha]
            if not batch:
                exhausted = False
                break
            queried.update(c.node_id for c in batch)
            outcomes = await asyncio.gather(*(one(c) for c in batch))
            rpc_count += len(batch)
            entries = []
            for c, outcome, resp, rtt_ms, err in outcomes:
                entry = {"id": c.node_id.hex(),
                         "via": via[c.node_id].hex() if via[c.node_id] else None,
                         "outcome": outcome, "rtt_ms": round(rtt_ms, 3)}
                if outcome == "ok":
                    responded.add(c.node_id)
                    new = 0
                    for nc in resp.contacts:
                        if (nc.node_id == local_id or nc.node_id in cand
                                or nc.node_id in failed):
                            continue
                        cand[nc.node_id] = nc
                        via[nc.node_id] = c.node_id
                        new += 1
                    invalid_total += resp.invalid
                    entry.update(returned=len(resp.contacts), new=new,
                                 invalid=resp.invalid)
                    if resp.value is not None:
                        values.append((c.node_id, resp.value))
                        entry["value"] = True
                else:
                    failed.add(c.node_id)
                    if outcome == "timeout":
                        timeouts += 1
                    else:
                        errors += 1
                    entry["error"] = err
                    if on_failure:
                        on_failure(c)
                entries.append(entry)
            iterations.append({"n": n, "queried": entries})
        if exhausted:
            # цикл исчерпан по лимиту: проверяем, осталась ли работа
            if any(c.node_id not in queried for c in shortlist()):
                termination = "max_iterations"

    closest = sorted((cand[i] for i in responded),
                     key=lambda c: xor_distance(c.node_id, target))[:k]
    found = target in responded
    trace = {
        "kind": kind,
        "lookup_id": lookup_id,
        "initiator": local_id.hex(),
        "target": target.hex(),
        "k": k, "alpha": alpha,
        "started_at": round(started_at, 3),
        "duration_ms": round((time.perf_counter() - t_start) * 1000, 3),
        "iterations": iterations,
        "iteration_count": len(iterations),
        "rpc_count": rpc_count,
        "timeouts": timeouts,
        "errors": errors,
        "invalid_contacts": invalid_total,
        "termination": termination,
        "result": {"found": found, "closest": [c.node_id.hex() for c in closest]},
        "found_via": (via[target].hex() if found and via.get(target) else None),
        "discovered": {i.hex(): (via[i].hex() if via[i] else None) for i in cand},
    }
    return LookupResult(target=target, found=found, closest=closest,
                        trace=trace, values=values)
