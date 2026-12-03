# P2P overlay (курсовая «Сети и системы передачи данных»)

Python ≥ 3.11, **без внешних зависимостей** на этапах 1–2 (кроме `cryptography`).
Установка: `pip install cryptography`.

Реализовано: этап 1 (кадры поверх TCP), этап 2 (идентичность, k-bucket, `PING`,
`FIND_NODE`, итеративный lookup, bootstrap), этап 3 (подписанные записи, `STORE`/`FIND_VALUE`,
репликация, TTL, откат, переопубликование, псевдонимы).
Подтверждения по чек-листу: `docs/STAGE2_EVIDENCE.md`, `docs/STAGE3_EVIDENCE.md`.

## Запуск (из корня проекта)

**Windows PowerShell**
```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v        # все тесты
python scripts/demo_two_nodes.py                # два процесса, PING/PONG
python scripts/run_pilot.py --scheme star --nodes 5
python scripts/run_pilot.py --scheme ring --nodes 5 --base-port 9200
python scripts/run_storage_demo.py --expiry     # этап 3: ~1 минута
```

**Linux / macOS / WSL**
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/demo_two_nodes.py
python3 scripts/run_pilot.py --scheme star --nodes 5
python3 scripts/run_storage_demo.py --expiry
```

Ручной запуск узлов (два терминала):
```powershell
python -m overlay.cli --config config/node1.toml
python -m overlay.cli --config config/node2.toml --bootstrap 127.0.0.1:9001 --run-for 30
```

Параметры (порт, тайм-ауты, `max_frame_payload`, `node_id_bits`, `k_bucket_size`,
`alpha`, seeds) — в `config/*.toml`. Состояние узла (`identity.key`,
`routing_table.json`, `lookups.jsonl`) — в `state_dir`; каталог `state/` в git не коммитится.

Публикация и поиск записей вручную:
```powershell
python -m overlay.cli --config config/node1.toml
python -m overlay.cli --config config/node2.toml --bootstrap 127.0.0.1:9001 --publish --alias alice
python -m overlay.cli --config config/node3.toml --bootstrap 127.0.0.1:9001 --find-alias alice
```
