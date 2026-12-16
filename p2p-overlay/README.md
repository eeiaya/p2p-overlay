# P2P overlay (курсовая «Сети и системы передачи данных»)

Реализованы кадрирование TCP, Kademlia, хранение подписанных записей и
защищённые соединения TLS 1.3 с взаимной аутентификацией. Параметры первых
трёх этапов сохранены, включая `k = 4`, `ALPHA = 3`, `R = 3` и псевдонимы.
Этап 4 выполнен по § 11.2 и § 11.4 обновлённого ТЗ. Собственный AKE из § 11.3
в этой версии не реализуется.

## Быстрый запуск этапа 4

Понадобятся Python 3.11 или новее с TLS 1.3 и библиотека `cryptography`.
Откройте каталог с этим README, папками `src`, `config` и `scripts`.
При работе со всей копией репозитория сначала выполните `cd p2p-overlay`.
В Windows PowerShell достаточно двух команд.

```powershell
python -m pip install -r requirements.txt
python scripts/run_security_demo.py
```

В Linux, macOS и WSL используйте `python3` вместо `python`.
Сценарий сам создаёт две временные идентичности и сертификаты, поднимает
два узла на свободных портах loopback и проверяет защищённый обмен.
В конце появится путь к новому каталогу `runs/security_…/` с файлами
`summary.json` и `stage4.pcap`. Успешный прогон даёт `"ok": true`,
`"deliveries": 1`, `"plaintext_found": false` и два результата
`"rejected": true`. Ошибка TLS при контрольном повторе ожидаема.

Проверка уже приложенного захвата без запуска узлов и без ключей выполняется
командой `python scripts/verify_capture.py docs/stage4`. Для своего прогона
подставьте выведенный сценарием путь вместо `docs/stage4`.

[Демонстрация преподавателю и отрицательные тесты](docs/STAGE4_EVIDENCE.md) ·
[Формат защищённого потока](PROTOCOL.md#stage4) ·
[Этап 2](docs/STAGE2_EVIDENCE.md) · [Этап 3](docs/STAGE3_EVIDENCE.md)

## Все тесты и сценарии этапов 1–3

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

## Ручной запуск

Выполните один раз из каталога проекта команду
`python scripts/init_tls.py config/node1.toml config/node2.toml`.
Она сохраняет существующие `identity.key`. Сценарий `demo_two_nodes.py`
выполняет подготовку автоматически. Для ручного запуска откройте два терминала.
В каждом сначала задайте `$env:PYTHONPATH = "src"` (PowerShell) или
`export PYTHONPATH=src` (Linux, macOS и WSL).

В первом терминале запустите слушающий узел.

```powershell
python -m overlay.cli --config config/node1.toml
```

Во втором запустите узел, который отправит пять запросов. В журнале будут
видны `TLSv1.3`, алгоритм шифрования, начало NodeID собеседника и пять ответов.

```powershell
python -m overlay.cli --config config/node2.toml --ping 127.0.0.1:9001 --count 5
```

Параметры (порт, тайм-ауты, `max_frame_payload`, `node_id_bits`, `k_bucket_size`,
`alpha`, seeds) — в `config/*.toml`. Состояние узла (`identity.key`,
`routing_table.json`, `lookups.jsonl`) — в `state_dir`; каталог `state/` в git не коммитится.

Для проверки публикации и поиска по NodeID и псевдониму используйте
`python scripts/run_storage_demo.py --expiry`. Сценарий сам готовит общую
группу сертификатов для всех участвующих процессов.

При добавлении узла, смене порта или истечении срока действия сертификата
остановите группу и выполните `python scripts/init_tls.py --renew` со списком
TOML **всех** её участников. Это заменит корень доверия и сертификаты группы.
Сохраните каталоги состояния с исходными ключами. Старые незашифрованные
клиенты несовместимы с четвёртым этапом.
