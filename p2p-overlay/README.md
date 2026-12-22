# P2P overlay (курсовая «Сети и системы передачи данных»)

Для курсовой работы выбран **базовый уровень**.

В сети работают Kademlia, хранение подписанных записей, взаимная аутентификация
TLS 1.3, туннели и текстовые сообщения. Параметры первых трёх этапов сохранены,
включая `k = 4`, `ALPHA = 3`, `R = 3` и псевдонимы. Защита и сообщения
соответствуют выбранному варианту с TLS и одним активным исходящим туннелем
(разделы 11.2, 11.4, 12 и 13.1 обновлённого ТЗ).

## Защита курсовой работы

Основная последовательность для новой установки из каталога ``p2p-overlay``
в окружении Python 3.11+ с TLS 1.3

```powershell
python -m pip install -r requirements.txt
python defense.py --full
```

Пять пар запусков по 20 процессов дают 300 косвенных поисков и 300
сообщений в активных сессиях. Итоговый HTML и сырые данные сохраняются
в новой папке ``runs/defense_…``. В Linux без активного окружения сначала
выполните шаги [чистой установки](docs/STAGE9.md).

Для короткого показа запустите ``python defense.py``. Команда
``python defense.py --archive`` проверяет сохранённые результаты
и показывает пример из записки без запуска новой сети.

[Сценарий защиты](docs/STAGE9.md) · [Руководство](USERGUIDE.md) ·
[Архитектура](ARCHITECTURE.md) · [Протокол](PROTOCOL.md)

## Этап 7. Отдельный запуск анализа метрик

Из каталога `p2p-overlay` в виртуальном окружении Python 3.11+ с TLS 1.3
выполните команды ниже. Установку зависимостей достаточно выполнить один раз.

```powershell
python -m pip install -r requirements.txt
python scripts/run_stage7.py
```

Сценарий сам запускает стенд этапа 6 в полном режиме, чередует звезду
и кольцо, проверяет отказы и сохраняет результаты. В конце ожидается
`OK | этап 7 | запусков 10, поисков 300, сообщений в активных сессиях 300.`
Путь к отчёту `runs/stage7_…/stage7.html` появится в терминале.
Данные старых запусков сохранятся. Интернет и отдельная установка
библиотек для графиков не нужны.

Быстрая проверка приложенной серии без запуска сети — `python scripts/run_stage7.py --check`.
Для просмотра откройте `experiments/stage7/stage7.html` в браузере.

[Методика и выводы](docs/STAGE7.md) · [Анализ с графиками](experiments/stage7/analysis.md) ·
[Таблица показателей](experiments/stage7/statistics.csv) · [Сырые данные](experiments/stage7/source/) ·
[Команды для защиты](USERGUIDE.md#stage7)

## Этап 6. Эксперимент с отказами

Из папки `p2p-overlay` выполните команды ниже. Нужны Python 3.11+ с TLS 1.3
и зависимости из `requirements.txt`. Если пятый этап уже запускался,
первую команду можно пропустить. В Linux и WSL используйте `python3`.

```powershell
python -m pip install -r requirements.txt
python scripts/run_stage6.py --full
```

Сценарий проводит пять парных опытов на 20 отдельных локальных процессах.
В каждой паре сравниваются схемы подключения `star` и `ring`. Стенд
запускает узлы, ждёт сходимости, выполняет 30 поисков косвенно известных
целей, проверяет три реплики и доставку через туннель. По очереди
отключаются точка входа, хранитель, участник выполняемого поиска
и активный ретранслятор. Все процессы стенда завершаются автоматически.

Ожидается строка `OK` с количеством проверенных прогонов и новым каталогом
`runs/stage6_…/`. Откройте в нём `stage6.html`, чтобы сравнить результаты.
При ошибке сценарий завершается с ненулевым кодом, сохраняя уже собранные данные.

| Задача | Команда |
|---|---|
| Показать по одному запуску на схему с четырьмя отказами | `python scripts/run_stage6.py` |
| Коротко показать отключение точки входа на 6 узлах | `python scripts/run_stage6.py --small` |
| Проверить поставляемые данные без запуска сети | `python scripts/verify_stage6.py experiments/stage6` |
| Перестроить графики по приложенным CSV | `python scripts/plot_stage6.py experiments/stage6` |

[Методика и результаты](docs/STAGE6.md) · [Команды](USERGUIDE.md#stage6) ·
[Сводка CSV](experiments/stage6/summary.csv) · [Интерактивный отчёт](experiments/stage6/stage6.html)

## Этап 5. Быстрый запуск чата

Нужны Python 3.11+ с TLS 1.3 и библиотека `cryptography`. В терминале
перейдите в папку с этим README. После этапа 4 установка зависимостей
уже выполнена. Для новой копии проекта первая команда устанавливает их.

```powershell
python -m pip install -r requirements.txt
python scripts/run_tunnel_demo.py --chat
```

Сценарий запустит шесть локальных процессов, отправит сообщения по псевдониму
и NodeID, остановит один из двух ретрансляторов и проверит доставку после
восстановления. Дождитесь `Доставлено 3/3` и приглашения `>`. Введите
по очереди в том же окне следующие строки.

```text
Привет, Боб!
/reply Привет, Алиса!
/history
/quit
```

Для автоматической проверки без чата запустите `python scripts/run_tunnel_demo.py`.
Для 12 процессов добавьте `--nodes 12`. Тестовые результаты попадут в новый
каталог `runs/tunnel_…/`. Ручная переписка в этом режиме временная.
Для постоянной истории используйте отдельные консоли из руководства.

Проверить сохранённый пример без запуска сети можно командой
`python scripts/verify_tunnel.py docs/stage5`. Для своих результатов
замените `docs/stage5` путём из вывода программы.

[Команды чата и отдельные терминалы](USERGUIDE.md) ·
[Проверка этапа 5](docs/STAGE5_EVIDENCE.md) ·
[Устройство туннеля](PROTOCOL.md#stage5)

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
