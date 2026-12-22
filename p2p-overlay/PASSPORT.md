# Паспорт реализации

**Защищённая оверлейная сеть передачи данных на основе пиринговых протоколов**

Анастасия Чемерис · ИБ-123 · ВлГУ · 2026

**Уровень выполнения — базовый.**

Узел находит адресата по NodeID или псевдониму и передаёт текст через двух ретрансляторов, сохраняя конфиденциальность сообщения даже при перехвате трафика посредником.

**Модель угроз** учитывает перехват, изменение и повтор данных, подмену идентификатора и отказ от пересылки. Посредники видят маршрут, объём и время передачи. Содержимое защищает отдельный сеанс TLS между конечными узлами.

**Особенность реализации** — восстановление доставки при отказе посредника. Отправитель строит новый туннель и повторяет передачу с прежним `message_id`. Если первое сообщение дошло, а подтверждение потерялось, получатель повторно отправит `APP_ACK` без второй записи в истории.

## Параметры и точки проверки

| Параметр | Значение | Где в коде или данных |
|---|---|---|
| tag, хэш коммита | Тег для сдачи — `defense-v1`. Хеш версии сдачи определяет команда `git rev-parse "defense-v1^{commit}"`. | Тег текущей версии — `git tag --points-at HEAD`. Полный хеш — `git rev-parse HEAD`. |
| Конфигурируемые параметры | Kademlia, `N = 20`. В корзине до `k = 4` контактов. До `ALPHA = 3` запросов параллельно. `R = 3` копии, минимум два подтверждения STORE. Тайм-аут RPC — 2 с. | [stage6.toml](config/stage6.toml#L2-L42) · [config.py — load_config](src/overlay/config.py#L120) |
| Язык, стек, библиотеки | Python 3.12, отдельные процессы, TCP через `127.0.0.1`, `asyncio`, `ssl` и OpenSSL, `cryptography` ≥ 42, SQLite. | [Зависимости](requirements.txt) · [Среда основной серии](experiments/stage7/source/manifest.json) · [Worker.start](scripts/experiment/network.py#L64) |
| Формат сериализации | Управляющие сообщения — JSON в UTF-8. Двоичный заголовок — 24 байта, полезная нагрузка — до 65 536 байт. Предел размера текста — 16 384 байта UTF-8. | [wire.py — encode_body](src/overlay/protocol/wire.py#L21) · [framing.py — encode_frame](src/overlay/transport/framing.py#L63) · [TunnelManager.send](src/overlay/tunnel/manager.py#L155) |
| Формула NodeID | `NodeID = SHA-256(raw_public_key)`. Вход — 32 байта открытого ключа Ed25519. Результат — 256 бит, или 64 шестнадцатеричных символа. | [ids.py — node_id_from_public_key](src/overlay/dht/ids.py#L12) · [identity.py — Identity](src/overlay/identity/identity.py#L46) |
| Защита канала | TLS 1.3 с взаимной проверкой сертификатов X.509 между соседями. Поверх туннеля отправитель и адресат устанавливают отдельный сеанс TLS 1.3. | [tls.py — TLSContexts.establish](src/overlay/security/tls.py#L110) · [end_to_end.py — EndToEnd.handshake](src/overlay/tunnel/end_to_end.py#L28) |
| Где проверяется связь ключа и ожидаемого NodeID | Узел вычисляет NodeID из ключа в сертификате и сверяет его с полем SAN. Для известного контакта дополнительно сравнивает NodeID и ключ с ожидаемыми. | [tls.py — Peer.from_cert](src/overlay/security/tls.py#L36) · [Peer.check](src/overlay/security/tls.py#L56) · [Вызов при сквозном обмене](src/overlay/tunnel/end_to_end.py#L36) |
| Защита от повтора | Получатель проверяет `session_id` и счётчик направления. В памяти держит до 16 384 пар «открытый ключ, `request_id`». В SQLite уникальна тройка «направление, собеседник, `message_id`». | [FrameDecoder.feed](src/overlay/transport/framing.py#L110) · [RecentRequests.accept](src/overlay/security/replay.py#L12) · [History.save](src/overlay/app/messages.py#L33) |
| Условие остановки lookup | Среди четырёх ближайших доступных кандидатов по XOR не осталось неопрошенных, либо выполнено 20 раундов. Без кандидатов поиск завершается сразу. Для успеха контрольного FIND_NODE должна ответить сама цель. | [lookup.py — iterative_find_node](src/overlay/dht/lookup.py#L43) · [Выбор кандидатов](src/overlay/dht/lookup.py#L74-L100) · [Проверка ответа](src/overlay/dht/lookup.py#L144) |
| Выбор ретрансляторов | Один активный исходящий туннель. Отправитель берёт контакты из локальной таблицы и результатов поиска, исключает себя, адресата и известных отказавших посредников. Сортирует кандидатов по NodeID и берёт первую ещё не проверенную упорядоченную пару разных узлов. | [manager.py — _candidates](src/overlay/tunnel/manager.py#L60) · [_build](src/overlay/tunnel/manager.py#L79) · [Plan.validate](src/overlay/tunnel/route.py#L59) |
| Пороги перехода туннеля в `DEGRADED` | Переход при первой ошибке передачи или проверки PING, включая тайм-аут ответа на участке (3 с). Проверка при простое — через 5 с. До пяти попыток построения пути, один автоповтор сообщения. | [Настройки туннеля](config/stage6.toml#L36-L42) · [_probe](src/overlay/tunnel/manager.py#L209) · [_replace](src/overlay/tunnel/manager.py#L143) · [Router.retire](src/overlay/tunnel/router.py#L220) |
| TTL записи, интервал republish | Адресная запись действует 180 с. При включённой автопубликации владелец обновляет её каждые 90 с. В измерительной серии публикацией управляет сценарий. Срок жизни туннеля задаётся отдельно и равен 120 с. | [Настройки записей](config/stage6.toml#L21-L25) · [Node.maintenance_once](src/overlay/node.py#L593) · [trials.py — storage](scripts/experiment/trials.py#L111) |
| Расширение (если есть) | Поиск по псевдониму. Владелец публикует подписанную адресную запись также по ключу, вычисленному из нормализованного имени. | [dht_key_for_alias](src/overlay/dht/ids.py#L45) · [Node.publish_self](src/overlay/node.py#L578) · [Node.resolve_alias](src/overlay/node.py#L674) |

## Проверка на защите

Исходники до добавления паспорта соответствуют коммиту [`3a2c0ccf6f9ecc3a680c58fdf68f46b7bdc03b54`](https://github.com/eeiaya/p2p-overlay/commit/3a2c0ccf6f9ecc3a680c58fdf68f46b7bdc03b54) ветки `master`.

В чистой копии по тегу `defense-v1` обе команды ниже должны вывести одинаковый полный хеш. Этот хеш относится к версии сдачи, включающей паспорт.

```powershell
git rev-parse HEAD
git rev-parse "defense-v1^{commit}"
```

**Стенд.** В схеме «звезда» начальный контакт — n00, в «кольце» — предшественник. После входа каждый узел формирует собственные корзины. Схема знакомства не ограничивает IP-достижимость и не задаёт маршрут сообщения.

**Контрольный результат.** В серии от 20 декабря 2026 года после остановки ретранслятора получатель подтвердил доставку в 10 из 10 запусков. Время измерялось от команды остановки до получения `APP_ACK`. Медиана по пяти запускам звезды составила 34,92 мс, по пяти запускам кольца — 39,47 мс. Все процессы работали на одном компьютере.

- [Исходные измерения](experiments/stage7/source/trials.csv) — столбец `recovery_ms`.
- [Маршруты до и после отказа](experiments/stage7/routes.csv) — столбцы `original`, `stopped`, `restored`.
- [Расчёт времени](scripts/verify_stage6.py#L46-L77) и [проверка доставки](scripts/experiment/checks.py#L92) — сверка времени, смены туннеля, ответов и истории получателя.

Из каталога `p2p-overlay` команда `python defense.py` запускает новый опыт по каждой схеме. Команда `python scripts/run_stage7.py --check` отдельно проверяет сохранённые результаты. [Сценарий измерений](scripts/run_stage6.py#L78-L81) фиксирует `ALPHA = 3` и `R = 3`.
