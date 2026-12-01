# Этап 2: подтверждения по чек-листу

Все тесты: `PYTHONPATH=src python -m unittest discover -s tests -v`

| Пункт | Что сделано | Подтверждение |
|---|---|---|
| E2-1 Устойчивая идентичность | Ed25519; ключ в `state_dir/identity.key`; повторный запуск даёт тот же NodeID | `tests/test_identity.py::PersistenceTests` (перезапуск, повреждённый ключ не подменяется, ключ не в журналах) |
| E2-2 Связь ключа и NodeID | `NodeID = SHA-256(raw public key)`; при приёме ключа NodeID пересчитывается | `test_identity.py::NodeIdTests` (вектор RFC 8032), `test_wire.py::ContactValidation`, `test_dht_integration.py::test_forged_contact_in_response_is_rejected`, `::test_ping_with_wrong_nodeid_binding_is_rejected` |
| E2-3 XOR и k-bucket | `dht/ids.py`, `dht/routing.py`; экспорт `routing_table.json` с разбивкой по bucket | `tests/test_routing.py` (векторы, ёмкость, self/дубликаты, экспорт) |
| E2-4 LRU-обновление | При полном bucket проверяется LRU через `PING` | `test_routing.py` (чистая таблица) и `test_dht_integration.py::LruTests` (живой/недоступный LRU на реальных узлах) |
| E2-5 PING и FIND_NODE | Ответы коррелируются по `request_id`; лимит контактов, порядок по XOR; некорректные тела → `ERROR` | `test_dht_integration.py::RpcTests`; журнал RPC в `node.log` |
| E2-6 Итеративный lookup | `dht/lookup.py`: ALPHA=3, пул кандидатов, условия завершения, трасса | `tests/test_lookup.py`; `::LookupTests::test_target_found_through_intermediate_node`; `state/lookups.jsonl` |
| E2-7 Bootstrap без центра | PING seed + self-lookup; seed останавливается, поиск работает | `::BootstrapTests::test_join_without_center_seed_can_be_stopped`; `scripts/run_pilot.py` (5 процессов) |
| E2-8 Две схемы bootstrap | `star` и `ring`, порядок запуска, выгрузка таблиц | `python scripts/run_pilot.py --scheme star|ring` → `runs/<схема>_<время>/{tables.json,tables.csv,summary.json}` |
| E2-9 Расширенный пилот | **Не выполнен** (нужна сеть продвинутого масштаба, ≥ 10 многопереходных lookup) | — |

## Известные ограничения этапа 2

- Контакты проверяются на соответствие NodeID↔ключ, но **не аутентифицируются**: кто угодно может
  заявить чужой адрес для валидного ключа. Аутентификация (handshake) — этап 4, подписанные записи — этап 3.
- Сериализация — JSON; сравнение с MessagePack (E1-8) ещё не выполнено.
- При `N = 5` и `K = 4` таблицы заполняются полностью, поэтому пилот не доказывает
  «невырожденность» DHT: это задача этапа 6 (N = 20).
