# Этап 3: подтверждения по чек-листу

Все тесты: `PYTHONPATH=src python -m unittest discover -s tests -v`
Сценарий на отдельных процессах: `python scripts/run_storage_demo.py --expiry` (≈ 1 минута)

| Пункт | Что сделано | Подтверждение |
|---|---|---|
| E3-1 Формат `NodeRecord` | Поля, каноническое представление, пример | `PROTOCOL.md` (раздел «Этап 3»), `docs/examples/node_record_example.json`, `test_record.py::CanonicalFormat` (вектор подписываемых байт и подписи, пример из документации проходит проверку) |
| E3-2 Валидация | Связь ключа и NodeID, подпись, размер, адрес, срок, форма; монотонность — в хранилище | `test_record.py::Validation`, `::WireFormat` (отдельный тест на каждый код ошибки, границы по времени); по сети — `test_storage_integration.py::Attacks::test_forged_records_are_rejected_without_changing_store` |
| E3-3 `STORE`/`FIND_VALUE` | В кадре версии 1; значение возвращается, иначе поиск идёт по ближайшим контактам | `test_storage_integration.py::Replication` (`find_value_from_a_node_that_is_not_a_holder`, `find_value_follows_contacts_to_the_holder`, `find_value_miss_…`) |
| E3-4 Репликация | R = 3 ближайших к ключу; успех при ≥ 2 подтверждениях | `Replication::test_record_is_placed_on_three_closest_nodes` (хранители = 3 ближайших по XOR, три локальных хранилища), `test_single_node_cannot_reach_two_acks`; сценарий: `runs/storage_*/holders.json`, `lifecycle.log` (строки `PUBLISH`) |
| E3-5 Отказ хранителя | После остановки хранителя `FIND_VALUE` возвращает запись | `HolderFailure::test_find_value_survives_loss_of_one_holder`; сценарий: `summary.json → after_failure` (поиск по NodeID и по псевдониму, `errors` = 1 — недоступный хранитель) |
| E3-6 TTL и откат | Истёкшая запись не выдаётся; меньший `sequence` не заменяет актуальный | `test_store.py::Expiry`, `::Monotonicity`; `Attacks::test_rollback_to_older_version_is_rejected`; `Lifetime::test_expired_record_is_not_served_and_is_purged` (управляемые часы) |
| E3-7 Обслуживание *(желательно)* | Очистка по TTL, переопубликование не реже TTL/2 | `Lifetime::test_owner_republishes_at_half_of_ttl`, `HolderFailure::test_republish_restores_three_replicas_on_live_nodes`, `tests/test_cli.py` (очистка у узла, запущенного через CLI); сценарий: `after_republish`, `after_expiry`, `lifecycle.log` (`RECORD republish`, `RECORD expired+purged`) |
| E3-8 Псевдонимы *(опционально)* | Подписанный псевдоним, нормализация, ключ `SHA-256("alias:"…)`, конфликты | `test_record.py::AliasAndKeys`, `::ConflictResolution`; `Aliases` (разрешение «Alice»/« ALICE », запрет занять чужой псевдоним, нигде нет записи самозванца) |

## Проверка самих тестов

10 «мутаций» (подпись не проверяется, NodeID не сверяется с ключом, срок не проверяется, откат
разрешён, истёкшая запись выдаётся, чужой владелец занимает ключ, ключ DHT не сверяется,
чужой ответ `FIND_VALUE` не проверяется, отказ хранителя «лечится» заменой, размер не ограничен):
при каждой тесты падают. Повторить: `python scripts/mutation_check.py` (работает на временной копии, исходники не меняет).

## Известные ограничения этапа 3

- **Защита от отката опирается на сохранённую версию и срок.** Если хранитель потерял новую запись
  (или она истекла и очищена), он примет более старую, но ещё не истёкшую версию того же владельца.
  Срок жизни ≤ 300 с ограничивает окно такой атаки, но не устраняет её.
- **Псевдонимы — не система имён с консенсусом.** Хранитель оставляет действующую запись (кто первый,
  тот и владеет), клиент при споре выбирает более раннее заявление. При одновременных заявках реплики
  могут временно разойтись; после истечения записи владельца псевдоним можно занять. Sybil-атаки не рассматриваются.
- **Время.** Проверки сроков зависят от часов узлов; допуск `clock_skew` = 30 с.
- **Любой узел может положить на хранитель чужую валидную запись** (она подписана владельцем и
  не опасна), но не подделанную, не устаревшую и не под чужим ключом.
- **Контакты по-прежнему не аутентифицированы** (рукопожатие — этап 4).
