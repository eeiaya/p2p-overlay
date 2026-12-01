# PROTOCOL.md — формат кадра, версия 1

Транспорт: TCP. Порядок байтов: сетевой (big-endian).

| Поле | Размер | Описание |
|---|---:|---|
| `version` | 1 | версия протокола (сейчас 1) |
| `type` | 1 | тип сообщения |
| `flags` | 2 | `0x0001` RESPONSE, `0x0002` ERROR, `0x0004` FRAGMENT |
| `request_id` | 16 | случайный идентификатор; ответ несёт тот же |
| `payload_length` | 4 | длина payload, `≤ MAX_FRAME_PAYLOAD` (65 536) |
| `payload` | N | данные |

Заголовок: 24 байта (`struct`: `!BBH16sI`).

## Правила приёма

1. Версия проверяется сразу; чужая версия → разрыв соединения.
2. `payload_length > MAX_FRAME_PAYLOAD` → ошибка **до** накопления payload; соединение
   закрывается, отправителю уходит `ERROR`.
3. Неизвестный `type` при известной версии → ответ `ERROR`, соединение живёт.
4. Ответ (`RESPONSE`) принимается только при совпадении `request_id` с ожидаемым запросом;
   иначе отбрасывается.
5. Пауза внутри кадра дольше `frame` или простой дольше `idle` → закрытие по тайм-ауту.
6. EOF внутри кадра → `TruncatedFrame`, соединение закрывается.

## Типы сообщений

PING=1, PONG=2, FIND_NODE_REQUEST=3, FIND_NODE_RESPONSE=4, STORE_REQUEST=5,
STORE_RESPONSE=6, FIND_VALUE_REQUEST=7, FIND_VALUE_RESPONSE=8, TUNNEL_BUILD=9,
TUNNEL_BUILD_OK=10, TUNNEL_BUILD_FAIL=11, TUNNEL_DATA=12, TUNNEL_ACK=13,
TUNNEL_CLOSE=14, APP_MESSAGE=15, APP_ACK=16, ERROR=17.

## Идентичность

`canonical_encode(public_key)` — «сырые» 32 байта открытого ключа Ed25519 (RFC 8032).
`NodeID = SHA-256(canonical_encode(public_key))` (при `node_id_bits < 256` — префикс,
только для тестов). Получатель всегда пересчитывает NodeID по ключу и сравнивает с заявленным.

## Тела сообщений этапа 2 (JSON, бинарные поля в hex)

Контакт: `{"id": hex, "pk": hex(32 байта), "host": str, "port": 1..65535}`.

| Тип | Тело |
|---|---|
| `PING` | `{"sender": Контакт}` |
| `PONG` (RESPONSE) | `{"sender": Контакт}` |
| `FIND_NODE_REQUEST` | `{"sender": Контакт, "target": hex}` |
| `FIND_NODE_RESPONSE` (RESPONSE) | `{"sender": Контакт, "contacts": [Контакт, …]}`, не более `find_node_limit`, ближайшие по XOR первыми, без запросившего |

Некорректное тело, неверный формат поля или несоответствие NodeID↔ключ → ответ `ERROR`
(для контактов внутри списка — контакт отбрасывается и учитывается как невалидный).
Адрес отправителя принимающий берёт из реального TCP-соединения, порт — заявленный.
