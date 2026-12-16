"""Дедупликация запросов поверх TLS, в том числе при переподключении."""
from collections import OrderedDict


class RecentRequests:
    """Общая для соединений одного Endpoint. Вызов синхронный в одном event loop."""

    def __init__(self, limit: int = 16_384) -> None:
        self.limit = limit
        self._seen: OrderedDict[tuple[bytes, bytes], None] = OrderedDict()

    def accept(self, public_key: bytes, request_id: bytes) -> bool:
        key = (public_key, request_id)
        if key in self._seen:
            return False
        self._seen[key] = None
        if len(self._seen) > self.limit:
            self._seen.popitem(last=False)
        return True
