from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Generic, Optional, TypeVar

K = TypeVar("K")
V = TypeVar("V")

_MISSING = object()


class TTLLRUCache(Generic[K, V]):
    """Потокобезопасный ограниченный по размеру LRU-кэш с TTL."""

    def __init__(self, max_entries: int, ttl_seconds: float) -> None:
        self.max_entries = max(1, int(max_entries))
        self.ttl_seconds = float(ttl_seconds)
        self._lock = threading.Lock()
        self._data: OrderedDict[K, tuple[float, V]] = OrderedDict()

    def get(self, key: K, *, now: Optional[float] = None) -> tuple[bool, Optional[V]]:
        """Возвращает `(True, value)` при попадании в свежий кэш или `(False, None)` при промахе."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return False, None
            stored_ts, value = entry
            if (ts - stored_ts) >= self.ttl_seconds:
                self._data.pop(key, None)
                return False, None
            self._data.move_to_end(key)
            return True, value

    def put(self, key: K, value: V, *, now: Optional[float] = None) -> None:
        """Сохраняет значение в кэш и вытесняет самый старый элемент при превышении лимита."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._data[key] = (ts, value)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __contains__(self, key: object) -> bool:
        with self._lock:
            return key in self._data

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)
