from __future__ import annotations

import asyncio
import threading
from typing import Optional

_BG_LOOP_LOCK = threading.Lock()
_BG_LOOP: Optional[asyncio.AbstractEventLoop] = None
_BG_THREAD: Optional[threading.Thread] = None


def _start_bg_loop(loop: asyncio.AbstractEventLoop) -> None:
    asyncio.set_event_loop(loop)
    loop.run_forever()


def _ensure_bg_loop() -> asyncio.AbstractEventLoop:
    """Лениво запускает фоновый event loop только при первом вызове из синхронного HTTP-сервера."""
    global _BG_LOOP, _BG_THREAD
    if _BG_LOOP is None:
        with _BG_LOOP_LOCK:
            if _BG_LOOP is None:
                loop = asyncio.new_event_loop()
                thread = threading.Thread(target=_start_bg_loop, args=(loop,), daemon=True)
                thread.start()
                _BG_LOOP = loop
                _BG_THREAD = thread
    return _BG_LOOP


def run_async_task(coro, timeout: float = 15.0):
    loop = _ensure_bg_loop()
    future = asyncio.run_coroutine_threadsafe(coro, loop)
    try:
        return future.result(timeout=timeout)
    except TimeoutError:
        future.cancel()
        raise
