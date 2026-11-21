from __future__ import annotations

import datetime
import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from backend.common.atomic_io import atomic_write_json
from backend.storage import DATA_DIR

# Лимиты бесплатного VirusTotal Public API v3: 4 запроса/мин, 500/день, 15 500/месяц
VT_FREE_PER_MINUTE_LIMIT = 4
VT_FREE_DAILY_LIMIT = 500
VT_FREE_MONTHLY_LIMIT = 15500
VT_MINUTE_WINDOW_SECONDS = 60.0

# Лимиты бесплатного URLScan.io Search API: 120 запросов/мин, 1000/час, 1000/день (сброс 00:00 UTC)
URLSCAN_FREE_PER_MINUTE_LIMIT = 120
URLSCAN_FREE_HOURLY_LIMIT = 1000
URLSCAN_FREE_DAILY_LIMIT = 1000
URLSCAN_MINUTE_WINDOW_SECONDS = 60.0


@dataclass(frozen=True)
class CalendarBucketSpec:
    """Описание календарного окна квоты (час / день / месяц UTC)."""

    name: str          # "hour" | "day" | "month"
    limit: int
    strftime_fmt: str  # "%Y-%m-%dT%H" | "%Y-%m-%d" | "%Y-%m"
    reason: str        # "hourly_limit" | "daily_limit" | "monthly_limit"


class PersistentQuotaLimiter:
    """
    Универсальный потокобезопасный ограничитель запросов к внешним API с атомарным
    сохранением состояния на диск. Поддерживает скользящее минутное окно, произвольный набор
    календарных UTC-окон (час/день/месяц) и cooldown при получении HTTP 429.
    """

    def __init__(
        self,
        *,
        file_path: Path,
        per_minute_limit: int,
        minute_window_seconds: float = 60.0,
        buckets: tuple[CalendarBucketSpec, ...] = (),
    ) -> None:
        self._lock = threading.Lock()
        self.file_path = file_path
        self.per_minute_limit = per_minute_limit
        self.minute_window_seconds = minute_window_seconds
        self._buckets = buckets

        self._minute_timestamps: list[float] = []
        self._bucket_keys: dict[str, str] = {b.name: "" for b in buckets}
        self._bucket_counts: dict[str, int] = {b.name: 0 for b in buckets}
        self._cooldown_until: float = 0.0
        self._load()

    def _load(self) -> None:
        if not self.file_path.is_file():
            return
        try:
            raw = json.loads(self.file_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            ts_list = raw.get("minute_timestamps", [])
            if isinstance(ts_list, list):
                self._minute_timestamps = [float(x) for x in ts_list if isinstance(x, (int, float))]
            for b in self._buckets:
                self._bucket_keys[b.name] = str(raw.get(f"{b.name}_key", ""))
                self._bucket_counts[b.name] = max(0, int(raw.get(f"{b.name}_count", 0) or 0))
            self._cooldown_until = float(raw.get("cooldown_until", 0.0) or 0.0)
        except Exception:
            pass

    def _save_atomic_locked(self) -> None:
        try:
            payload: dict[str, object] = {"minute_timestamps": self._minute_timestamps}
            for b in self._buckets:
                payload[f"{b.name}_key"] = self._bucket_keys[b.name]
                payload[f"{b.name}_count"] = self._bucket_counts[b.name]
            payload["cooldown_until"] = self._cooldown_until
            atomic_write_json(self.file_path, payload, mode=0o600)
        except OSError:
            pass

    def _prune_and_rollover_locked(self, now: float) -> None:
        cutoff = now - self.minute_window_seconds
        self._minute_timestamps = [t for t in self._minute_timestamps if t > cutoff and t <= now + 5.0]
        dt = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc)
        for b in self._buckets:
            cur_key = dt.strftime(b.strftime_fmt)
            if self._bucket_keys[b.name] != cur_key:
                self._bucket_keys[b.name] = cur_key
                self._bucket_counts[b.name] = 0

    def try_acquire(self, now: Optional[float] = None) -> tuple[bool, str]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_and_rollover_locked(ts)
            if ts < self._cooldown_until:
                wait_sec = max(1, int(self._cooldown_until - ts) + 1)
                return False, f"cooldown_{wait_sec}s"
            for b in self._buckets:
                if self._bucket_counts[b.name] >= b.limit:
                    return False, b.reason
            if len(self._minute_timestamps) >= self.per_minute_limit:
                return False, "minute_limit"

            self._minute_timestamps.append(ts)
            for b in self._buckets:
                self._bucket_counts[b.name] += 1
            self._save_atomic_locked()
            return True, ""

    def note_rate_limited(self, retry_after_seconds: float = 60.0, now: Optional[float] = None) -> None:
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_and_rollover_locked(ts)
            self._cooldown_until = max(self._cooldown_until, ts + max(5.0, float(retry_after_seconds)))
            self._save_atomic_locked()

    def status(self, now: Optional[float] = None) -> dict[str, object]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_and_rollover_locked(ts)
            out: dict[str, object] = {
                "minute_used": len(self._minute_timestamps),
                "minute_limit": self.per_minute_limit,
            }
            for b in self._buckets:
                out[f"{b.name}_used"] = self._bucket_counts[b.name]
                out[f"{b.name}_limit"] = b.limit
                out[f"{b.name}_key"] = self._bucket_keys[b.name]
            out["cooldown_remaining_sec"] = (
                max(0, int(self._cooldown_until - ts)) if ts < self._cooldown_until else 0
            )
            return out


class VirusTotalQuotaLimiter(PersistentQuotaLimiter):
    """Ограничитель запросов к VirusTotal Public API v3 (4/мин, 500/день, 15 500/мес)."""

    def __init__(
        self,
        file_path: Optional[Path] = None,
        per_minute_limit: int = VT_FREE_PER_MINUTE_LIMIT,
        daily_limit: int = VT_FREE_DAILY_LIMIT,
        monthly_limit: int = VT_FREE_MONTHLY_LIMIT,
        minute_window_seconds: float = VT_MINUTE_WINDOW_SECONDS,
    ) -> None:
        self.daily_limit = daily_limit
        self.monthly_limit = monthly_limit
        super().__init__(
            file_path=file_path or (DATA_DIR / "vt_quota.json"),
            per_minute_limit=per_minute_limit,
            minute_window_seconds=minute_window_seconds,
            buckets=(
                CalendarBucketSpec("month", monthly_limit, "%Y-%m", "monthly_limit"),
                CalendarBucketSpec("day", daily_limit, "%Y-%m-%d", "daily_limit"),
            ),
        )


class UrlScanQuotaLimiter(PersistentQuotaLimiter):
    """Ограничитель пассивных Search-запросов к URLScan.io (120/мин, 1000/час, 1000/день)."""

    def __init__(
        self,
        file_path: Optional[Path] = None,
        per_minute_limit: int = URLSCAN_FREE_PER_MINUTE_LIMIT,
        hourly_limit: int = URLSCAN_FREE_HOURLY_LIMIT,
        daily_limit: int = URLSCAN_FREE_DAILY_LIMIT,
        minute_window_seconds: float = URLSCAN_MINUTE_WINDOW_SECONDS,
    ) -> None:
        self.hourly_limit = hourly_limit
        self.daily_limit = daily_limit
        super().__init__(
            file_path=file_path or (DATA_DIR / "urlscan_quota.json"),
            per_minute_limit=per_minute_limit,
            minute_window_seconds=minute_window_seconds,
            buckets=(
                CalendarBucketSpec("day", daily_limit, "%Y-%m-%d", "daily_limit"),
                CalendarBucketSpec("hour", hourly_limit, "%Y-%m-%dT%H", "hourly_limit"),
            ),
        )


vt_quota = VirusTotalQuotaLimiter()
urlscan_quota = UrlScanQuotaLimiter()
