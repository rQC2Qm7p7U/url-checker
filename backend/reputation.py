from __future__ import annotations

import asyncio
import datetime
import ipaddress
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from backend.analyzers.url_analyzer import get_registrable_domain, is_trusted_hostname
from backend.fetcher import validate_and_resolve_url
from backend.intel_feeds import intel_feeds
from backend.models import CheckItem, Finding
from backend.secrets_store import api_secrets
from backend.storage import DATA_DIR, ensure_private_data_dir
from backend.version import APP_VERSION

# Ограниченные по размеру LRU-кэши онлайн-проверок (защита от утечки памяти и повторных сетевых запросов)
_RDAP_CACHE: OrderedDict[str, tuple[float, Optional[int]]] = OrderedDict()
_RDAP_CACHE_LOCK = threading.Lock()
_RDAP_TTL_SECONDS = 86400
_RDAP_MAX_ENTRIES = 1000

_VT_CACHE: OrderedDict[str, tuple[float, tuple[int, int]]] = OrderedDict()
_VT_CACHE_LOCK = threading.Lock()
_VT_TTL_SECONDS = 6 * 3600

# Лимиты бесплатного VirusTotal Public API v3: 4 запроса/мин, 500/день, 15 500/месяц
VT_FREE_PER_MINUTE_LIMIT = 4
VT_FREE_DAILY_LIMIT = 500
VT_FREE_MONTHLY_LIMIT = 15500
VT_MINUTE_WINDOW_SECONDS = 60.0


class VirusTotalQuotaLimiter:
    """
    Потокобезопасный ограничитель запросов к VirusTotal Public API v3 с сохранением состояния на диск.
    Строго соблюдает лимиты бесплатного тарифа:
    - 4 запроса / минуту (скользящее окно 60 сек)
    - 500 запросов / день (UTC)
    - 15 500 запросов / месяц (UTC)
    При получении HTTP 429 дополнительно активирует паузу (cooldown) на 60 сек.
    """

    def __init__(
        self,
        file_path: Optional[Path] = None,
        per_minute_limit: int = VT_FREE_PER_MINUTE_LIMIT,
        daily_limit: int = VT_FREE_DAILY_LIMIT,
        monthly_limit: int = VT_FREE_MONTHLY_LIMIT,
        minute_window_seconds: float = VT_MINUTE_WINDOW_SECONDS,
    ) -> None:
        self._lock = threading.Lock()
        self.file_path = file_path or (DATA_DIR / "vt_quota.json")
        self.per_minute_limit = per_minute_limit
        self.daily_limit = daily_limit
        self.monthly_limit = monthly_limit
        self.minute_window_seconds = minute_window_seconds

        self._minute_timestamps: list[float] = []
        self._day_key: str = ""
        self._day_count: int = 0
        self._month_key: str = ""
        self._month_count: int = 0
        self._cooldown_until: float = 0.0
        self._load()

    @staticmethod
    def _utc_keys(ts: float) -> tuple[str, str]:
        dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%d"), dt.strftime("%Y-%m")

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
            self._day_key = str(raw.get("day_key", ""))
            self._day_count = max(0, int(raw.get("day_count", 0) or 0))
            self._month_key = str(raw.get("month_key", ""))
            self._month_count = max(0, int(raw.get("month_count", 0) or 0))
            self._cooldown_until = float(raw.get("cooldown_until", 0.0) or 0.0)
        except Exception:
            pass

    def _save_atomic_locked(self) -> None:
        try:
            ensure_private_data_dir(self.file_path.parent)
            payload = {
                "minute_timestamps": self._minute_timestamps,
                "day_key": self._day_key,
                "day_count": self._day_count,
                "month_key": self._month_key,
                "month_count": self._month_count,
                "cooldown_until": self._cooldown_until,
            }
            tmp_path = self.file_path.parent / f".vt_quota.{secrets.token_hex(6)}.tmp"
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fp:
                    fp.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
                    fp.flush()
                    os.fsync(fp.fileno())
                os.replace(str(tmp_path), str(self.file_path))
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
        except OSError:
            pass

    def _prune_and_rollover_locked(self, now: float) -> None:
        cutoff = now - self.minute_window_seconds
        self._minute_timestamps = [t for t in self._minute_timestamps if t > cutoff and t <= now + 5.0]
        cur_day, cur_month = self._utc_keys(now)
        if self._day_key != cur_day:
            self._day_key = cur_day
            self._day_count = 0
        if self._month_key != cur_month:
            self._month_key = cur_month
            self._month_count = 0

    def try_acquire(self, now: Optional[float] = None) -> tuple[bool, str]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_and_rollover_locked(ts)
            if ts < self._cooldown_until:
                wait_sec = max(1, int(self._cooldown_until - ts) + 1)
                return False, f"cooldown_{wait_sec}s"
            if self._month_count >= self.monthly_limit:
                return False, "monthly_limit"
            if self._day_count >= self.daily_limit:
                return False, "daily_limit"
            if len(self._minute_timestamps) >= self.per_minute_limit:
                return False, "minute_limit"

            self._minute_timestamps.append(ts)
            self._day_count += 1
            self._month_count += 1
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
            return {
                "minute_used": len(self._minute_timestamps),
                "minute_limit": self.per_minute_limit,
                "day_used": self._day_count,
                "day_limit": self.daily_limit,
                "month_used": self._month_count,
                "month_limit": self.monthly_limit,
                "day_key": self._day_key,
                "month_key": self._month_key,
                "cooldown_remaining_sec": max(0, int(self._cooldown_until - ts)) if ts < self._cooldown_until else 0,
            }


vt_quota = VirusTotalQuotaLimiter()

_URLSCAN_CACHE: OrderedDict[str, tuple[float, bool]] = OrderedDict()
_URLSCAN_CACHE_LOCK = threading.Lock()
_URLSCAN_TTL_SECONDS = 6 * 3600

# Лимиты бесплатного URLScan.io Search API: 120 запросов/мин, 1000/час, 1000/день (сброс 00:00 UTC)
URLSCAN_FREE_PER_MINUTE_LIMIT = 120
URLSCAN_FREE_HOURLY_LIMIT = 1000
URLSCAN_FREE_DAILY_LIMIT = 1000
URLSCAN_MINUTE_WINDOW_SECONDS = 60.0


class UrlScanQuotaLimiter:
    """
    Потокобезопасный ограничитель пассивных Search-запросов к URLScan.io с сохранением состояния на диск.
    Соблюдает квоты бесплатного тарифа для Search Requests:
    - 120 запросов / минуту (скользящее окно 60 сек)
    - 1000 запросов / час (UTC)
    - 1000 запросов / день (сброс в 00:00 UTC)
    При получении HTTP 429 дополнительно активирует паузу (cooldown).
    """

    def __init__(
        self,
        file_path: Optional[Path] = None,
        per_minute_limit: int = URLSCAN_FREE_PER_MINUTE_LIMIT,
        hourly_limit: int = URLSCAN_FREE_HOURLY_LIMIT,
        daily_limit: int = URLSCAN_FREE_DAILY_LIMIT,
        minute_window_seconds: float = URLSCAN_MINUTE_WINDOW_SECONDS,
    ) -> None:
        self._lock = threading.Lock()
        self.file_path = file_path or (DATA_DIR / "urlscan_quota.json")
        self.per_minute_limit = per_minute_limit
        self.hourly_limit = hourly_limit
        self.daily_limit = daily_limit
        self.minute_window_seconds = minute_window_seconds

        self._minute_timestamps: list[float] = []
        self._hour_key: str = ""
        self._hour_count: int = 0
        self._day_key: str = ""
        self._day_count: int = 0
        self._cooldown_until: float = 0.0
        self._load()

    @staticmethod
    def _utc_keys(ts: float) -> tuple[str, str]:
        dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%dT%H"), dt.strftime("%Y-%m-%d")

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
            self._hour_key = str(raw.get("hour_key", ""))
            self._hour_count = max(0, int(raw.get("hour_count", 0) or 0))
            self._day_key = str(raw.get("day_key", ""))
            self._day_count = max(0, int(raw.get("day_count", 0) or 0))
            self._cooldown_until = float(raw.get("cooldown_until", 0.0) or 0.0)
        except Exception:
            pass

    def _save_atomic_locked(self) -> None:
        try:
            ensure_private_data_dir(self.file_path.parent)
            payload = {
                "minute_timestamps": self._minute_timestamps,
                "hour_key": self._hour_key,
                "hour_count": self._hour_count,
                "day_key": self._day_key,
                "day_count": self._day_count,
                "cooldown_until": self._cooldown_until,
            }
            tmp_path = self.file_path.parent / f".urlscan_quota.{secrets.token_hex(6)}.tmp"
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fp:
                    fp.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
                    fp.flush()
                    os.fsync(fp.fileno())
                os.replace(str(tmp_path), str(self.file_path))
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
        except OSError:
            pass

    def _prune_and_rollover_locked(self, now: float) -> None:
        cutoff = now - self.minute_window_seconds
        self._minute_timestamps = [t for t in self._minute_timestamps if t > cutoff and t <= now + 5.0]
        cur_hour, cur_day = self._utc_keys(now)
        if self._hour_key != cur_hour:
            self._hour_key = cur_hour
            self._hour_count = 0
        if self._day_key != cur_day:
            self._day_key = cur_day
            self._day_count = 0

    def try_acquire(self, now: Optional[float] = None) -> tuple[bool, str]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_and_rollover_locked(ts)
            if ts < self._cooldown_until:
                wait_sec = max(1, int(self._cooldown_until - ts) + 1)
                return False, f"cooldown_{wait_sec}s"
            if self._day_count >= self.daily_limit:
                return False, "daily_limit"
            if self._hour_count >= self.hourly_limit:
                return False, "hourly_limit"
            if len(self._minute_timestamps) >= self.per_minute_limit:
                return False, "minute_limit"

            self._minute_timestamps.append(ts)
            self._hour_count += 1
            self._day_count += 1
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
            return {
                "minute_used": len(self._minute_timestamps),
                "minute_limit": self.per_minute_limit,
                "hour_used": self._hour_count,
                "hour_limit": self.hourly_limit,
                "day_used": self._day_count,
                "day_limit": self.daily_limit,
                "hour_key": self._hour_key,
                "day_key": self._day_key,
                "cooldown_remaining_sec": max(0, int(self._cooldown_until - ts)) if ts < self._cooldown_until else 0,
            }


urlscan_quota = UrlScanQuotaLimiter()

_PRIVATE_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".corp",
    ".home",
    ".localdomain",
    ".intranet",
)


class _SafeSSRFRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Валидирует каждый редирект через SSRF-фильтр (защита от редиректа в локальную сеть)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_and_resolve_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_SAFE_URL_OPENER = urllib.request.build_opener(_SafeSSRFRedirectHandler())


@dataclass
class ReputationResult:
    findings: list[Finding] = field(default_factory=list)
    domain_age_days: Optional[int] = None
    checks: list[CheckItem] = field(default_factory=list)


def is_safe_for_external_reputation_lookup(hostname: str) -> bool:
    """
    Гарантирует приватность: не отправляет во внешние API (RDAP/VT/URLScan/GSB)
    локальные, корпоративные (.local/.internal/.corp) хосты и сырые IP-адреса.
    """
    h = (hostname or "").strip().lower().rstrip(".")
    if not h or "." not in h:
        return False
    if h in {"localhost", "localhost.localdomain"} or h.endswith(_PRIVATE_HOST_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(h.strip("[]"))
        return False
    except ValueError:
        return True


def sanitize_url_for_external_api(url: str) -> str:
    """
    Удаляет userinfo, query-параметры (?token=, ?code=, ?usp=) и фрагмент (#...)
    перед отправкой во внешние API (защита приватных ссылок от утечки).
    """
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host}:{port}" if (port and port != default_port) else host
    path = parsed.path or "/"
    return urllib.parse.urlunsplit((scheme, netloc, path, "", ""))


def _parse_iso_date(date_str: str) -> Optional[datetime.datetime]:
    try:
        cleaned = date_str.strip().replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except Exception:
        return None


def _rdap_cache_put(reg_domain: str, ts: float, age_days: Optional[int]) -> None:
    with _RDAP_CACHE_LOCK:
        _RDAP_CACHE[reg_domain] = (ts, age_days)
        _RDAP_CACHE.move_to_end(reg_domain)
        while len(_RDAP_CACHE) > _RDAP_MAX_ENTRIES:
            _RDAP_CACHE.popitem(last=False)


def _sync_query_rdap_domain_age(reg_domain: str, timeout: float = 2.5) -> Optional[int]:
    now = time.time()
    with _RDAP_CACHE_LOCK:
        cached = _RDAP_CACHE.get(reg_domain)
        if cached and (now - cached[0]) < _RDAP_TTL_SECONDS:
            _RDAP_CACHE.move_to_end(reg_domain)
            return cached[1]

    url = f"https://rdap.org/domain/{urllib.parse.quote(reg_domain)}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": f"URLChecker-RDAP/{APP_VERSION}",
        },
    )
    try:
        with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            if resp.status >= 400:
                _rdap_cache_put(reg_domain, now, None)
                return None
            raw = resp.read(256 * 1024)
            data = json.loads(raw.decode("utf-8", errors="ignore"))
            events = data.get("events", [])
            reg_dates: list[datetime.datetime] = []
            for ev in events:
                if ev.get("eventAction") in {"registration", "registered"} and ev.get("eventDate"):
                    dt = _parse_iso_date(str(ev["eventDate"]))
                    if dt:
                        reg_dates.append(dt)
            if reg_dates:
                earliest = min(reg_dates)
                now_dt = datetime.datetime.now(datetime.timezone.utc)
                age_days = max(0, (now_dt - earliest).days)
                _rdap_cache_put(reg_domain, now, age_days)
                return age_days
    except Exception:
        pass

    _rdap_cache_put(reg_domain, now, None)
    return None


def _vt_cache_put(reg_domain: str, ts: float, result: tuple[int, int]) -> None:
    with _VT_CACHE_LOCK:
        _VT_CACHE[reg_domain] = (ts, result)
        _VT_CACHE.move_to_end(reg_domain)
        while len(_VT_CACHE) > _RDAP_MAX_ENTRIES:
            _VT_CACHE.popitem(last=False)


def _parse_retry_after_seconds(http_err: urllib.error.HTTPError, default: float = 60.0) -> float:
    try:
        hdr = http_err.headers.get("Retry-After") if http_err.headers else None
        if hdr:
            val = float(str(hdr).strip())
            return max(10.0, min(300.0, val))
    except Exception:
        pass
    return default


def _sync_check_virustotal_domain(
    reg_domain: str,
    api_key: str,
    timeout: float = 2.5,
) -> Optional[tuple[int, int]]:
    """
    Пассивная проверка домена в VirusTotal v3 (строго GET /domains/{domain}, без публикации URL).
    Соблюдает квоты бесплатного API (4/мин, 500/день, 15.5K/мес) и кэширует только валидные ответы (200/404).
    Возвращает (malicious_count, suspicious_count) или None при пропуске по квоте/сетевой ошибке.
    """
    now = time.time()
    with _VT_CACHE_LOCK:
        cached = _VT_CACHE.get(reg_domain)
        if cached and (now - cached[0]) < _VT_TTL_SECONDS:
            _VT_CACHE.move_to_end(reg_domain)
            return cached[1]

    allowed, _reason = vt_quota.try_acquire(now=now)
    if not allowed:
        return None

    endpoint = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(reg_domain)}"
    req = urllib.request.Request(
        endpoint,
        headers={
            "x-apikey": api_key,
            "Accept": "application/json",
            "User-Agent": f"URLChecker-VT/{APP_VERSION}",
        },
        method="GET",
    )
    try:
        with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read(256 * 1024).decode("utf-8", errors="ignore"))
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                result = (0, 0)
                if isinstance(stats, dict):
                    result = (int(stats.get("malicious", 0) or 0), int(stats.get("suspicious", 0) or 0))
                _vt_cache_put(reg_domain, now, result)
                return result
    except urllib.error.HTTPError as http_err:
        if http_err.code == 404:
            # Домен ещё не индексирован в VT — кэшируем (0, 0), чтобы не тратить квоту повторно
            _vt_cache_put(reg_domain, now, (0, 0))
            return (0, 0)
        if http_err.code == 429:
            vt_quota.note_rate_limited(_parse_retry_after_seconds(http_err, default=60.0), now=now)
        return None
    except Exception:
        return None

    return None


def verify_virustotal_key(api_key: str, timeout: float = 4.0) -> tuple[bool, str]:
    """
    Проверяет работоспособность API-ключа VirusTotal v3 одним пассивным GET-запросом
    /api/v3/domains/example.com с соблюдением локальных лимитов бесплатного тарифа.
    """
    clean_key = (api_key or "").strip()
    if not clean_key:
        return False, "Ключ VirusTotal не задан."

    allowed, reason = vt_quota.try_acquire()
    if not allowed:
        st = vt_quota.status()
        return False, (
            f"Локальный лимит VirusTotal временно исчерпан ({reason}): "
            f"{st['minute_used']}/{st['minute_limit']} мин · "
            f"{st['day_used']}/{st['day_limit']} день · "
            f"{st['month_used']}/{st['month_limit']} мес. Попробуйте чуть позже."
        )

    endpoint = "https://www.virustotal.com/api/v3/domains/example.com"
    req = urllib.request.Request(
        endpoint,
        headers={
            "x-apikey": clean_key,
            "Accept": "application/json",
            "User-Agent": f"URLChecker-VT/{APP_VERSION}",
        },
        method="GET",
    )
    try:
        with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(256 * 1024).decode("utf-8", errors="ignore"))
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            st = vt_quota.status()
            if isinstance(stats, dict):
                mal = int(stats.get("malicious", 0) or 0)
                susp = int(stats.get("suspicious", 0) or 0)
                total = sum(int(v or 0) for v in stats.values() if isinstance(v, (int, float)))
                return True, (
                    f"Ключ VirusTotal работает! Тест (example.com): {total} движков "
                    f"(malicious={mal}, suspicious={susp}). "
                    f"Квота: {st['minute_used']}/{st['minute_limit']} мин · "
                    f"{st['day_used']}/{st['day_limit']} день · "
                    f"{st['month_used']}/{st['month_limit']} мес."
                )
            return True, "VirusTotal API ответил HTTP 200."
    except urllib.error.HTTPError as http_err:
        if http_err.code == 429:
            vt_quota.note_rate_limited(_parse_retry_after_seconds(http_err, default=60.0))
            return False, "VirusTotal вернул HTTP 429 (превышен лимит запросов). Включена пауза 60 сек."
        body_hint = ""
        try:
            err_json = json.loads(http_err.read(16 * 1024).decode("utf-8", errors="ignore"))
            body_hint = str(err_json.get("error", {}).get("message", ""))
        except Exception:
            pass
        safe_msg = (body_hint or str(http_err)).replace(clean_key, "***")
        return False, f"VirusTotal API вернул HTTP {http_err.code}: {safe_msg[:180]}"
    except Exception as exc:
        safe_msg = str(exc).replace(clean_key, "***")
        return False, f"Ошибка подключения к VirusTotal: {safe_msg[:180]}"


def _urlscan_cache_put(reg_domain: str, ts: float, is_malicious: bool) -> None:
    with _URLSCAN_CACHE_LOCK:
        _URLSCAN_CACHE[reg_domain] = (ts, is_malicious)
        _URLSCAN_CACHE.move_to_end(reg_domain)
        while len(_URLSCAN_CACHE) > _RDAP_MAX_ENTRIES:
            _URLSCAN_CACHE.popitem(last=False)


def _sync_check_urlscan_domain(reg_domain: str, api_key: str = "", timeout: float = 2.5) -> Optional[bool]:
    """
    Пассивный поиск уже завершённых сканов домена в URLScan.io (строго GET /search/, без POST /scan!).
    Соблюдает квоты Search API (120/мин, 1000/час, 1000/день) и кэширует только успешные ответы HTTP 200.
    Возвращает True/False или None при пропуске по квоте/сетевой ошибке/HTTP-ошибке.
    """
    now = time.time()
    with _URLSCAN_CACHE_LOCK:
        cached = _URLSCAN_CACHE.get(reg_domain)
        if cached and (now - cached[0]) < _URLSCAN_TTL_SECONDS:
            _URLSCAN_CACHE.move_to_end(reg_domain)
            return cached[1]

    allowed, _reason = urlscan_quota.try_acquire(now=now)
    if not allowed:
        return None

    query = urllib.parse.quote(f"domain:{reg_domain}")
    endpoint = f"https://urlscan.io/api/v1/search/?q={query}&size=5"
    headers = {
        "Accept": "application/json",
        "User-Agent": f"URLChecker-URLScan/{APP_VERSION}",
    }
    if api_key:
        headers["API-Key"] = api_key

    req = urllib.request.Request(endpoint, headers=headers, method="GET")
    try:
        with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            if resp.status == 200:
                is_malicious = False
                data = json.loads(resp.read(256 * 1024).decode("utf-8", errors="ignore"))
                for item in data.get("results", [])[:5]:
                    if not isinstance(item, dict):
                        continue
                    page_dom = str(item.get("page", {}).get("domain", "")).lower().rstrip(".")
                    if page_dom and get_registrable_domain(page_dom) != reg_domain:
                        continue
                    verdict_overall = item.get("verdicts", {}).get("overall", {})
                    if isinstance(verdict_overall, dict):
                        if verdict_overall.get("malicious") is True or int(verdict_overall.get("score", 0) or 0) >= 80:
                            is_malicious = True
                            break
                _urlscan_cache_put(reg_domain, now, is_malicious)
                return is_malicious
    except urllib.error.HTTPError as http_err:
        if http_err.code == 429:
            urlscan_quota.note_rate_limited(_parse_retry_after_seconds(http_err, default=60.0), now=now)
        return None
    except Exception:
        return None

    return None


def verify_urlscan_key(api_key: str, timeout: float = 4.0) -> tuple[bool, str]:
    """
    Проверяет работоспособность API-ключа URLScan.io одним пассивным GET-запросом
    /api/v1/search/?q=domain:example.com&size=1 с соблюдением локальных лимитов Search API.
    """
    clean_key = (api_key or "").strip()
    if not clean_key:
        return False, "Ключ URLScan.io не задан."

    allowed, reason = urlscan_quota.try_acquire()
    if not allowed:
        st = urlscan_quota.status()
        return False, (
            f"Локальный лимит URLScan.io временно исчерпан ({reason}): "
            f"{st['minute_used']}/{st['minute_limit']} мин · "
            f"{st['hour_used']}/{st['hour_limit']} час · "
            f"{st['day_used']}/{st['day_limit']} день. Попробуйте чуть позже."
        )

    endpoint = "https://urlscan.io/api/v1/search/?q=domain:example.com&size=1"
    req = urllib.request.Request(
        endpoint,
        headers={
            "API-Key": clean_key,
            "Accept": "application/json",
            "User-Agent": f"URLChecker-URLScan/{APP_VERSION}",
        },
        method="GET",
    )
    try:
        with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(256 * 1024).decode("utf-8", errors="ignore"))
            total = int(data.get("total", 0) or 0)
            st = urlscan_quota.status()
            return True, (
                f"Ключ URLScan.io работает! Пассивный поиск (example.com): найдено {total} записей. "
                f"Квота Search: {st['minute_used']}/{st['minute_limit']} мин · "
                f"{st['hour_used']}/{st['hour_limit']} час · "
                f"{st['day_used']}/{st['day_limit']} день."
            )
    except urllib.error.HTTPError as http_err:
        if http_err.code == 429:
            retry_sec = _parse_retry_after_seconds(http_err, default=60.0)
            urlscan_quota.note_rate_limited(retry_sec)
            return False, f"URLScan.io вернул HTTP 429 (превышен лимит запросов). Включена пауза {int(retry_sec)} сек."
        body_hint = ""
        try:
            err_json = json.loads(http_err.read(16 * 1024).decode("utf-8", errors="ignore"))
            body_hint = str(err_json.get("message") or err_json.get("description") or "")
        except Exception:
            pass
        safe_msg = (body_hint or str(http_err)).replace(clean_key, "***")
        if http_err.code == 403 and "too new" in safe_msg.lower():
            return False, (
                "URLScan.io вернул HTTP 403: аккаунт ещё на антиспам-карантине (обычно 1–7 дней). "
                "Пассивный поиск без ключа продолжает работать."
            )
        return False, f"URLScan.io API вернул HTTP {http_err.code}: {safe_msg[:180]}"
    except Exception as exc:
        safe_msg = str(exc).replace(clean_key, "***")
        return False, f"Ошибка подключения к URLScan.io: {safe_msg[:180]}"


def _sync_check_google_safe_browsing(
    target_urls: str | list[str],
    api_key: str,
    timeout: float = 2.5,
) -> Optional[str]:
    raw_list = [target_urls] if isinstance(target_urls, str) else list(target_urls)
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw_u in raw_list:
        host = (urllib.parse.urlsplit(raw_u).hostname or "").lower()
        if not is_safe_for_external_reputation_lookup(host):
            continue
        sanitized = sanitize_url_for_external_api(raw_u)
        if sanitized and sanitized not in seen:
            seen.add(sanitized)
            entries.append({"url": sanitized})
    if not entries:
        return None

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(api_key)}"
    payload = {
        "client": {"clientId": "url-checker-local", "clientVersion": APP_VERSION},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": entries,
        },
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(128 * 1024).decode("utf-8", errors="ignore"))
            matches = data.get("matches", [])
            if matches:
                return str(matches[0].get("threatType", "SOCIAL_ENGINEERING"))
            return ""
    except Exception:
        pass
    return None


def verify_google_safe_browsing_key(api_key: str, timeout: float = 4.0) -> tuple[bool, str]:
    """
    Проверяет работоспособность ключа Google Safe Browsing v4 на официальной тестовой ссылке Google:
    https://testsafebrowsing.appspot.com/s/phishing.html
    """
    clean_key = (api_key or "").strip()
    if not clean_key:
        return False, "Ключ Google Safe Browsing не задан."

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(clean_key)}"
    payload = {
        "client": {"clientId": "url-checker-local", "clientVersion": APP_VERSION},
        "threatInfo": {
            "threatTypes": ["SOCIAL_ENGINEERING", "MALWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": "https://testsafebrowsing.appspot.com/s/phishing.html"}],
        },
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(64 * 1024).decode("utf-8", errors="ignore"))
            matches = data.get("matches", [])
            if matches:
                threat = str(matches[0].get("threatType", "SOCIAL_ENGINEERING"))
                return True, f"Ключ работает! Тестовая ссылка Google определена как {threat}."
            return True, "API ответил HTTP 200, но совпадение для тестовой ссылки не вернулось."
    except urllib.error.HTTPError as http_err:
        body_hint = ""
        try:
            err_json = json.loads(http_err.read(16 * 1024).decode("utf-8", errors="ignore"))
            body_hint = str(err_json.get("error", {}).get("message", ""))
        except Exception:
            pass
        safe_msg = (body_hint or str(http_err)).replace(clean_key, "***")
        return False, f"Google API вернул HTTP {http_err.code}: {safe_msg[:180]}"
    except Exception as exc:
        safe_msg = str(exc).replace(clean_key, "***")
        return False, f"Ошибка подключения к Google Safe Browsing: {safe_msg[:180]}"


async def check_domain_reputation(
    final_url: str,
    enable_network_reputation: bool = False,
    simulated_domain_age_days: Optional[int] = None,
    target_url: Optional[str] = None,
) -> ReputationResult:
    res = ReputationResult()

    # Неблокирующее фоновое обновление баз Tranco / OpenPhish / URLhaus / MetaMask (если устарели)
    intel_feeds.maybe_schedule_background_refresh()

    # Уровень 0 (0 мс, 100% локально и приватно): OpenPhish, URLhaus, MetaMask eth-phishing-detect
    feed_counts = intel_feeds.get_loaded_counts()
    urls_to_check = [u for u in (target_url, final_url) if u]
    threat_hits = intel_feeds.check_threat_feeds_all(urls_to_check)
    op_match = threat_hits.get("openphish")
    uh_match = threat_hits.get("urlhaus")

    if op_match:
        res.findings.append(
            Finding(
                id="REP_OPENPHISH_MATCH",
                category="phishing",
                severity="critical",
                score_impact=90,
                title="Подтверждённый фишинг по базе OpenPhish",
                description="Ссылка найдена в актуальном фиде активных фишинговых кампаний OpenPhish.",
                evidence=f"OpenPhish match: {op_match[:200]}",
            )
        )
        openphish_check = CheckItem(
            id="openphish",
            label="OpenPhish",
            status="fail",
            group="reputation",
            detail="Ссылка найдена в базе активного фишинга OpenPhish",
        )
    elif feed_counts["openphish"] > 0:
        openphish_check = CheckItem(
            id="openphish",
            label="OpenPhish",
            status="pass",
            group="reputation",
            detail=f"Угроз нет (локальная база: {feed_counts['openphish']} URL)",
        )
    else:
        openphish_check = CheckItem(
            id="openphish",
            label="OpenPhish",
            status="skipped",
            group="reputation",
            detail="Локальная база OpenPhish ещё не загружена",
        )

    if uh_match:
        res.findings.append(
            Finding(
                id="REP_URLHAUS_MALWARE",
                category="exploit_js",
                severity="critical",
                score_impact=90,
                title="Подтверждённый источник малвари по базе URLhaus (abuse.ch)",
                description="Ссылка числится в актуальном фиде активного распространения вредоносного ПО URLhaus.",
                evidence=f"URLhaus match: {uh_match[:200]}",
            )
        )
        urlhaus_check = CheckItem(
            id="urlhaus",
            label="URLhaus",
            status="fail",
            group="reputation",
            detail="Ссылка найдена в базе вредоносных URL URLhaus (abuse.ch)",
        )
    elif feed_counts["urlhaus"] > 0:
        urlhaus_check = CheckItem(
            id="urlhaus",
            label="URLhaus",
            status="pass",
            group="reputation",
            detail=f"Угроз нет (локальная база: {feed_counts['urlhaus']} URL)",
        )
    else:
        has_uh_key = bool(api_secrets.get_key("urlhaus_auth_key"))
        urlhaus_check = CheckItem(
            id="urlhaus",
            label="URLhaus",
            status="skipped",
            group="reputation",
            detail=(
                "Локальная база URLhaus ещё не загружена"
                if has_uh_key
                else "База URLhaus не загружена (нужен бесплатный Auth-Key в настройках)"
            ),
        )

    hostname = (urllib.parse.urlsplit(final_url).hostname or "").lower()
    if not hostname:
        res.checks.extend([
            CheckItem(id="google_safe_browsing", label="Google Safe Browsing", status="skipped", group="reputation", detail="Нет хоста для онлайн-проверки"),
            CheckItem(id="virustotal", label="VirusTotal", status="skipped", group="reputation", detail="Нет хоста для онлайн-проверки"),
            CheckItem(id="urlscan", label="URLScan", status="skipped", group="reputation", detail="Нет хоста для онлайн-проверки"),
            urlhaus_check,
            openphish_check,
            CheckItem(id="metamask", label="MetaMask Web3", status="skipped", group="reputation", detail="Нет хоста для проверки"),
            CheckItem(id="domain_age", label="Возраст домена", status="skipped", group="network", detail="Нет домена для проверки RDAP"),
        ])
        return res

    reg_domain = get_registrable_domain(hostname)

    # Локальный O(1) блоклист Web3-дрейнеров MetaMask eth-phishing-detect
    mm_hit = intel_feeds.check_web3_phishing_domain(hostname, reg_domain)
    if mm_hit:
        res.findings.append(
            Finding(
                id="REP_METAMASK_WEB3_PHISHING",
                category="web3_drainer",
                severity="critical",
                score_impact=90,
                title="Домен в официальном чёрном списке Web3-фишинга MetaMask",
                description=(
                    f"Домен '{mm_hit}' числится в базе MetaMask eth-phishing-detect "
                    "как подтверждённый крипто-фишинг или Web3-дрейнер."
                ),
                evidence=f"MetaMask blacklist match: {mm_hit}",
            )
        )
        metamask_check = CheckItem(
            id="metamask",
            label="MetaMask Web3",
            status="fail",
            group="reputation",
            detail=f"Домен {mm_hit} в чёрном списке крипто-фишинга MetaMask",
        )
    elif feed_counts["metamask"] > 0:
        metamask_check = CheckItem(
            id="metamask",
            label="MetaMask Web3",
            status="pass",
            group="reputation",
            detail=f"Чисто (база MetaMask: {feed_counts['metamask']} доменов)",
        )
    else:
        metamask_check = CheckItem(
            id="metamask",
            label="MetaMask Web3",
            status="skipped",
            group="reputation",
            detail="Локальная база MetaMask ещё не загружена",
        )

    if is_trusted_hostname(hostname):
        res.checks.extend([
            CheckItem(id="google_safe_browsing", label="Google Safe Browsing", status="skipped", group="reputation", detail="Пропущено для известного официального сайта"),
            CheckItem(id="virustotal", label="VirusTotal", status="skipped", group="reputation", detail="Пропущено для известного официального сайта"),
            CheckItem(id="urlscan", label="URLScan", status="skipped", group="reputation", detail="Пропущено для известного официального сайта"),
            urlhaus_check,
            openphish_check,
            metamask_check,
            CheckItem(id="domain_age", label="Возраст домена", status="skipped", group="network", detail="Пропущено для известного официального сайта"),
        ])
        return res
    if hostname in {"127.0.0.1", "localhost"} and simulated_domain_age_days is None:
        res.checks.extend([
            CheckItem(id="google_safe_browsing", label="Google Safe Browsing", status="skipped", group="reputation", detail="Локальный адрес — внешние API не вызываются"),
            CheckItem(id="virustotal", label="VirusTotal", status="skipped", group="reputation", detail="Локальный адрес — внешние API не вызываются"),
            CheckItem(id="urlscan", label="URLScan", status="skipped", group="reputation", detail="Локальный адрес — внешние API не вызываются"),
            urlhaus_check,
            openphish_check,
            metamask_check,
            CheckItem(id="domain_age", label="Возраст домена", status="skipped", group="network", detail="Локальный адрес — RDAP не запрашивается"),
        ])
        return res

    age_days = simulated_domain_age_days
    can_query_external = enable_network_reputation and is_safe_for_external_reputation_lookup(hostname) and bool(reg_domain)

    vt_key = api_secrets.get_key("virustotal_api_key")
    urlscan_key = api_secrets.get_key("urlscan_api_key")
    gsb_key = api_secrets.get_key("google_safe_browsing_key")

    gsb_check: CheckItem
    vt_check: CheckItem
    urlscan_check: CheckItem

    # Уровень 2: параллельные пассивные онлайн-проверки строго по домену (общий лимит 3.5с)
    if can_query_external:
        tasks: dict[str, asyncio.Task] = {}
        if age_days is None:
            tasks["rdap"] = asyncio.create_task(
                asyncio.wait_for(asyncio.to_thread(_sync_query_rdap_domain_age, reg_domain), timeout=3.0)
            )
        urlscan_disabled = os.environ.get("URL_CHECKER_DISABLE_URLSCAN") == "1"
        if not urlscan_disabled:
            tasks["urlscan"] = asyncio.create_task(
                asyncio.wait_for(
                    asyncio.to_thread(_sync_check_urlscan_domain, reg_domain, urlscan_key),
                    timeout=3.0,
                )
            )
        if vt_key:
            tasks["vt"] = asyncio.create_task(
                asyncio.wait_for(
                    asyncio.to_thread(_sync_check_virustotal_domain, reg_domain, vt_key),
                    timeout=3.0,
                )
            )
        if gsb_key:
            tasks["gsb"] = asyncio.create_task(
                asyncio.wait_for(
                    asyncio.to_thread(_sync_check_google_safe_browsing, urls_to_check, gsb_key),
                    timeout=3.0,
                )
            )

        res_map: dict[str, object] = {}
        if tasks:
            keys = list(tasks.keys())
            results = await asyncio.gather(*tasks.values(), return_exceptions=True)
            res_map = dict(zip(keys, results))

        rdap_val = res_map.get("rdap")
        if isinstance(rdap_val, int):
            age_days = rdap_val

        urlscan_val = res_map.get("urlscan")
        if urlscan_disabled:
            urlscan_check = CheckItem(
                id="urlscan",
                label="URLScan",
                status="skipped",
                group="reputation",
                detail="Отключено настройкой окружения",
            )
        elif urlscan_val is True:
            res.findings.append(
                Finding(
                    id="REP_URLSCAN_MALICIOUS",
                    category="phishing",
                    severity="high",
                    score_impact=65,
                    title="Домен помечен как вредоносный в пассивной базе URLScan.io",
                    description=(
                        f"По результатам недавних проверок URLScan.io домен '{reg_domain}' "
                        "получил вредоносный вердикт."
                    ),
                    evidence=f"URLScan passive domain match: {reg_domain}",
                )
            )
            urlscan_check = CheckItem(
                id="urlscan",
                label="URLScan",
                status="fail",
                group="reputation",
                detail=f"Домен {reg_domain} помечен как вредоносный в URLScan.io",
            )
        elif urlscan_val is False:
            urlscan_check = CheckItem(
                id="urlscan",
                label="URLScan",
                status="pass",
                group="reputation",
                detail=f"Вредоносных вердиктов для {reg_domain} нет",
            )
        else:
            urlscan_check = CheckItem(
                id="urlscan",
                label="URLScan",
                status="skipped",
                group="reputation",
                detail="Лимит квоты или сервис URLScan.io не ответил",
            )

        vt_val = res_map.get("vt")
        if not vt_key:
            vt_check = CheckItem(
                id="virustotal",
                label="VirusTotal",
                status="skipped",
                group="reputation",
                detail="Не задан API-ключ VirusTotal в настройках",
            )
        elif isinstance(vt_val, tuple) and len(vt_val) == 2:
            mal_cnt, susp_cnt = vt_val
            if mal_cnt >= 3:
                res.findings.append(
                    Finding(
                        id="REP_VIRUSTOTAL_MALICIOUS",
                        category="phishing",
                        severity="critical",
                        score_impact=85,
                        title=f"Вредоносный домен по данным VirusTotal ({mal_cnt} движков)",
                        description=(
                            f"Пассивная проверка VirusTotal v3 для '{reg_domain}' показала "
                            f"{mal_cnt} срабатываний (malicious) и {susp_cnt} подозрительных (suspicious)."
                        ),
                        evidence=f"VirusTotal domain={reg_domain}: malicious={mal_cnt}, suspicious={susp_cnt}",
                    )
                )
                vt_check = CheckItem(
                    id="virustotal",
                    label="VirusTotal",
                    status="fail",
                    group="reputation",
                    detail=f"Обнаружены угрозы: {mal_cnt} вредоносных, {susp_cnt} подозрительных",
                )
            elif mal_cnt >= 1 or susp_cnt >= 3:
                res.findings.append(
                    Finding(
                        id="REP_VIRUSTOTAL_SUSPICIOUS",
                        category="phishing",
                        severity="high",
                        score_impact=45,
                        title=f"Подозрительный домен по данным VirusTotal (mal={mal_cnt}, susp={susp_cnt})",
                        description=(
                            f"Несколько движков VirusTotal отметили домен '{reg_domain}' как подозрительный."
                        ),
                        evidence=f"VirusTotal domain={reg_domain}: malicious={mal_cnt}, suspicious={susp_cnt}",
                    )
                )
                vt_check = CheckItem(
                    id="virustotal",
                    label="VirusTotal",
                    status="warn",
                    group="reputation",
                    detail=f"Подозрительный: mal={mal_cnt}, susp={susp_cnt}",
                )
            else:
                vt_check = CheckItem(
                    id="virustotal",
                    label="VirusTotal",
                    status="pass",
                    group="reputation",
                    detail=f"Чисто (0 угроз для {reg_domain})",
                )
        else:
            vt_check = CheckItem(
                id="virustotal",
                label="VirusTotal",
                status="skipped",
                group="reputation",
                detail="Лимит квоты или сервис VirusTotal не ответил",
            )

        gsb_val = res_map.get("gsb")
        if not gsb_key:
            gsb_check = CheckItem(
                id="google_safe_browsing",
                label="Google Safe Browsing",
                status="skipped",
                group="reputation",
                detail="Не задан API-ключ Google Safe Browsing в настройках",
            )
        elif isinstance(gsb_val, str) and gsb_val:
            res.findings.append(
                Finding(
                    id="REP_GOOGLE_SAFE_BROWSING",
                    category="phishing",
                    severity="critical",
                    score_impact=90,
                    title=f"Вредоносный URL по базе Google Safe Browsing ({gsb_val})",
                    description="Ссылка числится в активном реестре угроз Google Safe Browsing.",
                    evidence=f"Google Safe Browsing match: {gsb_val}",
                )
            )
            gsb_check = CheckItem(
                id="google_safe_browsing",
                label="Google Safe Browsing",
                status="fail",
                group="reputation",
                detail=f"Угроза в реестре Google: {gsb_val}",
            )
        elif gsb_val == "":
            gsb_check = CheckItem(
                id="google_safe_browsing",
                label="Google Safe Browsing",
                status="pass",
                group="reputation",
                detail="Угроз в базе Google Safe Browsing не найдено",
            )
        else:
            gsb_check = CheckItem(
                id="google_safe_browsing",
                label="Google Safe Browsing",
                status="skipped",
                group="reputation",
                detail="Сервис Google Safe Browsing не ответил или таймаут",
            )
    else:
        skip_reason = (
            "Онлайн-проверка репутации отключена в настройках"
            if not enable_network_reputation
            else "Внутренний или IP-адрес — внешние API не вызываются"
        )
        gsb_check = CheckItem(id="google_safe_browsing", label="Google Safe Browsing", status="skipped", group="reputation", detail=skip_reason)
        vt_check = CheckItem(id="virustotal", label="VirusTotal", status="skipped", group="reputation", detail=skip_reason)
        urlscan_check = CheckItem(id="urlscan", label="URLScan", status="skipped", group="reputation", detail=skip_reason)

    res.domain_age_days = age_days
    if age_days is not None:
        if age_days <= 14:
            res.findings.append(
                Finding(
                    id="REP_NEWLY_REGISTERED_DOMAIN",
                    category="network",
                    severity="high",
                    score_impact=40,
                    title=f"Свежезарегистрированный домен (возраст: {age_days} дн.)",
                    description=(
                        f"Домен '{reg_domain}' зарегистрирован всего {age_days} дн. назад (по данным RDAP/WHOIS). "
                        "Подавляющее большинство фишинговых доменов живут менее 14 дней."
                    ),
                    evidence=f"Domain: {reg_domain}, Age: {age_days} days",
                )
            )
            domain_age_check = CheckItem(
                id="domain_age",
                label="Возраст домена",
                status="fail",
                group="network",
                detail=f"Свежий домен ({age_days} дн.) — высокий риск фишинга",
            )
        elif age_days <= 30:
            res.findings.append(
                Finding(
                    id="REP_YOUNG_DOMAIN",
                    category="network",
                    severity="medium",
                    score_impact=25,
                    title=f"Молодой домен (возраст: {age_days} дн.)",
                    description=f"Домен '{reg_domain}' зарегистрирован менее месяца назад ({age_days} дн.).",
                    evidence=f"Domain: {reg_domain}, Age: {age_days} days",
                )
            )
            domain_age_check = CheckItem(
                id="domain_age",
                label="Возраст домена",
                status="warn",
                group="network",
                detail=f"Молодой домен ({age_days} дн.)",
            )
        else:
            domain_age_check = CheckItem(
                id="domain_age",
                label="Возраст домена",
                status="pass",
                group="network",
                detail=f"Зрелый домен ({age_days} дн. по RDAP)",
            )
    else:
        domain_age_detail = (
            "RDAP не вернул дату регистрации"
            if can_query_external
            else (
                "Онлайн-проверка репутации отключена в настройках"
                if not enable_network_reputation
                else "Адрес не подходит для RDAP-запроса"
            )
        )
        domain_age_check = CheckItem(
            id="domain_age",
            label="Возраст домена",
            status="skipped",
            group="network",
            detail=domain_age_detail,
        )

    res.checks.extend([
        gsb_check,
        vt_check,
        urlscan_check,
        urlhaus_check,
        openphish_check,
        metamask_check,
        domain_age_check,
    ])

    return res
