from __future__ import annotations

import datetime
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

from backend.analyzers.url_analyzer import get_registrable_domain
from backend.common.cache import TTLLRUCache
from backend.common.ssrf_http import SSRFRedirectHandler as _SafeSSRFRedirectHandler, build_ssrf_safe_opener
from backend.version import APP_VERSION

# Ограниченные по размеру LRU-кэши онлайн-проверок (защита от утечки памяти и повторных сетевых запросов)
_RDAP_TTL_SECONDS = 86400
_RDAP_MAX_ENTRIES = 1000
_RDAP_CACHE: TTLLRUCache[str, Optional[int]] = TTLLRUCache(
    max_entries=_RDAP_MAX_ENTRIES,
    ttl_seconds=_RDAP_TTL_SECONDS,
)

_VT_TTL_SECONDS = 6 * 3600
_VT_CACHE: TTLLRUCache[str, tuple[int, int]] = TTLLRUCache(
    max_entries=_RDAP_MAX_ENTRIES,
    ttl_seconds=_VT_TTL_SECONDS,
)

_URLSCAN_TTL_SECONDS = 6 * 3600
_URLSCAN_CACHE: TTLLRUCache[str, bool] = TTLLRUCache(
    max_entries=_RDAP_MAX_ENTRIES,
    ttl_seconds=_URLSCAN_TTL_SECONDS,
)

_PRIVATE_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".corp",
    ".home",
    ".localdomain",
    ".intranet",
)

_SAFE_URL_OPENER = build_ssrf_safe_opener(https_only=False)


def _pkg():
    import backend.reputation as rep_pkg
    return rep_pkg


def is_safe_for_external_reputation_lookup(hostname: str) -> bool:
    """
    Гарантирует приватность: не отправляет во внешние API (RDAP/VT/URLScan/GSB)
    локальные, корпоративные (.local/.internal/.corp) хосты и сырые IP-адреса.
    """
    host = (hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        return False
    if host == "localhost" or any(host.endswith(suf) for suf in _PRIVATE_HOST_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        pass
    return True


def sanitize_url_for_external_api(url: str) -> str:
    """Удаляет query-параметры (токены, пароли, magic-ссылки), userinfo и фрагмент перед отправкой во внешние API."""
    parsed = urllib.parse.urlsplit((url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = f"{host}:{port}" if port else host
    path = parsed.path or "/"
    return urllib.parse.urlunsplit((scheme, netloc, path, "", ""))


def _parse_iso_date(date_str: str) -> Optional[datetime.datetime]:
    try:
        cleaned = date_str.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        return datetime.datetime.fromisoformat(cleaned)
    except Exception:
        return None


def _parse_retry_after_seconds(http_err: urllib.error.HTTPError, default: float = 60.0) -> float:
    try:
        hdr = http_err.headers.get("Retry-After") if http_err.headers else None
        if hdr:
            val = float(str(hdr).strip())
            return max(10.0, min(300.0, val))
    except Exception:
        pass
    return default


def _rdap_cache_put(reg_domain: str, ts: float, age_days: Optional[int]) -> None:
    _RDAP_CACHE.put(reg_domain, age_days, now=ts)


def _vt_cache_put(reg_domain: str, ts: float, result: tuple[int, int]) -> None:
    _VT_CACHE.put(reg_domain, result, now=ts)


def _urlscan_cache_put(reg_domain: str, ts: float, is_malicious: bool) -> None:
    _URLSCAN_CACHE.put(reg_domain, is_malicious, now=ts)


def _sync_query_rdap_domain_age(reg_domain: str, timeout: float = 2.5) -> Optional[int]:
    now = time.time()
    hit, cached_val = _RDAP_CACHE.get(reg_domain, now=now)
    if hit:
        return cached_val

    url = f"https://rdap.org/domain/{urllib.parse.quote(reg_domain)}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": f"URLChecker-RDAP/{APP_VERSION}",
        },
    )
    try:
        with _pkg()._SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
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


def _sync_check_virustotal_domain(
    reg_domain: str,
    api_key: str,
    timeout: float = 2.5,
) -> Optional[tuple[int, int]]:
    """
    Пассивная проверка домена в VirusTotal v3 (строго GET /domains/{domain}, без публикации URL).
    Соблюдает квоты бесплатного API (4/мин, 500/день, 15.5K/мес) и кэширует только валидные ответы (200/404).
    """
    now = time.time()
    hit, cached_val = _VT_CACHE.get(reg_domain, now=now)
    if hit:
        return cached_val

    pkg = _pkg()
    allowed, _reason = pkg.vt_quota.try_acquire(now=now)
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
        with pkg._SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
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
            _vt_cache_put(reg_domain, now, (0, 0))
            return (0, 0)
        if http_err.code == 429:
            pkg.vt_quota.note_rate_limited(_parse_retry_after_seconds(http_err, default=60.0), now=now)
        return None
    except Exception:
        return None

    return None


def verify_virustotal_key(api_key: str, timeout: float = 4.0) -> tuple[bool, str]:
    """Проверяет работоспособность API-ключа VirusTotal v3 одним пассивным GET-запросом."""
    clean_key = (api_key or "").strip()
    if not clean_key:
        return False, "Ключ VirusTotal не задан."

    pkg = _pkg()
    allowed, reason = pkg.vt_quota.try_acquire()
    if not allowed:
        st = pkg.vt_quota.status()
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
        with pkg._SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(256 * 1024).decode("utf-8", errors="ignore"))
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            st = pkg.vt_quota.status()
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
            pkg.vt_quota.note_rate_limited(_parse_retry_after_seconds(http_err, default=60.0))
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


def _sync_check_urlscan_domain(reg_domain: str, api_key: str = "", timeout: float = 2.5) -> Optional[bool]:
    """Пассивный поиск уже завершённых сканов домена в URLScan.io (строго GET /search/, без POST /scan!)."""
    now = time.time()
    hit, cached_val = _URLSCAN_CACHE.get(reg_domain, now=now)
    if hit:
        return cached_val

    pkg = _pkg()
    allowed, _reason = pkg.urlscan_quota.try_acquire(now=now)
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
        with pkg._SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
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
            pkg.urlscan_quota.note_rate_limited(_parse_retry_after_seconds(http_err, default=60.0), now=now)
        return None
    except Exception:
        return None

    return None


def verify_urlscan_key(api_key: str, timeout: float = 4.0) -> tuple[bool, str]:
    """Проверяет работоспособность API-ключа URLScan.io одним пассивным GET-запросом."""
    clean_key = (api_key or "").strip()
    if not clean_key:
        return False, "Ключ URLScan.io не задан."

    pkg = _pkg()
    allowed, reason = pkg.urlscan_quota.try_acquire()
    if not allowed:
        st = pkg.urlscan_quota.status()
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
        with pkg._SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(256 * 1024).decode("utf-8", errors="ignore"))
            total = int(data.get("total", 0) or 0)
            st = pkg.urlscan_quota.status()
            return True, (
                f"Ключ URLScan.io работает! Пассивный поиск (example.com): найдено {total} записей. "
                f"Квота Search: {st['minute_used']}/{st['minute_limit']} мин · "
                f"{st['hour_used']}/{st['hour_limit']} час · "
                f"{st['day_used']}/{st['day_limit']} день."
            )
    except urllib.error.HTTPError as http_err:
        if http_err.code == 429:
            retry_sec = _parse_retry_after_seconds(http_err, default=60.0)
            pkg.urlscan_quota.note_rate_limited(retry_sec)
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
        with _pkg()._SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(128 * 1024).decode("utf-8", errors="ignore"))
            matches = data.get("matches", [])
            if matches:
                return str(matches[0].get("threatType", "SOCIAL_ENGINEERING"))
            return ""
    except Exception:
        pass
    return None


def verify_google_safe_browsing_key(api_key: str, timeout: float = 4.0) -> tuple[bool, str]:
    """Проверяет работоспособность ключа Google Safe Browsing v4 на официальной тестовой ссылке Google."""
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
        with _pkg()._SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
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
