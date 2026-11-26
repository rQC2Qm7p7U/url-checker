from __future__ import annotations

import csv
import io
import ipaddress
import itertools
import json
import os
import re
import threading
import time
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import Iterator, Optional

from backend.common.atomic_io import atomic_write_text
from backend.common.domain_utils import MULTI_PART_PUBLIC_SUFFIXES, get_registrable_domain
from backend.common.ssrf_http import SSRFRedirectHandler as _FeedSSRFRedirectHandler, build_ssrf_safe_opener
from backend.fetcher import SSRFBlockedError, validate_and_resolve_url
from backend.secrets_store import api_secrets
from backend.storage import DATA_DIR, canonicalize_url
from backend.version import APP_VERSION

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"
SCAMSNIFFER_DOMAINS_URL = "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json"
METAMASK_PHISHING_URL = "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json"

ALLOWED_FEED_URLS = {
    TRANCO_URL,
    OPENPHISH_URL,
    URLHAUS_URL,
    THREATFOX_API_URL,
    SCAMSNIFFER_DOMAINS_URL,
    METAMASK_PHISHING_URL,
}

TRANCO_TRUSTED_LIMIT = 10_000
TRANCO_MAX_DOMAINS = 100_000
THREAT_FEED_MAX_URLS = 50_000
THREATFOX_MAX_DOMAINS = 100_000
SCAMSNIFFER_MAX_DOMAINS = 200_000
METAMASK_MAX_DOMAINS = 150_000
MIN_TRANCO_DOMAINS = 500
MIN_THREAT_URLS = 5
MIN_THREATFOX_IOCS = 1
MIN_SCAMSNIFFER_DOMAINS = 100
MIN_METAMASK_DOMAINS = 100
MAX_TRANCO_ZIP_BYTES = 20 * 1024 * 1024       # 20 MB
MAX_TEXT_FEED_BYTES = 10 * 1024 * 1024        # 10 MB
MAX_THREATFOX_BYTES = 32 * 1024 * 1024        # 32 MB по сети (с Accept-Encoding: gzip обычно ~2–4 МБ)
MAX_THREATFOX_UNZIP_BYTES = 80 * 1024 * 1024  # 80 MB в распакованном виде (7 дней JSON ~15–30 МБ)
MAX_SCAMSNIFFER_JSON_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_METAMASK_JSON_BYTES = 15 * 1024 * 1024    # 15 MB

THREATFOX_MIN_CONFIDENCE = 75

TRANCO_TTL_SECONDS = 7 * 86400           # 7 дней
OPENPHISH_TTL_SECONDS = 12 * 3600        # 12 часов
URLHAUS_TTL_SECONDS = 6 * 3600           # 6 часов (автообновление)
URLHAUS_MIN_POLL_SECONDS = 5 * 60        # Правило abuse.ch Fair Use: не чаще 1 раза в 5 минут!
THREATFOX_TTL_SECONDS = 6 * 3600         # 6 часов (автообновление)
THREATFOX_MIN_POLL_SECONDS = 5 * 60      # Правило abuse.ch Fair Use: не чаще 1 раза в 5 минут!
SCAMSNIFFER_TTL_SECONDS = 12 * 3600      # 12 часов
METAMASK_TTL_SECONDS = 12 * 3600         # 12 часов
RETRY_BACKOFF_SECONDS = 10 * 60          # 10 минут паузы при оффлайне

# Платформы пользовательского контента, сокращатели и PaaS — НИКОГДА не получают доверие из Tranco
EXCLUDED_UGC_AND_SHORTENERS: set[str] = {
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "bitbucket.io",
    "googleapis.com",
    "storage.googleapis.com",
    "firebasestorage.googleapis.com",
    "docs.google.com",
    "sites.google.com",
    "drive.google.com",
    "script.google.com",
    "forms.gle",
    "blogspot.com",
    "wordpress.com",
    "weebly.com",
    "wixsite.com",
    "notion.site",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "onrender.com",
    "fly.dev",
    "railway.app",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "loca.lt",
    "localtunnel.me",
    "serveo.net",
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "linktr.ee",
    "pastebin.com",
    "telegraph.ph",
    "telegra.ph",
    "duckdns.org",
    "ddns.net",
    "hopto.org",
    "no-ip.org",
    "zapto.org",
    "r2.dev",
    "ipfs.io",
    "dweb.link",
    "cloudflare-ipfs.com",
    "b-cdn.net",
    "backblazeb2.com",
    "digitaloceanspaces.com",
    "blob.core.windows.net",
    "storage.yandexcloud.net",
}


_FEED_OPENER = build_ssrf_safe_opener(
    https_only=True,
    https_error_message="Фиды репутации допускают только HTTPS-редиректы.",
)


_BRANDS_JSON_PATH = Path(__file__).resolve().parent / "brands.json"
_DNR_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _write_text_atomic_0600(target_path: Path, content: str) -> None:
    atomic_write_text(target_path, content, mode=0o600)


def _is_excluded_ugc_domain(domain: str) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return True
    return any(d == ex or d.endswith("." + ex) for ex in EXCLUDED_UGC_AND_SHORTENERS)


def _load_exact_trusted_hosts() -> frozenset[str]:
    """
    Загружает эталонные доверенные хосты и официальные домены брендов напрямую из backend/brands.json
    (без импорта url_analyzer.py -> нулевой риск циклических зависимостей и защита холодного старта).
    """
    hosts: set[str] = set()
    if _BRANDS_JSON_PATH.is_file():
        try:
            raw = json.loads(_BRANDS_JSON_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for h in raw.get("exact_trusted_hosts", []):
                    clean = str(h or "").strip().lower().rstrip(".")
                    if clean and not _is_excluded_ugc_domain(clean):
                        hosts.add(clean)
                brands = raw.get("brands", {})
                if isinstance(brands, dict):
                    for dom_list in brands.values():
                        if isinstance(dom_list, list):
                            for d in dom_list:
                                clean_d = str(d or "").strip().lower().rstrip(".")
                                if clean_d and not _is_excluded_ugc_domain(clean_d):
                                    hosts.add(clean_d)
        except Exception:
            pass
    if not hosts:
        hosts.update(
            {
                "google.com",
                "www.google.com",
                "accounts.google.com",
                "paypal.com",
                "www.paypal.com",
                "apple.com",
                "www.apple.com",
                "github.com",
                "www.github.com",
                "microsoft.com",
                "login.microsoftonline.com",
                "metamask.io",
                "www.metamask.io",
                "uniswap.org",
                "app.uniswap.org",
            }
        )
    return frozenset(hosts)


_EXACT_TRUSTED_HOSTS: frozenset[str] = _load_exact_trusted_hosts()


def _iter_domain_suffixes(hostname: str) -> list[str]:
    """
    Возвращает упорядоченные суффиксы меток хоста от полного имени до eTLD+1:
    'a.b.evil.com' -> ['a.b.evil.com', 'b.evil.com', 'evil.com'], не опускаясь до публичного суффикса.
    """
    h = (hostname or "").strip().lower().rstrip(".")
    if not h or "." not in h or " " in h:
        return []
    try:
        ipaddress.ip_address(h.strip("[]"))
        return [h]
    except ValueError:
        pass
    reg = get_registrable_domain(h)
    parts = h.split(".")
    min_parts = max(2, len(reg.split("."))) if reg and "." in reg else 2
    if len(parts) < min_parts:
        return []
    out: list[str] = []
    for idx in range(len(parts) - min_parts + 1):
        cand = ".".join(parts[idx:])
        if cand and cand not in MULTI_PART_PUBLIC_SUFFIXES:
            out.append(cand)
    return out


def _normalize_domain_ioc(raw_val: str) -> str:
    """
    Нормализует доменный IOC (отделяет необязательный ':port', конвертирует IDN в punycode,
    отбрасывает URL, сырые IP-адреса и некорректные строки).
    """
    val = str(raw_val or "").strip().lower().rstrip(".")
    if not val or " " in val or "/" in val or "://" in val or "@" in val or "?" in val or "#" in val:
        return ""
    if ":" in val:
        host_part, _, port_part = val.rpartition(":")
        if host_part and port_part.isdigit() and 1 <= int(port_part) <= 65535:
            val = host_part.rstrip(".")
        else:
            return ""
    try:
        ipaddress.ip_address(val.strip("[]"))
        return ""
    except ValueError:
        pass
    if "." not in val or len(val) > 253:
        return ""
    if not val.isascii():
        try:
            val = val.encode("idna").decode("ascii")
        except Exception:
            return ""
    labels = val.split(".")
    if any(not lbl or len(lbl) > 63 for lbl in labels):
        return ""
    if not all(all(ch.isalnum() or ch in "-_" for ch in lbl) for lbl in labels):
        return ""
    return val


def _is_valid_dnr_domain(domain: str) -> bool:
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    return all(_DNR_LABEL_RE.match(lbl) is not None for lbl in domain.split("."))


def _is_poisoned_or_excluded_domain(
    domain: str,
    tranco_domains: frozenset[str] = frozenset(),
) -> bool:
    """
    Защита доменных фидов и DNR от отравления (anti-poisoning):
    исключает UGC/сокращатели, доверенные хосты из brands.json и домены/поддомены Tranco Top-10k.
    """
    d = (domain or "").strip().lower().rstrip(".")
    if not d or "." not in d or " " in d or d in MULTI_PART_PUBLIC_SUFFIXES:
        return True
    if _is_excluded_ugc_domain(d):
        return True
    if d in _EXACT_TRUSTED_HOSTS:
        return True
    for suf in _iter_domain_suffixes(d):
        if suf in _EXACT_TRUSTED_HOSTS or suf in tranco_domains:
            return True
    return False


def _is_poisoned_url_ioc(
    raw_url: str,
    tranco_domains: frozenset[str] = frozenset(),
) -> bool:
    """
    Защита URL-фидов от отравления: блокирует попадание официальных/Tranco-сайтов и пустых корней UGC,
    сохраняя точечные фишинговые/малварные пути на UGC-хостах (например, https://sites.google.com/view/phish).
    """
    parsed = urllib.parse.urlsplit((raw_url or "").strip())
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        return True
    if host in _EXACT_TRUSTED_HOSTS:
        return True
    if _is_excluded_ugc_domain(host):
        path = (parsed.path or "").strip()
        return path in {"", "/"} and not parsed.query
    for suf in _iter_domain_suffixes(host):
        if suf in _EXACT_TRUSTED_HOSTS or suf in tranco_domains:
            return True
    return False


def parse_tranco_zip_bytes(raw_zip: bytes, limit: int = TRANCO_MAX_DOMAINS) -> list[str]:
    """Извлекает первые `limit` доменов из официального архива Tranco CSV ZIP, исключая UGC/сокращатели."""
    domains: list[str] = []
    seen: set[str] = set()
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        csv_names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
        if not csv_names:
            return []
        with zf.open(csv_names[0], "r") as fp:
            for raw_line in fp:
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if not line or "," not in line:
                    continue
                _, _, dom = line.partition(",")
                dom = dom.strip().lower().rstrip(".")
                if not dom or "." not in dom or _is_excluded_ugc_domain(dom):
                    continue
                if dom not in seen:
                    seen.add(dom)
                    domains.append(dom)
                    if len(domains) >= limit:
                        break
    return domains


def parse_threat_url_feed_text(
    raw_text: str,
    limit: int = THREAT_FEED_MAX_URLS,
    tranco_domains: frozenset[str] = frozenset(),
) -> list[str]:
    """Парсит текстовый фид угроз (OpenPhish / URLhaus) и нормализует URL с защитой от отравления."""
    urls: list[str] = []
    seen: set[str] = set()
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.lower().startswith(("http://", "https://")):
            continue
        canon = canonicalize_url(line)
        if _is_poisoned_url_ioc(canon, tranco_domains):
            continue
        if canon not in seen:
            seen.add(canon)
            urls.append(canon)
            if len(urls) >= limit:
                break
    return urls


def parse_urlhaus_csv_text(
    raw_text: str,
    limit: int = THREAT_FEED_MAX_URLS,
    tranco_domains: frozenset[str] = frozenset(),
) -> list[str]:
    """
    Парсит официальный CSV-дамп URLhaus v2 (recent.csv: id,dateadded,url,url_status,...).
    Отбирает в первую очередь активные (online) URL, затем остальные свежие записи.
    """
    online_urls: list[str] = []
    other_urls: list[str] = []
    seen: set[str] = set()
    lines = (ln for ln in raw_text.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
    for row in csv.reader(lines):
        if len(row) < 3:
            continue
        raw_url = row[2].strip()
        if not raw_url.lower().startswith(("http://", "https://")):
            continue
        canon = canonicalize_url(raw_url)
        if canon in seen or _is_poisoned_url_ioc(canon, tranco_domains):
            continue
        seen.add(canon)
        status = row[3].strip().lower() if len(row) > 3 else ""
        if status == "online":
            online_urls.append(canon)
        else:
            other_urls.append(canon)
        if len(online_urls) >= limit:
            break
    return (online_urls + other_urls)[:limit]


def parse_metamask_phishing_json(
    raw_text: str,
    limit: int = METAMASK_MAX_DOMAINS,
    tranco_domains: frozenset[str] = frozenset(),
) -> list[str]:
    """Парсит официальный конфиг MetaMask eth-phishing-detect (src/config.json -> blacklist)."""
    data = json.loads(raw_text)
    raw_list = data.get("blacklist", []) if isinstance(data, dict) else []
    domains: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        dom = _normalize_domain_ioc(str(item or ""))
        if not dom or _is_poisoned_or_excluded_domain(dom, tranco_domains):
            continue
        if dom not in seen:
            seen.add(dom)
            domains.append(dom)
            if len(domains) >= limit:
                break
    return domains


def parse_scamsniffer_domains_json(
    raw_text: str,
    limit: int = SCAMSNIFFER_MAX_DOMAINS,
    tranco_domains: frozenset[str] = frozenset(),
) -> list[str]:
    """Парсит открытый чёрный список Web3-дрейнеров ScamSniffer (blacklist/domains.json)."""
    data = json.loads(raw_text)
    if isinstance(data, list):
        raw_list = data
    elif isinstance(data, dict):
        raw_list = data.get("domains") or data.get("blacklist") or []
    else:
        raw_list = []

    domains: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        dom = _normalize_domain_ioc(str(item or ""))
        if not dom or _is_poisoned_or_excluded_domain(dom, tranco_domains):
            continue
        if dom not in seen:
            seen.add(dom)
            domains.append(dom)
            if len(domains) >= limit:
                break
    return domains


def _decompress_gzip_bounded(
    raw_bytes: bytes,
    max_uncompressed: int,
    *,
    allow_truncate: bool = False,
) -> bytes:
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = decomp.decompress(raw_bytes, max_uncompressed + 1)
    if len(out) > max_uncompressed or decomp.unconsumed_tail:
        if allow_truncate:
            return out[:max_uncompressed]
        raise ValueError("Распакованный GZIP-ответ фида превысил допустимый лимит размера.")
    out += decomp.flush(max_uncompressed + 1 - len(out))
    if len(out) > max_uncompressed:
        if allow_truncate:
            return out[:max_uncompressed]
        raise ValueError("Распакованный GZIP-ответ фида превысил допустимый лимит размера.")
    return out


def _unpack_threatfox_bytes(raw_data: bytes | str) -> str:
    if isinstance(raw_data, str):
        return raw_data
    if raw_data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(raw_data)) as zf:
            names = zf.namelist()
            if not names:
                return ""
            json_names = [n for n in names if n.lower().endswith(".json")]
            target_name = json_names[0] if json_names else names[0]
            with zf.open(target_name, "r") as fp:
                unpacked = fp.read(MAX_THREATFOX_UNZIP_BYTES + 1)
                if len(unpacked) > MAX_THREATFOX_UNZIP_BYTES:
                    raise ValueError("Распакованный архив ThreatFox превысил допустимый лимит размера.")
                return unpacked.decode("utf-8", errors="ignore")
    if raw_data[:2] == b"\x1f\x8b":
        unpacked_gz = _decompress_gzip_bounded(
            raw_data,
            MAX_THREATFOX_UNZIP_BYTES,
            allow_truncate=True,
        )
        return unpacked_gz.decode("utf-8", errors="ignore")
    return raw_data.decode("utf-8", errors="ignore")


def _salvage_truncated_threatfox_json(text: str) -> Optional[object]:
    """
    Восстанавливает валидный JSON-массив при обрезании сверхбольшого ответа ThreatFox по лимиту байт:
    откатывается к последнему полностью закрытому объекту '},' в массиве 'data' (записи идут от новых к старым).
    """
    stripped = text.lstrip()
    if not stripped.startswith(("{", "[")):
        return None
    closing_suffix = "]}" if stripped.startswith("{") else "]"
    search_end = len(text)
    for _ in range(24):
        pos = text.rfind("},", 0, search_end)
        if pos == -1:
            break
        candidate = text[: pos + 1] + closing_suffix
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            search_end = pos
    return None


def parse_threatfox_iocs_payload(
    raw_data: bytes | str,
    url_limit: int = THREAT_FEED_MAX_URLS,
    domain_limit: int = THREATFOX_MAX_DOMAINS,
    tranco_domains: frozenset[str] = frozenset(),
) -> tuple[list[str], list[str]]:
    """
    Парсит ответ abuse.ch ThreatFox API v1 (JSON, GZIP или прозрачный ZIP):
    - отбирает только индикаторы с confidence_level >= 75;
    - ioc_type == 'url' -> канонизированные URL;
    - ioc_type == 'domain' -> домены с очисткой ':port' и защитой от UGC/отравления.
    """
    text = _unpack_threatfox_bytes(raw_data).strip()
    if not text:
        return [], []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        salvaged = _salvage_truncated_threatfox_json(text)
        if salvaged is None:
            raise
        payload = salvaged

    entries: Iterator[object]
    if isinstance(payload, dict):
        if "query_status" in payload:
            if payload.get("query_status") != "ok":
                return [], []
            raw_items = payload.get("data", [])
            entries = iter(raw_items) if isinstance(raw_items, list) else iter(())
        else:
            entries = (
                sub
                for val in payload.values()
                for sub in (val if isinstance(val, list) else ())
            )
    elif isinstance(payload, list):
        entries = iter(payload)
    else:
        return [], []

    urls: list[str] = []
    domains: list[str] = []
    seen_urls: set[str] = set()
    seen_domains: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        try:
            confidence = int(entry.get("confidence_level", 0) or 0)
        except (TypeError, ValueError):
            confidence = 0
        if confidence < THREATFOX_MIN_CONFIDENCE:
            continue

        ioc_type = str(entry.get("ioc_type", "")).strip().lower()
        raw_ioc = str(entry.get("ioc") or entry.get("ioc_value") or "").strip()
        if not raw_ioc:
            continue

        if ioc_type == "url":
            if len(urls) >= url_limit or not raw_ioc.lower().startswith(("http://", "https://")):
                continue
            canon = canonicalize_url(raw_ioc)
            if canon not in seen_urls and not _is_poisoned_url_ioc(canon, tranco_domains):
                seen_urls.add(canon)
                urls.append(canon)
        elif ioc_type == "domain":
            if len(domains) >= domain_limit:
                continue
            dom = _normalize_domain_ioc(raw_ioc)
            if dom and dom not in seen_domains and not _is_poisoned_or_excluded_domain(dom, tranco_domains):
                seen_domains.add(dom)
                domains.append(dom)

        if len(urls) >= url_limit and len(domains) >= domain_limit:
            break

    return urls, domains


def _download_feed_bytes(
    url: str,
    max_bytes: int,
    timeout: float = 8.0,
    progress_cb=None,
    extra_headers: Optional[dict[str, str]] = None,
    allow_urlhaus_api: bool = False,
    method: str = "GET",
    post_body: Optional[bytes] = None,
    max_uncompressed_bytes: Optional[int] = None,
    allow_partial_gzip: bool = False,
) -> bytes:
    parsed, _ip = validate_and_resolve_url(url)
    host_low = (parsed.hostname or "").lower()
    is_allowed = (url in ALLOWED_FEED_URLS) or (
        allow_urlhaus_api and host_low == "urlhaus-api.abuse.ch" and parsed.path.startswith("/v2/files/exports/")
    )
    if parsed.scheme.lower() != "https" or not is_allowed:
        raise SSRFBlockedError(f"Источник фида '{url}' не входит в список доверенных провайдеров.")
    headers = {
        "User-Agent": f"URLChecker-IntelFeeds/{APP_VERSION}",
        "Accept": "*/*",
        "Accept-Encoding": "gzip",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=post_body, headers=headers, method=method)
    with _FEED_OPENER.open(req, timeout=timeout) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"HTTP {resp.status}")
        raw_cl = resp.headers.get("Content-Length", "")
        total_bytes = int(raw_cl) if raw_cl.isdigit() else 0
        chunks: list[bytes] = []
        downloaded = 0
        if progress_cb:
            progress_cb(0, total_bytes)
        while downloaded < max_bytes:
            chunk = resp.read(min(65536, max_bytes - downloaded))
            if not chunk:
                break
            chunks.append(chunk)
            downloaded += len(chunk)
            if progress_cb:
                progress_cb(downloaded, total_bytes)
        raw_wire = b"".join(chunks)
        content_enc = (resp.headers.get("Content-Encoding") or "").strip().lower()
        if "gzip" in content_enc and raw_wire[:2] == b"\x1f\x8b":
            uncompressed_cap = max_uncompressed_bytes or max(max_bytes * 6, 64 * 1024 * 1024)
            return _decompress_gzip_bounded(
                raw_wire,
                uncompressed_cap,
                allow_truncate=allow_partial_gzip,
            )
        return raw_wire


class IntelFeedsManager:
    """
    Самообновляемый локальный движок репутационных баз:
    - Tranco Top-10k/100k (мягкое доверие для крупнейших сайтов мира с авто-исключением UGC);
    - OpenPhish (живые фишинговые URL);
    - URLhaus + ThreatFox (единый abuse.ch Auth-Key: живые URL малвари, стиллеров и C2);
    - ScamSniffer + MetaMask (ведущие открытые списки Web3-дрейнеров и крипто-фишинга).
    Обновление идёт строго в фоне без блокировки сканирований и работает 100% оффлайн на кэше.
    """

    def __init__(self, data_dir: Path = DATA_DIR) -> None:
        self.data_dir = data_dir
        self.tranco_path = data_dir / "tranco_top10k.txt"
        self.openphish_path = data_dir / "openphish_urls.txt"
        self.urlhaus_path = data_dir / "urlhaus_urls.txt"
        self.threatfox_urls_path = data_dir / "threatfox_urls.txt"
        self.threatfox_domains_path = data_dir / "threatfox_domains.txt"
        self.scamsniffer_path = data_dir / "scamsniffer_domains.txt"
        self.metamask_path = data_dir / "metamask_phishing_domains.txt"
        self.meta_path = data_dir / "feeds_meta.json"

        self._lock = threading.Lock()
        self._refresh_in_progress = False
        self._last_attempt_ts: float = 0.0
        self._last_urlhaus_request_ts: float = 0.0
        self._last_threatfox_request_ts: float = 0.0
        self._current_feed: str = ""
        self._step_index: int = 0
        self._steps_total: int = 0
        self._bytes_downloaded: int = 0
        self._bytes_total: int = 0
        self._last_errors: dict[str, str] = {}

        self._tranco_domains: frozenset[str] = frozenset()
        self._tranco_soft_domains: frozenset[str] = frozenset()
        self._openphish_urls: frozenset[str] = frozenset()
        self._urlhaus_urls: frozenset[str] = frozenset()
        self._threatfox_urls: frozenset[str] = frozenset()
        self._threatfox_domains: frozenset[str] = frozenset()
        self._scamsniffer_domains: frozenset[str] = frozenset()
        self._metamask_domains: frozenset[str] = frozenset()
        self._meta: dict[str, float] = {
            "tranco_updated_at": 0.0,
            "openphish_updated_at": 0.0,
            "urlhaus_updated_at": 0.0,
            "threatfox_updated_at": 0.0,
            "scamsniffer_updated_at": 0.0,
            "metamask_updated_at": 0.0,
        }
        self.load_from_disk()

    def load_from_disk(self) -> None:
        tranco_trusted_set: set[str] = set()
        tranco_soft_set: set[str] = set()
        openphish_set: set[str] = set()
        urlhaus_set: set[str] = set()
        threatfox_urls_set: set[str] = set()
        threatfox_domains_set: set[str] = set()
        scamsniffer_set: set[str] = set()
        metamask_set: set[str] = set()
        meta: dict[str, float] = {
            "tranco_updated_at": 0.0,
            "openphish_updated_at": 0.0,
            "urlhaus_updated_at": 0.0,
            "threatfox_updated_at": 0.0,
            "scamsniffer_updated_at": 0.0,
            "metamask_updated_at": 0.0,
        }

        if self.meta_path.is_file():
            try:
                raw_meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
                if isinstance(raw_meta, dict):
                    for k in meta:
                        if k in raw_meta:
                            meta[k] = float(raw_meta[k])
            except Exception:
                pass

        if self.tranco_path.is_file():
            try:
                for line in self.tranco_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    d = line.strip().lower()
                    if d and not _is_excluded_ugc_domain(d):
                        if d not in tranco_soft_set:
                            tranco_soft_set.add(d)
                            if len(tranco_trusted_set) < TRANCO_TRUSTED_LIMIT:
                                tranco_trusted_set.add(d)
            except Exception:
                pass

        tranco_frozen = frozenset(tranco_trusted_set)

        for path_obj, dst_set in (
            (self.openphish_path, openphish_set),
            (self.urlhaus_path, urlhaus_set),
            (self.threatfox_urls_path, threatfox_urls_set),
        ):
            if path_obj.is_file():
                try:
                    for line in path_obj.read_text(encoding="utf-8", errors="ignore").splitlines():
                        u = line.strip()
                        if u and not _is_poisoned_url_ioc(u, tranco_frozen):
                            dst_set.add(u)
                except Exception:
                    pass

        for path_obj, dst_set in (
            (self.threatfox_domains_path, threatfox_domains_set),
            (self.scamsniffer_path, scamsniffer_set),
            (self.metamask_path, metamask_set),
        ):
            if path_obj.is_file():
                try:
                    for line in path_obj.read_text(encoding="utf-8", errors="ignore").splitlines():
                        d = _normalize_domain_ioc(line)
                        if d and not _is_poisoned_or_excluded_domain(d, tranco_frozen):
                            dst_set.add(d)
                except Exception:
                    pass

        with self._lock:
            self._tranco_domains = tranco_frozen
            self._tranco_soft_domains = frozenset(tranco_soft_set)
            self._openphish_urls = frozenset(openphish_set)
            self._urlhaus_urls = frozenset(urlhaus_set)
            self._threatfox_urls = frozenset(threatfox_urls_set)
            self._threatfox_domains = frozenset(threatfox_domains_set)
            self._scamsniffer_domains = frozenset(scamsniffer_set)
            self._metamask_domains = frozenset(metamask_set)
            self._meta = meta

    def set_in_memory_feeds(
        self,
        tranco_domains: Optional[set[str] | frozenset[str]] = None,
        openphish_urls: Optional[set[str] | frozenset[str]] = None,
        urlhaus_urls: Optional[set[str] | frozenset[str]] = None,
        metamask_domains: Optional[set[str] | frozenset[str]] = None,
        tranco_soft_domains: Optional[set[str] | frozenset[str]] = None,
        scamsniffer_domains: Optional[set[str] | frozenset[str]] = None,
        threatfox_urls: Optional[set[str] | frozenset[str]] = None,
        threatfox_domains: Optional[set[str] | frozenset[str]] = None,
    ) -> None:
        with self._lock:
            if tranco_domains is not None:
                cleaned = frozenset(
                    d.strip().lower() for d in tranco_domains if d and not _is_excluded_ugc_domain(d)
                )
                self._tranco_domains = cleaned
                if tranco_soft_domains is None:
                    self._tranco_soft_domains = cleaned
            if tranco_soft_domains is not None:
                self._tranco_soft_domains = frozenset(
                    d.strip().lower() for d in tranco_soft_domains if d and not _is_excluded_ugc_domain(d)
                ) | self._tranco_domains

            active_tranco = self._tranco_domains

            if openphish_urls is not None:
                self._openphish_urls = frozenset(
                    canon
                    for u in openphish_urls
                    if u and not _is_poisoned_url_ioc(canon := canonicalize_url(u), active_tranco)
                )
            if urlhaus_urls is not None:
                self._urlhaus_urls = frozenset(
                    canon
                    for u in urlhaus_urls
                    if u and not _is_poisoned_url_ioc(canon := canonicalize_url(u), active_tranco)
                )
            if threatfox_urls is not None:
                self._threatfox_urls = frozenset(
                    canon
                    for u in threatfox_urls
                    if u and not _is_poisoned_url_ioc(canon := canonicalize_url(u), active_tranco)
                )
            if threatfox_domains is not None:
                self._threatfox_domains = frozenset(
                    dom
                    for d in threatfox_domains
                    if (dom := _normalize_domain_ioc(d)) and not _is_poisoned_or_excluded_domain(dom, active_tranco)
                )
            if scamsniffer_domains is not None:
                self._scamsniffer_domains = frozenset(
                    dom
                    for d in scamsniffer_domains
                    if (dom := _normalize_domain_ioc(d)) and not _is_poisoned_or_excluded_domain(dom, active_tranco)
                )
            if metamask_domains is not None:
                self._metamask_domains = frozenset(
                    dom
                    for d in metamask_domains
                    if (dom := _normalize_domain_ioc(d)) and not _is_poisoned_or_excluded_domain(dom, active_tranco)
                )

    @staticmethod
    def _match_domain_suffixes(
        hostnames: list[str],
        domain_set: frozenset[str],
        tranco: frozenset[str],
    ) -> Optional[str]:
        if not domain_set:
            return None
        seen_cand: set[str] = set()
        for raw_host in hostnames:
            for cand in _iter_domain_suffixes(raw_host):
                if cand in seen_cand:
                    continue
                seen_cand.add(cand)
                if cand in domain_set and not _is_poisoned_or_excluded_domain(cand, tranco):
                    return cand
        return None

    def check_web3_phishing_domain(
        self,
        hostname: str,
        registrable_domain: str = "",
        extra_hosts: Optional[list[str]] = None,
    ) -> Optional[str]:
        """Проверка хоста и всех родительских суффиксов поддоменов по базе MetaMask eth-phishing-detect."""
        candidates = [*(extra_hosts or []), hostname, registrable_domain]
        with self._lock:
            mm = self._metamask_domains
            tranco = self._tranco_domains
        return self._match_domain_suffixes(candidates, mm, tranco)

    def check_scamsniffer_domain(
        self,
        hostname: str,
        registrable_domain: str = "",
        extra_hosts: Optional[list[str]] = None,
    ) -> Optional[str]:
        """Проверка хоста и всех родительских суффиксов поддоменов по открытой базе Web3-дрейнеров ScamSniffer."""
        candidates = [*(extra_hosts or []), hostname, registrable_domain]
        with self._lock:
            ss = self._scamsniffer_domains
            tranco = self._tranco_domains
        return self._match_domain_suffixes(candidates, ss, tranco)

    def check_threatfox_ioc(
        self,
        urls: list[str],
        extra_hosts: Optional[list[str]] = None,
    ) -> Optional[str]:
        """
        Проверяет все URL и хосты цепочки редиректов (включая вложенные поддомены 3–4 уровня)
        по локальной базе индикаторов компрометации abuse.ch ThreatFox.
        """
        with self._lock:
            tf_urls = self._threatfox_urls
            tf_domains = self._threatfox_domains
            tranco = self._tranco_domains

        if not tf_urls and not tf_domains:
            return None

        hosts_from_urls: list[str] = []
        for raw_u in urls:
            if not raw_u or not raw_u.lower().startswith(("http://", "https://")):
                continue
            if tf_urls:
                canon = canonicalize_url(raw_u)
                if canon in tf_urls and not _is_poisoned_url_ioc(canon, tranco):
                    return raw_u
            h_cand = (urllib.parse.urlsplit(raw_u).hostname or "").strip().lower().rstrip(".")
            if h_cand:
                hosts_from_urls.append(h_cand)

        if tf_domains:
            all_hosts = [*hosts_from_urls, *(extra_hosts or [])]
            dom_hit = self._match_domain_suffixes(all_hosts, tf_domains, tranco)
            if dom_hit:
                return dom_hit

        return None

    def is_tranco_reputable_host(self, hostname: str, registrable_domain: str) -> bool:
        """
        Возвращает True только для apex / www / m хостов из Tranco Top-10k,
        строго исключая все платформы пользовательского контента (UGC / PaaS / сокращатели)
        и произвольные сторонние поддомены.
        """
        h = (hostname or "").strip().lower().rstrip(".")
        reg = (registrable_domain or "").strip().lower().rstrip(".")
        if not h or not reg:
            return False
        if _is_excluded_ugc_domain(h) or _is_excluded_ugc_domain(reg):
            return False
        if h not in {reg, f"www.{reg}", f"m.{reg}"}:
            return False
        with self._lock:
            return reg in self._tranco_domains

    def is_tranco_top10k_domain(self, hostname: str, registrable_domain: str) -> bool:
        """
        Возвращает True, если eTLD+1 домена входит в Tranco Top-10k (включая поддомены, например s.alicdn.com),
        строго исключая все UGC / PaaS / сокращатели. Используется для технических ресурсов (CDN/proxy iframe),
        НЕ для полного отключения проверок страницы.
        """
        h = (hostname or "").strip().lower().rstrip(".")
        reg = (registrable_domain or "").strip().lower().rstrip(".")
        if not h or not reg:
            return False
        if _is_excluded_ugc_domain(h) or _is_excluded_ugc_domain(reg):
            return False
        with self._lock:
            return reg in self._tranco_domains

    def is_tranco_soft_reputable_domain(self, hostname: str, registrable_domain: str) -> bool:
        """
        Мягкий репутационный буфер (Tranco Top-100k): НЕ отключает проверки атак,
        но служит фактором репутации для подавления шумных косвенных эвристик.
        Строго исключает все UGC / PaaS / сокращатели.
        """
        h = (hostname or "").strip().lower().rstrip(".")
        reg = (registrable_domain or "").strip().lower().rstrip(".")
        if not h or not reg:
            return False
        if _is_excluded_ugc_domain(h) or _is_excluded_ugc_domain(reg):
            return False
        with self._lock:
            return reg in self._tranco_soft_domains

    def get_loaded_counts(self) -> dict[str, int]:
        """Возвращает количество записей в каждой загруженной локальной базе угроз."""
        with self._lock:
            return {
                "tranco": len(self._tranco_soft_domains) or len(self._tranco_domains),
                "openphish": len(self._openphish_urls),
                "urlhaus": len(self._urlhaus_urls),
                "threatfox": len(self._threatfox_urls) + len(self._threatfox_domains),
                "scamsniffer": len(self._scamsniffer_domains),
                "metamask": len(self._metamask_domains),
            }

    def check_threat_feeds_all(self, urls: list[str]) -> dict[str, Optional[str]]:
        """O(1) независимая локальная проверка URL по OpenPhish и URLhaus с динамическим анти-отравлением."""
        with self._lock:
            op = self._openphish_urls
            uh = self._urlhaus_urls
            tranco = self._tranco_domains
        hits: dict[str, Optional[str]] = {"openphish": None, "urlhaus": None}
        if not op and not uh:
            return hits

        for raw_u in urls:
            if not raw_u or not raw_u.lower().startswith(("http://", "https://")):
                continue
            canon = canonicalize_url(raw_u)
            if _is_poisoned_url_ioc(canon, tranco):
                continue
            if hits["openphish"] is None and canon in op:
                hits["openphish"] = raw_u
            if hits["urlhaus"] is None and canon in uh:
                hits["urlhaus"] = raw_u
            if hits["openphish"] is not None and hits["urlhaus"] is not None:
                break
        return hits

    def check_threat_feeds(self, urls: list[str]) -> Optional[tuple[str, str]]:
        """O(1) локальная проверка URL по автообновляемым базам OpenPhish и URLhaus."""
        hits = self.check_threat_feeds_all(urls)
        if hits["openphish"] is not None:
            return "openphish", hits["openphish"]
        if hits["urlhaus"] is not None:
            return "urlhaus", hits["urlhaus"]
        return None

    def _needs_refresh_locked(self, now: float) -> tuple[bool, bool, bool, bool, bool, bool]:
        need_tranco = (
            (now - self._meta.get("tranco_updated_at", 0.0)) >= TRANCO_TTL_SECONDS
            or not self._tranco_domains
            or len(self._tranco_soft_domains) <= TRANCO_TRUSTED_LIMIT
        )
        need_openphish = (now - self._meta.get("openphish_updated_at", 0.0)) >= OPENPHISH_TTL_SECONDS
        # abuse.ch использует единый бесплатный Auth-Key (urlhaus_auth_key) для URLhaus и ThreatFox;
        # без ключа эти фиды не опрашиваются и не создают фоновых ретраев.
        has_abusech_key = bool(api_secrets.get_key("urlhaus_auth_key"))
        need_urlhaus = has_abusech_key and ((now - self._meta.get("urlhaus_updated_at", 0.0)) >= URLHAUS_TTL_SECONDS)
        need_threatfox = has_abusech_key and (
            (now - self._meta.get("threatfox_updated_at", 0.0)) >= THREATFOX_TTL_SECONDS
        )
        need_scamsniffer = (
            (now - self._meta.get("scamsniffer_updated_at", 0.0)) >= SCAMSNIFFER_TTL_SECONDS
            or not self._scamsniffer_domains
        )
        need_metamask = (
            (now - self._meta.get("metamask_updated_at", 0.0)) >= METAMASK_TTL_SECONDS or not self._metamask_domains
        )
        return need_tranco, need_openphish, need_urlhaus, need_threatfox, need_scamsniffer, need_metamask

    def _set_progress(self, feed_name: str, step: int, total_steps: int, downloaded: int, total_bytes: int) -> None:
        with self._lock:
            self._current_feed = feed_name
            self._step_index = step
            self._steps_total = total_steps
            self._bytes_downloaded = downloaded
            self._bytes_total = total_bytes

    def refresh_stale_feeds_sync(self, force: bool = False) -> dict[str, int]:
        now = time.time()
        with self._lock:
            has_abusech_key = bool(api_secrets.get_key("urlhaus_auth_key"))
            urlhaus_cooldown_ok = (now - self._last_urlhaus_request_ts) >= URLHAUS_MIN_POLL_SECONDS
            threatfox_cooldown_ok = (now - self._last_threatfox_request_ts) >= THREATFOX_MIN_POLL_SECONDS
            if force:
                need_tranco = need_openphish = need_scamsniffer = need_metamask = True
                # Строго соблюдаем правило abuse.ch Fair Use: не чаще 1 запроса в 5 минут даже при ручном force
                need_urlhaus = has_abusech_key and urlhaus_cooldown_ok
                need_threatfox = has_abusech_key and threatfox_cooldown_ok
            else:
                (
                    need_tranco,
                    need_openphish,
                    need_urlhaus,
                    need_threatfox,
                    need_scamsniffer,
                    need_metamask,
                ) = self._needs_refresh_locked(now)
                need_urlhaus = need_urlhaus and urlhaus_cooldown_ok
                need_threatfox = need_threatfox and threatfox_cooldown_ok

        # "tranco" всегда идёт ПЕРВЫМ шагом, чтобы все последующие фиды фильтровались актуальным списком доверия
        plan = [
            name
            for name, needed in (
                ("tranco", need_tranco),
                ("scamsniffer", need_scamsniffer),
                ("threatfox", need_threatfox),
                ("openphish", need_openphish),
                ("urlhaus", need_urlhaus),
                ("metamask", need_metamask),
            )
            if needed
        ]
        total_steps = len(plan)
        updated_counts: dict[str, int] = {}
        new_meta = dict(self._meta)
        meta_changed = False

        for step_idx, feed_name in enumerate(plan, start=1):
            self._set_progress(feed_name, step_idx, total_steps, 0, 0)

            def _cb(dl: int, tot: int, _name=feed_name, _idx=step_idx) -> None:
                self._set_progress(_name, _idx, total_steps, dl, tot)

            try:
                with self._lock:
                    active_tranco = self._tranco_domains

                if feed_name == "tranco":
                    raw_zip = _download_feed_bytes(TRANCO_URL, MAX_TRANCO_ZIP_BYTES, timeout=12.0, progress_cb=_cb)
                    domains = parse_tranco_zip_bytes(raw_zip, limit=TRANCO_MAX_DOMAINS)
                    if len(domains) >= MIN_TRANCO_DOMAINS:
                        _write_text_atomic_0600(self.tranco_path, "\n".join(domains) + "\n")
                        with self._lock:
                            self._tranco_domains = frozenset(domains[:TRANCO_TRUSTED_LIMIT])
                            self._tranco_soft_domains = frozenset(domains)
                            self._last_errors.pop("tranco", None)
                        new_meta["tranco_updated_at"] = now
                        meta_changed = True
                        updated_counts["tranco"] = len(domains)
                    else:
                        with self._lock:
                            self._last_errors["tranco"] = "Слишком мало записей в ответе"
                elif feed_name == "scamsniffer":
                    raw_txt = _download_feed_bytes(
                        SCAMSNIFFER_DOMAINS_URL, MAX_SCAMSNIFFER_JSON_BYTES, timeout=12.0, progress_cb=_cb
                    ).decode("utf-8", errors="ignore")
                    ss_domains = parse_scamsniffer_domains_json(
                        raw_txt,
                        limit=SCAMSNIFFER_MAX_DOMAINS,
                        tranco_domains=active_tranco,
                    )
                    if len(ss_domains) >= MIN_SCAMSNIFFER_DOMAINS:
                        _write_text_atomic_0600(self.scamsniffer_path, "\n".join(ss_domains) + "\n")
                        with self._lock:
                            self._scamsniffer_domains = frozenset(ss_domains)
                            self._last_errors.pop("scamsniffer", None)
                        new_meta["scamsniffer_updated_at"] = now
                        meta_changed = True
                        updated_counts["scamsniffer"] = len(ss_domains)
                    else:
                        with self._lock:
                            self._last_errors["scamsniffer"] = "Слишком мало записей в ответе"
                elif feed_name == "threatfox":
                    tf_key = api_secrets.get_key("urlhaus_auth_key")
                    with self._lock:
                        self._last_threatfox_request_ts = now
                    post_body = json.dumps({"query": "get_iocs", "days": 7}).encode("utf-8")
                    raw_bytes = _download_feed_bytes(
                        THREATFOX_API_URL,
                        MAX_THREATFOX_BYTES,
                        timeout=20.0,
                        progress_cb=_cb,
                        extra_headers={
                            "Auth-Key": tf_key,
                            "Content-Type": "application/json",
                        },
                        method="POST",
                        post_body=post_body,
                        max_uncompressed_bytes=MAX_THREATFOX_UNZIP_BYTES,
                        allow_partial_gzip=True,
                    )
                    tf_urls, tf_domains = parse_threatfox_iocs_payload(
                        raw_bytes,
                        url_limit=THREAT_FEED_MAX_URLS,
                        domain_limit=THREATFOX_MAX_DOMAINS,
                        tranco_domains=active_tranco,
                    )
                    total_tf = len(tf_urls) + len(tf_domains)
                    if total_tf >= MIN_THREATFOX_IOCS:
                        _write_text_atomic_0600(
                            self.threatfox_urls_path,
                            ("\n".join(tf_urls) + "\n") if tf_urls else "",
                        )
                        _write_text_atomic_0600(
                            self.threatfox_domains_path,
                            ("\n".join(tf_domains) + "\n") if tf_domains else "",
                        )
                        with self._lock:
                            self._threatfox_urls = frozenset(tf_urls)
                            self._threatfox_domains = frozenset(tf_domains)
                            self._last_errors.pop("threatfox", None)
                        new_meta["threatfox_updated_at"] = now
                        meta_changed = True
                        updated_counts["threatfox"] = total_tf
                    else:
                        with self._lock:
                            self._last_errors["threatfox"] = "Пустой ответ от ThreatFox"
                elif feed_name == "openphish":
                    raw_txt = _download_feed_bytes(
                        OPENPHISH_URL, MAX_TEXT_FEED_BYTES, timeout=8.0, progress_cb=_cb
                    ).decode("utf-8", errors="ignore")
                    urls = parse_threat_url_feed_text(
                        raw_txt,
                        limit=THREAT_FEED_MAX_URLS,
                        tranco_domains=active_tranco,
                    )
                    if len(urls) >= MIN_THREAT_URLS:
                        _write_text_atomic_0600(self.openphish_path, "\n".join(urls) + "\n")
                        with self._lock:
                            self._openphish_urls = frozenset(urls)
                            self._last_errors.pop("openphish", None)
                        new_meta["openphish_updated_at"] = now
                        meta_changed = True
                        updated_counts["openphish"] = len(urls)
                    else:
                        with self._lock:
                            self._last_errors["openphish"] = "Пустой ответ"
                elif feed_name == "urlhaus":
                    uh_key = api_secrets.get_key("urlhaus_auth_key")
                    with self._lock:
                        self._last_urlhaus_request_ts = now
                    # Официальный документированный экспорт URLhaus v2 (recent.csv)
                    uh_url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{urllib.parse.quote(uh_key)}/recent.csv"
                    raw_txt = _download_feed_bytes(
                        uh_url,
                        MAX_TEXT_FEED_BYTES,
                        timeout=10.0,
                        progress_cb=_cb,
                        extra_headers={"Auth-Key": uh_key},
                        allow_urlhaus_api=True,
                    ).decode("utf-8", errors="ignore")
                    urls = parse_urlhaus_csv_text(
                        raw_txt,
                        limit=THREAT_FEED_MAX_URLS,
                        tranco_domains=active_tranco,
                    )
                    if len(urls) >= MIN_THREAT_URLS:
                        _write_text_atomic_0600(self.urlhaus_path, "\n".join(urls) + "\n")
                        with self._lock:
                            self._urlhaus_urls = frozenset(urls)
                            self._last_errors.pop("urlhaus", None)
                        new_meta["urlhaus_updated_at"] = now
                        meta_changed = True
                        updated_counts["urlhaus"] = len(urls)
                    else:
                        with self._lock:
                            self._last_errors["urlhaus"] = "Пустой ответ от URLhaus"
                elif feed_name == "metamask":
                    raw_txt = _download_feed_bytes(
                        METAMASK_PHISHING_URL, MAX_METAMASK_JSON_BYTES, timeout=10.0, progress_cb=_cb
                    ).decode("utf-8", errors="ignore")
                    mm_domains = parse_metamask_phishing_json(
                        raw_txt,
                        limit=METAMASK_MAX_DOMAINS,
                        tranco_domains=active_tranco,
                    )
                    if len(mm_domains) >= MIN_METAMASK_DOMAINS:
                        _write_text_atomic_0600(self.metamask_path, "\n".join(mm_domains) + "\n")
                        with self._lock:
                            self._metamask_domains = frozenset(mm_domains)
                            self._last_errors.pop("metamask", None)
                        new_meta["metamask_updated_at"] = now
                        meta_changed = True
                        updated_counts["metamask"] = len(mm_domains)
                    else:
                        with self._lock:
                            self._last_errors["metamask"] = "Слишком мало записей в ответе"
            except Exception as exc:
                safe_err = str(exc)
                uh_k = api_secrets.get_key("urlhaus_auth_key")
                if uh_k:
                    safe_err = safe_err.replace(uh_k, "***")
                with self._lock:
                    self._last_errors[feed_name] = safe_err[:100]

        self._set_progress("", 0, 0, 0, 0)

        if meta_changed:
            with self._lock:
                self._meta = new_meta
            try:
                _write_text_atomic_0600(self.meta_path, json.dumps(new_meta, indent=2) + "\n")
            except Exception:
                pass

        return updated_counts

    def maybe_schedule_background_refresh(self, force: bool = False) -> bool:
        """Неблокирующе запускает фоновое обновление устаревших баз, если пришло время."""
        if not force and os.environ.get("URL_CHECKER_DISABLE_AUTO_FEEDS") == "1":
            return False

        now = time.time()
        with self._lock:
            if self._refresh_in_progress:
                return False
            if not force:
                if (now - self._last_attempt_ts) < RETRY_BACKOFF_SECONDS:
                    return False
                if not any(self._needs_refresh_locked(now)):
                    return False
            self._refresh_in_progress = True
            self._last_attempt_ts = now

        def _worker() -> None:
            try:
                self.refresh_stale_feeds_sync(force=force)
            finally:
                with self._lock:
                    self._refresh_in_progress = False
                    self._current_feed = ""
                    self._bytes_downloaded = 0
                    self._bytes_total = 0

        t = threading.Thread(target=_worker, name="urlchecker-intel-feeds", daemon=True)
        t.start()
        return True

    def export_dnr_blocklist(self, max_domains: int = 3000) -> list[str]:
        """
        Экспортирует сбалансированный (round-robin) список подтверждённых вредоносных доменов
        из всех 5 фидов (OpenPhish, URLhaus, ThreatFox, ScamSniffer, MetaMask) для мгновенной
        предблокировки в Chrome declarativeNetRequest. Исключает UGC, Tranco и бренды из brands.json.
        """
        if max_domains <= 0:
            return []

        with self._lock:
            op = self._openphish_urls
            uh = self._urlhaus_urls
            tf_u = self._threatfox_urls
            tf_d = self._threatfox_domains
            ss = self._scamsniffer_domains
            mm = self._metamask_domains
            tranco = self._tranco_domains

        out: list[str] = []
        seen: set[str] = set()

        def _accept_host(raw_host: str) -> Optional[str]:
            h = _normalize_domain_ioc(raw_host)
            if not h or h in seen or not _is_valid_dnr_domain(h):
                return None
            if _is_poisoned_or_excluded_domain(h, tranco):
                return None
            return h

        feed_streams: list[Iterator[str]] = [
            (urllib.parse.urlsplit(u).hostname or "" for u in sorted(op)),
            (urllib.parse.urlsplit(u).hostname or "" for u in sorted(uh)),
            itertools.chain(
                (urllib.parse.urlsplit(u).hostname or "" for u in sorted(tf_u)),
                iter(sorted(tf_d)),
            ),
            iter(sorted(ss)),
            iter(sorted(mm)),
        ]

        active_streams = list(feed_streams)
        while active_streams and len(out) < max_domains:
            next_round: list[Iterator[str]] = []
            for stream in active_streams:
                added_from_this_feed = False
                for raw_cand in stream:
                    valid_dom = _accept_host(raw_cand)
                    if valid_dom is not None:
                        seen.add(valid_dom)
                        out.append(valid_dom)
                        added_from_this_feed = True
                        break
                if added_from_this_feed:
                    if len(out) >= max_domains:
                        return out
                    next_round.append(stream)
            active_streams = next_round

        return out

    def status(self) -> dict[str, object]:
        now = time.time()
        with self._lock:
            stale_feeds: list[str] = []
            t_ts = self._meta.get("tranco_updated_at", 0.0)
            o_ts = self._meta.get("openphish_updated_at", 0.0)
            u_ts = self._meta.get("urlhaus_updated_at", 0.0)
            tf_ts = self._meta.get("threatfox_updated_at", 0.0)
            s_ts = self._meta.get("scamsniffer_updated_at", 0.0)
            m_ts = self._meta.get("metamask_updated_at", 0.0)
            has_abusech_key = bool(api_secrets.get_key("urlhaus_auth_key"))

            if t_ts == 0 or (now - t_ts) > 14 * 86400:
                stale_feeds.append("tranco")
            if o_ts == 0 or (now - o_ts) > 24 * 3600:
                stale_feeds.append("openphish")
            if has_abusech_key and (u_ts == 0 or (now - u_ts) > 24 * 3600):
                stale_feeds.append("urlhaus")
            if has_abusech_key and (tf_ts == 0 or (now - tf_ts) > 24 * 3600):
                stale_feeds.append("threatfox")
            if s_ts == 0 or (now - s_ts) > 24 * 3600:
                stale_feeds.append("scamsniffer")
            if m_ts == 0 or (now - m_ts) > 24 * 3600:
                stale_feeds.append("metamask")

            return {
                "tranco_count": len(self._tranco_soft_domains) or len(self._tranco_domains),
                "tranco_trusted_count": len(self._tranco_domains),
                "openphish_count": len(self._openphish_urls),
                "urlhaus_count": len(self._urlhaus_urls),
                "threatfox_count": len(self._threatfox_urls) + len(self._threatfox_domains),
                "threatfox_urls_count": len(self._threatfox_urls),
                "threatfox_domains_count": len(self._threatfox_domains),
                "scamsniffer_count": len(self._scamsniffer_domains),
                "metamask_count": len(self._metamask_domains),
                "tranco_updated_at": int(t_ts),
                "openphish_updated_at": int(o_ts),
                "urlhaus_updated_at": int(u_ts),
                "threatfox_updated_at": int(tf_ts),
                "scamsniffer_updated_at": int(s_ts),
                "metamask_updated_at": int(m_ts),
                "stale_feeds": stale_feeds,
                "is_stale": bool(stale_feeds),
                "refresh_in_progress": self._refresh_in_progress,
                "progress": {
                    "feed": self._current_feed,
                    "step": self._step_index,
                    "steps_total": self._steps_total,
                    "bytes_downloaded": self._bytes_downloaded,
                    "bytes_total": self._bytes_total,
                },
                "last_errors": dict(self._last_errors),
                "data_dir": str(self.data_dir),
                "auto_refresh_enabled": os.environ.get("URL_CHECKER_DISABLE_AUTO_FEEDS") != "1",
            }


intel_feeds = IntelFeedsManager()
