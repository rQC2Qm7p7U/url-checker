from __future__ import annotations

import csv
import io
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional

from backend.fetcher import SSRFBlockedError, validate_and_resolve_url
from backend.secrets_store import api_secrets
from backend.storage import DATA_DIR, canonicalize_url, ensure_private_data_dir
from backend.version import APP_VERSION

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
METAMASK_PHISHING_URL = "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json"

ALLOWED_FEED_URLS = {
    TRANCO_URL,
    OPENPHISH_URL,
    URLHAUS_URL,
    METAMASK_PHISHING_URL,
}

TRANCO_TRUSTED_LIMIT = 10_000
TRANCO_MAX_DOMAINS = 100_000
THREAT_FEED_MAX_URLS = 50_000
METAMASK_MAX_DOMAINS = 150_000
MIN_TRANCO_DOMAINS = 500
MIN_THREAT_URLS = 5
MIN_METAMASK_DOMAINS = 100
MAX_TRANCO_ZIP_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_TEXT_FEED_BYTES = 5 * 1024 * 1024    # 5 MB
MAX_METAMASK_JSON_BYTES = 10 * 1024 * 1024  # 10 MB

TRANCO_TTL_SECONDS = 7 * 86400           # 7 дней
OPENPHISH_TTL_SECONDS = 12 * 3600        # 12 часов
URLHAUS_TTL_SECONDS = 6 * 3600           # 6 часов (автообновление)
URLHAUS_MIN_POLL_SECONDS = 5 * 60        # Правило abuse.ch Fair Use: не чаще 1 раза в 5 минут!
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


class _FeedSSRFRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed, _ip = validate_and_resolve_url(newurl)
        if parsed.scheme.lower() != "https":
            raise SSRFBlockedError("Фиды репутации допускают только HTTPS-редиректы.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_FEED_OPENER = urllib.request.build_opener(_FeedSSRFRedirectHandler())


def _write_text_atomic_0600(target_path: Path, content: str) -> None:
    ensure_private_data_dir(target_path.parent)
    tmp_path = target_path.parent / f".{target_path.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(content)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(str(tmp_path), str(target_path))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _is_excluded_ugc_domain(domain: str) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return True
    return any(d == ex or d.endswith("." + ex) for ex in EXCLUDED_UGC_AND_SHORTENERS)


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


def parse_threat_url_feed_text(raw_text: str, limit: int = THREAT_FEED_MAX_URLS) -> list[str]:
    """Парсит текстовый фид угроз (OpenPhish / URLhaus) и нормализует URL."""
    urls: list[str] = []
    seen: set[str] = set()
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.lower().startswith(("http://", "https://")):
            continue
        canon = canonicalize_url(line)
        if canon not in seen:
            seen.add(canon)
            urls.append(canon)
            if len(urls) >= limit:
                break
    return urls


def parse_urlhaus_csv_text(raw_text: str, limit: int = THREAT_FEED_MAX_URLS) -> list[str]:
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
        if canon in seen:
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


def parse_metamask_phishing_json(raw_text: str, limit: int = METAMASK_MAX_DOMAINS) -> list[str]:
    """Парсит официальный конфиг MetaMask eth-phishing-detect (src/config.json -> blacklist)."""
    data = json.loads(raw_text)
    raw_list = data.get("blacklist", []) if isinstance(data, dict) else []
    domains: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        dom = str(item or "").strip().lower().rstrip(".")
        if not dom or "." not in dom or " " in dom:
            continue
        if dom not in seen:
            seen.add(dom)
            domains.append(dom)
            if len(domains) >= limit:
                break
    return domains


def _download_feed_bytes(
    url: str,
    max_bytes: int,
    timeout: float = 8.0,
    progress_cb=None,
    extra_headers: Optional[dict[str, str]] = None,
    allow_urlhaus_api: bool = False,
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
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers)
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
        return b"".join(chunks)


class IntelFeedsManager:
    """
    Самообновляемый локальный движок репутационных баз:
    - Tranco Top-10k (мягкое доверие для крупнейших сайтов мира с авто-исключением UGC);
    - OpenPhish (живые фишинговые URL);
    - URLhaus (живые URL распространения малвари).
    Обновление идёт строго в фоне без блокировки сканирований и работает 100% оффлайн на кэше.
    """

    def __init__(self, data_dir: Path = DATA_DIR) -> None:
        self.data_dir = data_dir
        self.tranco_path = data_dir / "tranco_top10k.txt"
        self.openphish_path = data_dir / "openphish_urls.txt"
        self.urlhaus_path = data_dir / "urlhaus_urls.txt"
        self.metamask_path = data_dir / "metamask_phishing_domains.txt"
        self.meta_path = data_dir / "feeds_meta.json"

        self._lock = threading.Lock()
        self._refresh_in_progress = False
        self._last_attempt_ts: float = 0.0
        self._last_urlhaus_request_ts: float = 0.0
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
        self._metamask_domains: frozenset[str] = frozenset()
        self._meta: dict[str, float] = {
            "tranco_updated_at": 0.0,
            "openphish_updated_at": 0.0,
            "urlhaus_updated_at": 0.0,
            "metamask_updated_at": 0.0,
        }
        self.load_from_disk()

    def load_from_disk(self) -> None:
        tranco_trusted_set: set[str] = set()
        tranco_soft_set: set[str] = set()
        openphish_set: set[str] = set()
        urlhaus_set: set[str] = set()
        metamask_set: set[str] = set()
        meta: dict[str, float] = {
            "tranco_updated_at": 0.0,
            "openphish_updated_at": 0.0,
            "urlhaus_updated_at": 0.0,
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

        if self.openphish_path.is_file():
            try:
                for line in self.openphish_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    u = line.strip()
                    if u:
                        openphish_set.add(u)
            except Exception:
                pass

        if self.urlhaus_path.is_file():
            try:
                for line in self.urlhaus_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    u = line.strip()
                    if u:
                        urlhaus_set.add(u)
            except Exception:
                pass

        if self.metamask_path.is_file():
            try:
                for line in self.metamask_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    d = line.strip().lower()
                    if d:
                        metamask_set.add(d)
            except Exception:
                pass

        with self._lock:
            self._tranco_domains = frozenset(tranco_trusted_set)
            self._tranco_soft_domains = frozenset(tranco_soft_set)
            self._openphish_urls = frozenset(openphish_set)
            self._urlhaus_urls = frozenset(urlhaus_set)
            self._metamask_domains = frozenset(metamask_set)
            self._meta = meta

    def set_in_memory_feeds(
        self,
        tranco_domains: Optional[set[str] | frozenset[str]] = None,
        openphish_urls: Optional[set[str] | frozenset[str]] = None,
        urlhaus_urls: Optional[set[str] | frozenset[str]] = None,
        metamask_domains: Optional[set[str] | frozenset[str]] = None,
        tranco_soft_domains: Optional[set[str] | frozenset[str]] = None,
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
            if openphish_urls is not None:
                self._openphish_urls = frozenset(canonicalize_url(u) for u in openphish_urls if u)
            if urlhaus_urls is not None:
                self._urlhaus_urls = frozenset(canonicalize_url(u) for u in urlhaus_urls if u)
            if metamask_domains is not None:
                self._metamask_domains = frozenset(d.strip().lower().rstrip(".") for d in metamask_domains if d)

    def check_web3_phishing_domain(self, hostname: str, registrable_domain: str) -> Optional[str]:
        """O(1) проверка домена по официальной базе крипто-фишинга MetaMask eth-phishing-detect."""
        h = (hostname or "").strip().lower().rstrip(".")
        reg = (registrable_domain or "").strip().lower().rstrip(".")
        if not h:
            return None
        with self._lock:
            mm = self._metamask_domains
        if not mm:
            return None
        if h in mm:
            return h
        if reg and reg in mm:
            return reg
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
                "metamask": len(self._metamask_domains),
            }

    def check_threat_feeds_all(self, urls: list[str]) -> dict[str, Optional[str]]:
        """O(1) независимая локальная проверка URL по OpenPhish и URLhaus."""
        with self._lock:
            op = self._openphish_urls
            uh = self._urlhaus_urls
        hits: dict[str, Optional[str]] = {"openphish": None, "urlhaus": None}
        if not op and not uh:
            return hits

        for raw_u in urls:
            if not raw_u or not raw_u.lower().startswith(("http://", "https://")):
                continue
            canon = canonicalize_url(raw_u)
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

    def _needs_refresh_locked(self, now: float) -> tuple[bool, bool, bool, bool]:
        need_tranco = (
            (now - self._meta.get("tranco_updated_at", 0.0)) >= TRANCO_TTL_SECONDS
            or not self._tranco_domains
            or len(self._tranco_soft_domains) <= TRANCO_TRUSTED_LIMIT
        )
        need_openphish = (now - self._meta.get("openphish_updated_at", 0.0)) >= OPENPHISH_TTL_SECONDS
        # abuse.ch закрыл анонимные загрузки URLhaus (410 Gone); обновляем его только при наличии ключа urlhaus_auth_key
        has_urlhaus_key = bool(api_secrets.get_key("urlhaus_auth_key"))
        need_urlhaus = has_urlhaus_key and ((now - self._meta.get("urlhaus_updated_at", 0.0)) >= URLHAUS_TTL_SECONDS)
        need_metamask = (now - self._meta.get("metamask_updated_at", 0.0)) >= METAMASK_TTL_SECONDS or not self._metamask_domains
        return need_tranco, need_openphish, need_urlhaus, need_metamask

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
            has_urlhaus_key = bool(api_secrets.get_key("urlhaus_auth_key"))
            urlhaus_cooldown_ok = (now - self._last_urlhaus_request_ts) >= URLHAUS_MIN_POLL_SECONDS
            if force:
                need_tranco = need_openphish = need_metamask = True
                # Строго соблюдаем правило abuse.ch Fair Use: не чаще 1 запроса в 5 минут даже при ручном force
                need_urlhaus = has_urlhaus_key and urlhaus_cooldown_ok
            else:
                need_tranco, need_openphish, need_urlhaus, need_metamask = self._needs_refresh_locked(now)
                need_urlhaus = need_urlhaus and urlhaus_cooldown_ok

        plan = [
            name
            for name, needed in (
                ("tranco", need_tranco),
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
                elif feed_name == "openphish":
                    raw_txt = _download_feed_bytes(
                        OPENPHISH_URL, MAX_TEXT_FEED_BYTES, timeout=8.0, progress_cb=_cb
                    ).decode("utf-8", errors="ignore")
                    urls = parse_threat_url_feed_text(raw_txt, limit=THREAT_FEED_MAX_URLS)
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
                    urls = parse_urlhaus_csv_text(raw_txt, limit=THREAT_FEED_MAX_URLS)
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
                    mm_domains = parse_metamask_phishing_json(raw_txt, limit=METAMASK_MAX_DOMAINS)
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
                need_t, need_o, need_u, need_m = self._needs_refresh_locked(now)
                if not (need_t or need_o or need_u or need_m):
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

    def export_dnr_blocklist(self, max_domains: int = 2000) -> list[str]:
        """
        Экспортирует список подтверждённых вредоносных доменов для МГНОВЕННОЙ (0 мс) предблокировки
        в Chrome declarativeNetRequest. Строго исключает UGC-платформы и Tranco-домены,
        чтобы не блокировать легитимные сервисы целиком.
        """
        with self._lock:
            op = self._openphish_urls
            uh = self._urlhaus_urls
            mm = self._metamask_domains
            tranco = self._tranco_domains

        out: list[str] = []
        seen: set[str] = set()

        def _try_add(raw_host: str) -> bool:
            h = (raw_host or "").strip().lower().rstrip(".")
            if not h or "." not in h or " " in h or h in seen:
                return False
            if _is_excluded_ugc_domain(h) or h in tranco:
                return False
            # Отсекаем поддомены доменов из Tranco (например, *.google.com)
            parts = h.split(".")
            if len(parts) >= 2 and ".".join(parts[-2:]) in tranco:
                return False
            seen.add(h)
            out.append(h)
            return len(out) >= max_domains

        for url_set in (op, uh):
            for u in url_set:
                host = urllib.parse.urlsplit(u).hostname or ""
                if _try_add(host):
                    return out

        for dom in mm:
            if _try_add(dom):
                return out

        return out

    def status(self) -> dict[str, object]:
        now = time.time()
        with self._lock:
            stale_feeds: list[str] = []
            t_ts = self._meta.get("tranco_updated_at", 0.0)
            o_ts = self._meta.get("openphish_updated_at", 0.0)
            u_ts = self._meta.get("urlhaus_updated_at", 0.0)
            m_ts = self._meta.get("metamask_updated_at", 0.0)

            if t_ts == 0 or (now - t_ts) > 14 * 86400:
                stale_feeds.append("tranco")
            if o_ts == 0 or (now - o_ts) > 24 * 3600:
                stale_feeds.append("openphish")
            if api_secrets.get_key("urlhaus_auth_key") and (u_ts == 0 or (now - u_ts) > 24 * 3600):
                stale_feeds.append("urlhaus")
            if m_ts == 0 or (now - m_ts) > 24 * 3600:
                stale_feeds.append("metamask")

            return {
                "tranco_count": len(self._tranco_soft_domains) or len(self._tranco_domains),
                "tranco_trusted_count": len(self._tranco_domains),
                "openphish_count": len(self._openphish_urls),
                "urlhaus_count": len(self._urlhaus_urls),
                "metamask_count": len(self._metamask_domains),
                "tranco_updated_at": int(t_ts),
                "openphish_updated_at": int(o_ts),
                "urlhaus_updated_at": int(u_ts),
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
