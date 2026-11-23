from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Optional

from backend.analyzers.url_analyzer import (
    DDNS_AND_CLOUD_BUCKET_HOSTS,
    MULTI_PART_PUBLIC_SUFFIXES,
    USER_CONTENT_AND_TUNNEL_HOSTS,
    get_public_suffix,
    get_registrable_domain,
)
from backend.common.atomic_io import atomic_write_json
from backend.storage import DATA_DIR

SCHEMA_VERSION = 1

MAX_ALLOWLIST_DOMAINS = 200
MAX_BLOCKLIST_DOMAINS = 500
MAX_CUSTOM_BRANDS = 50
MAX_DOMAINS_PER_BRAND = 10
MAX_IMPORT_BYTES = 256 * 1024  # 256 KB

BRAND_KEY_RE = re.compile(r"^[a-z0-9]{4,32}$")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_RAW_DOMAIN_CHARS = frozenset("*?/@#\\ \t\r\n")

# Популярные URL-сокращатели и UGC-платформы, которые нельзя закреплять как официальные домены бренда
URL_SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "bitly.com",
        "t.co",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "v.gd",
        "buff.ly",
        "cutt.ly",
        "rebrand.ly",
        "shorturl.at",
        "rb.gy",
        "clck.ru",
        "vk.cc",
        "s.id",
        "lnkd.in",
        "tiny.cc",
        "short.io",
        "bl.ink",
        "t.ly",
        "q.gs",
        "adf.ly",
    }
)

_UGC_AND_DDNS_HOSTS: tuple[str, ...] = (
    *USER_CONTENT_AND_TUNNEL_HOSTS,
    *DDNS_AND_CLOUD_BUCKET_HOSTS,
)


def _is_ugc_or_shortener_domain(host: str) -> bool:
    reg = get_registrable_domain(host)
    if host in URL_SHORTENER_DOMAINS or reg in URL_SHORTENER_DOMAINS:
        return True
    return any(
        host == ugc or host.endswith("." + ugc)
        for ugc in _UGC_AND_DDNS_HOSTS
    )


def normalize_rule_domain(raw_value: Any, *, for_brand: bool = False) -> str:
    """
    Нормализует и жёстко валидирует домен для Allowlist / Blocklist / Custom Brands:
    - допускает вставку полного http(s):// URL (извлекает hostname);
    - приводит к нижнему регистру и IDNA (punycode);
    - запрещает IP-адреса, localhost, wildcard/спецсимволы, голые TLD и Public Suffixes;
    - для custom_brands дополнительно запрещает UGC/туннели и сокращатели ссылок.
    """
    if not isinstance(raw_value, str):
        raise ValueError("Домен должен быть строкой.")
    raw = raw_value.strip()
    if not raw:
        raise ValueError("Пустой домен.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(f"Недопустимые управляющие символы в домене: '{raw}'.")

    candidate = raw
    lower_raw = raw.lower()
    if lower_raw.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(raw)
        if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
            raise ValueError(f"Символ '@' (userinfo) запрещён в правиле: '{raw}'.")
        if not parsed.hostname:
            raise ValueError(f"Не удалось извлечь домен из URL: '{raw}'.")
        candidate = parsed.hostname
        if any(ch in candidate for ch in ("*", "?", "/", "@", " ")):
            raise ValueError(f"Недопустимые символы в хосте: '{raw}'.")
    else:
        if "://" in raw or ":" in raw:
            raise ValueError(f"Неподдерживаемая схема или порт в домене: '{raw}'.")
        if any(ch in _FORBIDDEN_RAW_DOMAIN_CHARS for ch in raw):
            raise ValueError(f"Запрещённые символы (*, /, ?, @) в домене: '{raw}'.")

    host = candidate.strip().lower().strip(".")
    if not host:
        raise ValueError(f"Пустой домен: '{raw}'.")

    if host == "localhost" or host.endswith(".localhost"):
        raise ValueError(f"Локальный хост запрещён в правилах: '{raw}'.")

    # Проверка на IPv4/IPv6 до IDNA
    try:
        ipaddress.ip_address(host.strip("[]"))
        raise ValueError(f"IP-адреса запрещены в пользовательских правилах: '{raw}'.")
    except ValueError as exc:
        if "IP-адреса запрещены" in str(exc):
            raise

    # IDNA-кодировка для интернационализированных доменов
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().strip(".")
    except UnicodeError as exc:
        raise ValueError(f"Некорректный IDN-домен '{raw}': {exc}") from exc

    if not ascii_host or len(ascii_host) > 253 or "." not in ascii_host:
        raise ValueError(f"Некорректный домен (требуется минимум 2 уровня): '{raw}'.")

    labels = ascii_host.split(".")
    if any(not DOMAIN_LABEL_RE.match(label) for label in labels):
        raise ValueError(f"Некорректный синтаксис домена: '{raw}'.")

    # TLD не может состоять только из цифр (защита от нестандартных числовых IP)
    if labels[-1].isdigit():
        raise ValueError(f"Числовой TLD запрещён: '{raw}'.")

    # Запрет голых TLD и публичных суффиксов (com, ru, co.uk, github.io, vercel.app и т.д.)
    suffix = get_public_suffix(ascii_host)
    if (
        ascii_host == suffix
        or ascii_host in MULTI_PART_PUBLIC_SUFFIXES
        or ascii_host in USER_CONTENT_AND_TUNNEL_HOSTS
        or ascii_host in DDNS_AND_CLOUD_BUCKET_HOSTS
    ):
        raise ValueError(f"Запрещено добавлять публичный суффикс или общую платформу: '{ascii_host}'.")

    if for_brand and _is_ugc_or_shortener_domain(ascii_host):
        raise ValueError(
            f"Домен '{ascii_host}' относится к UGC/сокращателям и не может быть официальным доменом бренда."
        )

    return ascii_host


def normalize_brand_key(raw_key: Any) -> str:
    if not isinstance(raw_key, str):
        raise ValueError("Название бренда должно быть строкой.")
    key = raw_key.strip().lower()
    if not BRAND_KEY_RE.match(key):
        raise ValueError(
            f"Название бренда '{raw_key}' должно содержать от 4 до 32 латинских букв/цифр (a-z, 0-9)."
        )
    return key


def domain_matches_rule(hostname: str, rule_domain: str) -> bool:
    host = (hostname or "").strip().lower().strip(".")
    rule = (rule_domain or "").strip().lower().strip(".")
    if not host or not rule:
        return False
    return host == rule or host.endswith("." + rule)


def _compute_rules_fingerprint(
    allowlist_domains: list[str],
    blocklist_domains: list[str],
    custom_brands: dict[str, list[str]],
) -> str:
    if not allowlist_domains and not blocklist_domains and not custom_brands:
        return ""
    canonical = json.dumps(
        {
            "allowlist_domains": sorted(allowlist_domains),
            "blocklist_domains": sorted(blocklist_domains),
            "custom_brands": {k: sorted(v) for k, v in sorted(custom_brands.items())},
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def parse_import_bytes(raw_data: bytes | str) -> dict[str, Any]:
    """Проверяет лимит размера (<= 256 КБ) ДО json.loads и парсит JSON-объект."""
    raw_bytes = raw_data.encode("utf-8") if isinstance(raw_data, str) else raw_data
    if len(raw_bytes) > MAX_IMPORT_BYTES:
        raise ValueError(f"Размер файла импорта превышает лимит {MAX_IMPORT_BYTES // 1024} КБ.")
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Некорректный JSON-файл правил: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Корневой элемент JSON правил должен быть объектом.")
    return parsed


def _validate_and_normalize_rules(
    payload: dict[str, Any],
    *,
    strict: bool = True,
) -> tuple[list[str], list[str], dict[str, list[str]], list[str]]:
    """
    Валидирует и нормализует словарь правил.
    - При strict=True любая некорректная запись вызывает ValueError.
    - При strict=False некорректные отдельные записи собираются в skipped_invalid,
      но структурные ошибки и превышение лимитов всё равно вызывают ValueError.
    - Конфликт Allowlist <-> Blocklist всегда разрешается в пользу Blocklist (fail-closed).
    """
    if not isinstance(payload, dict):
        raise ValueError("Ожидался JSON-объект с пользовательскими правилами.")

    if "schema_version" in payload:
        sv = payload.get("schema_version")
        if sv != SCHEMA_VERSION:
            raise ValueError(f"Неподдерживаемая версия схемы правил: {sv!r} (ожидается {SCHEMA_VERSION}).")

    raw_allow = payload.get("allowlist_domains", [])
    raw_block = payload.get("blocklist_domains", [])
    raw_brands = payload.get("custom_brands", {})

    if not isinstance(raw_allow, list):
        raise ValueError("Поле 'allowlist_domains' должно быть списком.")
    if not isinstance(raw_block, list):
        raise ValueError("Поле 'blocklist_domains' должно быть списком.")
    if not isinstance(raw_brands, dict):
        raise ValueError("Поле 'custom_brands' должно быть объектом.")

    skipped_invalid: list[str] = []

    block_set: set[str] = set()
    for item in raw_block:
        try:
            block_set.add(normalize_rule_domain(item, for_brand=False))
        except ValueError as exc:
            if strict:
                raise
            skipped_invalid.append(f"blocklist:{item!r} ({exc})")

    allow_set: set[str] = set()
    for item in raw_allow:
        try:
            dom = normalize_rule_domain(item, for_brand=False)
            allow_set.add(dom)
        except ValueError as exc:
            if strict:
                raise
            skipped_invalid.append(f"allowlist:{item!r} ({exc})")

    # Fail-closed: Blocklist всегда имеет приоритет над Allowlist
    allow_set -= block_set

    if len(block_set) > MAX_BLOCKLIST_DOMAINS:
        raise ValueError(
            f"Превышен лимит чёрного списка ({len(block_set)} > {MAX_BLOCKLIST_DOMAINS})."
        )
    if len(allow_set) > MAX_ALLOWLIST_DOMAINS:
        raise ValueError(
            f"Превышен лимит списка доверия ({len(allow_set)} > {MAX_ALLOWLIST_DOMAINS})."
        )

    brands_norm: dict[str, set[str]] = {}
    for raw_key, raw_domains in raw_brands.items():
        try:
            brand_key = normalize_brand_key(raw_key)
        except ValueError as exc:
            if strict:
                raise
            skipped_invalid.append(f"brand:{raw_key!r} ({exc})")
            continue

        if not isinstance(raw_domains, list):
            if strict:
                raise ValueError(f"Домены бренда '{brand_key}' должны быть списком.")
            skipped_invalid.append(f"brand:{raw_key!r} (домены должны быть списком)")
            continue

        dom_set = brands_norm.setdefault(brand_key, set())
        for raw_dom in raw_domains:
            try:
                dom_set.add(normalize_rule_domain(raw_dom, for_brand=True))
            except ValueError as exc:
                if strict:
                    raise
                skipped_invalid.append(f"brand:{brand_key}:{raw_dom!r} ({exc})")

        if not dom_set:
            brands_norm.pop(brand_key, None)
            if strict:
                raise ValueError(f"У бренда '{brand_key}' должен быть хотя бы один корректный домен.")
            skipped_invalid.append(f"brand:{brand_key} (нет корректных доменов)")
            continue

        if len(dom_set) > MAX_DOMAINS_PER_BRAND:
            raise ValueError(
                f"Превышен лимит доменов для бренда '{brand_key}' ({len(dom_set)} > {MAX_DOMAINS_PER_BRAND})."
            )

    if len(brands_norm) > MAX_CUSTOM_BRANDS:
        raise ValueError(
            f"Превышен лимит пользовательских брендов ({len(brands_norm)} > {MAX_CUSTOM_BRANDS})."
        )

    return (
        sorted(allow_set),
        sorted(block_set),
        {k: sorted(v) for k, v in sorted(brands_norm.items())},
        skipped_invalid,
    )


class UserRulesStore:
    """
    Потокобезопасное локальное хранилище пользовательских правил
    (DATA_DIR / "user_rules.json", права 0o600, атомарная запись, кэш с проверкой st_mtime_ns).
    """

    def __init__(self, file_path: Optional[Path] = None) -> None:
        self._lock = threading.RLock()
        self.file_path = file_path or (DATA_DIR / "user_rules.json")
        self._cached_mtime_ns: int = -1
        self._cached_size: int = -1
        self._updated_at: int = 0
        self._allowlist: list[str] = []
        self._blocklist: list[str] = []
        self._custom_brands: dict[str, list[str]] = {}
        self._fingerprint: str = ""
        self._reload_if_needed_locked(force=True)

    @staticmethod
    def limits() -> dict[str, int]:
        return {
            "allowlist_domains": MAX_ALLOWLIST_DOMAINS,
            "blocklist_domains": MAX_BLOCKLIST_DOMAINS,
            "custom_brands": MAX_CUSTOM_BRANDS,
            "domains_per_brand": MAX_DOMAINS_PER_BRAND,
            "max_import_bytes": MAX_IMPORT_BYTES,
        }

    def _reset_empty_locked(self) -> None:
        self._cached_mtime_ns = -1
        self._cached_size = -1
        self._updated_at = 0
        self._allowlist = []
        self._blocklist = []
        self._custom_brands = {}
        self._fingerprint = ""

    def _reload_if_needed_locked(self, force: bool = False) -> None:
        try:
            st = self.file_path.stat()
        except FileNotFoundError:
            self._reset_empty_locked()
            return
        except OSError:
            return

        if not force and st.st_mtime_ns == self._cached_mtime_ns and st.st_size == self._cached_size:
            return

        try:
            raw_bytes = self.file_path.read_bytes()
            if len(raw_bytes) > MAX_IMPORT_BYTES:
                return
            parsed = json.loads(raw_bytes.decode("utf-8"))
            allow, block, brands, _ = _validate_and_normalize_rules(parsed, strict=False)
            raw_ts = parsed.get("updated_at", 0)
            updated_at = int(raw_ts) if isinstance(raw_ts, (int, float)) and raw_ts >= 0 else 0
            self._allowlist = allow
            self._blocklist = block
            self._custom_brands = brands
            self._updated_at = updated_at
            self._fingerprint = _compute_rules_fingerprint(allow, block, brands)
            self._cached_mtime_ns = st.st_mtime_ns
            self._cached_size = st.st_size
        except Exception:
            # При повреждённом файле не роняем сканер, оставляем последнее валидное состояние
            pass

    def _persist_locked(
        self,
        allowlist: list[str],
        blocklist: list[str],
        custom_brands: dict[str, list[str]],
    ) -> dict[str, Any]:
        now = int(time.time())
        doc = {
            "schema_version": SCHEMA_VERSION,
            "updated_at": now,
            "allowlist_domains": allowlist,
            "blocklist_domains": blocklist,
            "custom_brands": custom_brands,
        }
        atomic_write_json(self.file_path, doc, mode=0o600)
        self._allowlist = list(allowlist)
        self._blocklist = list(blocklist)
        self._custom_brands = {k: list(v) for k, v in custom_brands.items()}
        self._updated_at = now
        self._fingerprint = _compute_rules_fingerprint(allowlist, blocklist, custom_brands)
        try:
            st = self.file_path.stat()
            self._cached_mtime_ns = st.st_mtime_ns
            self._cached_size = st.st_size
        except OSError:
            self._cached_mtime_ns = -1
            self._cached_size = -1
        return self._snapshot_locked()

    def _snapshot_locked(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "updated_at": self._updated_at,
            "allowlist_domains": list(self._allowlist),
            "blocklist_domains": list(self._blocklist),
            "custom_brands": {k: list(v) for k, v in self._custom_brands.items()},
            "fingerprint": self._fingerprint,
            "limits": self.limits(),
        }

    def get_rules(self) -> dict[str, Any]:
        with self._lock:
            self._reload_if_needed_locked()
            return self._snapshot_locked()

    def rules_fingerprint(self) -> str:
        with self._lock:
            self._reload_if_needed_locked()
            return self._fingerprint

    def is_blocklisted(self, hostname: str) -> bool:
        host = (hostname or "").strip().lower().strip(".")
        if not host:
            return False
        with self._lock:
            self._reload_if_needed_locked()
            return any(domain_matches_rule(host, rule) for rule in self._blocklist)

    def is_allowlisted(self, hostname: str) -> bool:
        host = (hostname or "").strip().lower().strip(".")
        if not host:
            return False
        with self._lock:
            self._reload_if_needed_locked()
            # Fail-closed: если хост (или его родитель) в blocklist, allowlist не действует
            if any(domain_matches_rule(host, rule) for rule in self._blocklist):
                return False
            return any(domain_matches_rule(host, rule) for rule in self._allowlist)

    def get_custom_brands(self) -> dict[str, set[str]]:
        with self._lock:
            self._reload_if_needed_locked()
            return {k: set(v) for k, v in self._custom_brands.items()}

    def save_rules(self, payload: dict[str, Any]) -> dict[str, Any]:
        allow, block, brands, _ = _validate_and_normalize_rules(payload, strict=True)
        with self._lock:
            return self._persist_locked(allow, block, brands)

    def import_rules(self, payload: dict[str, Any] | bytes | str, mode: str = "merge") -> dict[str, Any]:
        clean_mode = str(mode or "merge").strip().lower()
        if clean_mode not in {"merge", "replace"}:
            raise ValueError(f"Неподдерживаемый режим импорта: '{mode}' (ожидается 'merge' или 'replace').")

        if isinstance(payload, (bytes, str)):
            parsed = parse_import_bytes(payload)
        elif isinstance(payload, dict):
            # Проверяем размер и при передаче dict (защита от чрезмерных JSON-объектов)
            encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if len(encoded) > MAX_IMPORT_BYTES:
                raise ValueError(f"Размер данных импорта превышает лимит {MAX_IMPORT_BYTES // 1024} КБ.")
            parsed = payload
        else:
            raise ValueError("Ожидался JSON-объект или строка JSON для импорта.")

        inc_allow, inc_block, inc_brands, skipped_invalid = _validate_and_normalize_rules(
            parsed,
            strict=False,
        )

        with self._lock:
            self._reload_if_needed_locked()
            if clean_mode == "replace":
                final_allow = list(inc_allow)
                final_block = list(inc_block)
                final_brands = {k: list(v) for k, v in inc_brands.items()}
                added_allow = len(final_allow)
                added_block = len(final_block)
                added_brands = len(final_brands)
            else:
                cur_block = set(self._blocklist)
                cur_allow = set(self._allowlist)
                merged_block = cur_block | set(inc_block)
                # При merge входящий blocklist имеет приоритет и вычищает конфликты из allowlist
                merged_allow = (cur_allow | set(inc_allow)) - merged_block

                if len(merged_block) > MAX_BLOCKLIST_DOMAINS:
                    raise ValueError(
                        f"Превышен лимит чёрного списка после объединения ({len(merged_block)} > {MAX_BLOCKLIST_DOMAINS})."
                    )
                if len(merged_allow) > MAX_ALLOWLIST_DOMAINS:
                    raise ValueError(
                        f"Превышен лимит списка доверия после объединения ({len(merged_allow)} > {MAX_ALLOWLIST_DOMAINS})."
                    )

                merged_brands: dict[str, set[str]] = {
                    k: set(v) for k, v in self._custom_brands.items()
                }
                added_brands = 0
                for b_key, b_doms in inc_brands.items():
                    if b_key not in merged_brands:
                        added_brands += 1
                        merged_brands[b_key] = set(b_doms)
                    else:
                        merged_brands[b_key] |= set(b_doms)
                    if len(merged_brands[b_key]) > MAX_DOMAINS_PER_BRAND:
                        raise ValueError(
                            f"Превышен лимит доменов для бренда '{b_key}' после объединения "
                            f"({len(merged_brands[b_key])} > {MAX_DOMAINS_PER_BRAND})."
                        )

                if len(merged_brands) > MAX_CUSTOM_BRANDS:
                    raise ValueError(
                        f"Превышен лимит пользовательских брендов после объединения "
                        f"({len(merged_brands)} > {MAX_CUSTOM_BRANDS})."
                    )

                added_allow = len(merged_allow - cur_allow)
                added_block = len(merged_block - cur_block)
                final_allow = sorted(merged_allow)
                final_block = sorted(merged_block)
                final_brands = {k: sorted(v) for k, v in sorted(merged_brands.items())}

            saved = self._persist_locked(final_allow, final_block, final_brands)
            return {
                "rules": saved,
                "summary": {
                    "mode": clean_mode,
                    "added_allowlist": added_allow,
                    "added_blocklist": added_block,
                    "added_brands": added_brands,
                    "skipped_invalid": skipped_invalid,
                },
            }

    def export_rules(self) -> dict[str, Any]:
        with self._lock:
            self._reload_if_needed_locked()
            return {
                "schema_version": SCHEMA_VERSION,
                "exported_at": int(time.time()),
                "allowlist_domains": list(self._allowlist),
                "blocklist_domains": list(self._blocklist),
                "custom_brands": {k: list(v) for k, v in self._custom_brands.items()},
            }


user_rules = UserRulesStore()
