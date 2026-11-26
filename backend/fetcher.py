from __future__ import annotations

import asyncio
import http.client
import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
import weakref
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Optional

from backend.common.runtime_env import activate_managed_accelerators
from backend.html_dom import parse_html_document

activate_managed_accelerators()

try:
    import aiodns  # type: ignore[import-not-found]
    HAS_AIODNS = True
except ImportError:
    aiodns = None  # type: ignore[assignment]
    HAS_AIODNS = False

DNS_TIMEOUT_SECONDS = 2.5
# Изолированный пул потоков для fallback-резолва libc getaddrinfo,
# чтобы подвисший DNS не блокировал общий asyncio.to_thread пул HTTP/SQLite
_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=8, thread_name_prefix="urlchecker-dns")
_AIODNS_RESOLVERS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, object] = weakref.WeakKeyDictionary()


def reload_aiodns() -> bool:
    """Повторно пытается подключить aiodns после установки ускорителей без перезапуска процесса."""
    global aiodns, HAS_AIODNS
    activate_managed_accelerators()
    if HAS_AIODNS and aiodns is not None:
        return True
    try:
        import importlib
        importlib.invalidate_caches()
        mod = importlib.import_module("aiodns")
        aiodns = mod  # type: ignore[assignment]
        HAS_AIODNS = True
        return True
    except ImportError:
        return False


def is_aiodns_available() -> bool:
    """Возвращает True, если активен неблокирующий c-ares DNS-резолвер aiodns."""
    return bool(HAS_AIODNS and aiodns is not None)

MAX_HTML_BYTES = 4 * 1024 * 1024     # 4 MB
MAX_SCRIPT_BYTES = 1 * 1024 * 1024   # 1 MB per external script
MAX_FAVICON_BYTES = 131_072          # 128 KB hard cap for favicons
MAX_QR_IMAGE_BYTES = 262_144         # 256 KB hard cap for external QR images
MAX_REDIRECTS = 7
MAX_SCRIPT_REDIRECTS = 3
MAX_FAVICON_REDIRECTS = 3
MAX_EXTERNAL_SCRIPTS = 12
ALLOWED_PORTS = {80, 443, 8000, 8080, 8443}

DANGEROUS_BINARY_MIME_TYPES = {
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-executable",
    "application/vnd.microsoft.portable-executable",
    "application/x-msi",
    "application/x-apple-diskimage",
    "application/vnd.android.package-archive",
    "application/x-sh",
    "application/x-csh",
    "application/x-bat",
    "application/hta",
}

DANGEROUS_DOWNLOAD_EXTS = (
    ".exe", ".msi", ".scr", ".dmg", ".pkg", ".apk", ".bat",
    ".cmd", ".ps1", ".hta", ".vbs", ".iso", ".lnk", ".dll", ".jar",
)

NON_HTML_MEDIA_PREFIXES = (
    "video/", "audio/", "font/", "image/png", "image/jpeg", "image/webp", "image/gif",
)

NON_FAVICON_MEDIA_PREFIXES = (
    "video/", "audio/", "font/",
)

_FILENAME_DISP_RE = re.compile(r"""filename\*?=\s*(?:UTF-8'')?['"]?([^'";\r\n]+)['"]?""", re.IGNORECASE)

BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    "Accept-Encoding": "gzip, deflate, identity",
    "Sec-CH-UA": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
    "Sec-CH-UA-Mobile": "?0",
    "Sec-CH-UA-Platform": '"macOS"',
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}

_OBFUSCATED_IP_HOST_RE = re.compile(
    r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$",
    re.IGNORECASE,
)

_CHARSET_HEADER_RE = re.compile(r"charset\s*=\s*['\"]?([A-Za-z0-9._-]+)", re.IGNORECASE)
_META_CHARSET_RE = re.compile(rb"""charset\s*=\s*['"]?([A-Za-z0-9._-]+)""", re.IGNORECASE)


class SSRFBlockedError(Exception):
    """Выбрасывается при попытке обращения к запрещенному внутреннему адресу или порту."""


@dataclass
class FetchResult:
    final_url: str
    status_code: Optional[int] = None
    content_type: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    ip_address: str = ""
    ssl_valid: Optional[bool] = None
    ssl_error: Optional[str] = None
    ssl_cert_age_hours: Optional[int] = None
    ssl_cert_san_domains: list[str] = field(default_factory=list)
    ssl_issuer: Optional[str] = None
    ssl_is_dv: Optional[bool] = None
    ssrf_redirect_blocked: Optional[str] = None
    direct_malware_download: Optional[str] = None
    html_text: str = ""
    inline_scripts: list[str] = field(default_factory=list)
    external_script_urls: list[str] = field(default_factory=list)
    external_scripts_content: list[str] = field(default_factory=list)
    error: Optional[str] = None


def detect_direct_binary_malware(url: str, content_type: str, content_disposition: str) -> Optional[str]:
    """
    Проверяет заголовки ответа ДО скачивания тела:
    если сервер напрямую отдаёт исполняемый файл (.exe, .msi, .dmg, .apk и др.),
    возвращает строку-улику, чтобы немедленно остановить загрузку бинарника.
    """
    mime = (content_type or "").split(";")[0].strip().lower()
    if mime in DANGEROUS_BINARY_MIME_TYPES:
        return f"Content-Type: {mime}"

    disp_match = _FILENAME_DISP_RE.search(content_disposition or "")
    if disp_match:
        fname = urllib.parse.unquote(disp_match.group(1)).strip().lower()
        if fname.endswith(DANGEROUS_DOWNLOAD_EXTS):
            return f"Content-Disposition filename={fname} ({mime or 'binary'})"

    path_low = (urllib.parse.urlsplit(url).path or "").lower()
    if path_low.endswith(DANGEROUS_DOWNLOAD_EXTS) and not mime.startswith(("text/html", "text/plain")):
        return f"URL binary download: {path_low.rsplit('/', 1)[-1]} ({mime or 'octet-stream'})"

    return None


def safe_decompress_body(raw_body: bytes, content_encoding: str, max_uncompressed: int) -> bytes:
    if not raw_body:
        return b""
    enc = (content_encoding or "").lower().strip()
    if not enc or enc == "identity":
        return raw_body[:max_uncompressed]

    if "gzip" in enc:
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return decomp.decompress(raw_body, max_uncompressed)
        except zlib.error:
            return raw_body[:max_uncompressed]

    if "deflate" in enc:
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decomp = zlib.decompressobj(wbits)
                return decomp.decompress(raw_body, max_uncompressed)
            except zlib.error:
                continue
        return raw_body[:max_uncompressed]

    return raw_body[:max_uncompressed]


def safe_decompress_binary_bounded(
    raw_body: bytes,
    content_encoding: str,
    max_uncompressed: int = MAX_FAVICON_BYTES,
) -> Optional[bytes]:
    """
    Потоково распаковывает gzip/deflate в бинарный буфер с жёстким потолком max_uncompressed.
    Возвращает None при превышении лимита (защита от zip-бомб) или ошибке целостности архива.
    """
    if not raw_body:
        return b""
    enc = (content_encoding or "").lower().strip()
    if not enc or enc == "identity":
        if len(raw_body) > max_uncompressed:
            return None
        return raw_body

    if "gzip" in enc:
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = decomp.decompress(raw_body, max_uncompressed + 1)
            if len(out) > max_uncompressed or decomp.unconsumed_tail:
                return None
            out += decomp.flush(max_uncompressed + 1 - len(out))
            if len(out) > max_uncompressed:
                return None
            return out
        except zlib.error:
            return None

    if "deflate" in enc:
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decomp = zlib.decompressobj(wbits)
                out = decomp.decompress(raw_body, max_uncompressed + 1)
                if len(out) > max_uncompressed or decomp.unconsumed_tail:
                    return None
                out += decomp.flush(max_uncompressed + 1 - len(out))
                if len(out) > max_uncompressed:
                    return None
                return out
            except zlib.error:
                continue
        return None

    return None


def decode_http_body(raw_body: bytes, content_type: str, content_encoding: str, max_uncompressed: int) -> str:
    uncompressed = safe_decompress_body(raw_body, content_encoding, max_uncompressed)
    charset = ""

    m_hdr = _CHARSET_HEADER_RE.search(content_type or "")
    if m_hdr:
        charset = m_hdr.group(1).strip()
    else:
        m_meta = _META_CHARSET_RE.search(uncompressed[:2048])
        if m_meta:
            charset = m_meta.group(1).decode("ascii", errors="ignore").strip()

    if charset:
        try:
            return uncompressed.decode(charset, errors="replace")
        except (LookupError, UnicodeDecodeError):
            pass

    return uncompressed.decode("utf-8", errors="replace")


def _is_safe_demo_loopback(parsed: urllib.parse.SplitResult) -> bool:
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (
        host in {"127.0.0.1", "localhost"}
        and port == 8000
        and parsed.path.startswith("/demo/")
    )


is_safe_demo_loopback = _is_safe_demo_loopback


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            candidates.extend(ip_obj.teredo)

    cgnat_net = ipaddress.ip_network("100.64.0.0/10")
    for cand in candidates:
        if (
            cand.is_private
            or cand.is_loopback
            or cand.is_link_local
            or cand.is_multicast
            or cand.is_reserved
            or cand.is_unspecified
            or (isinstance(cand, ipaddress.IPv4Address) and cand in cgnat_net)
        ):
            return True
    return False


def is_forbidden_ip_str(raw_ip: str) -> bool:
    """Проверяет строковый IP-адрес (IPv4/IPv6) на принадлежность к внутренним сетям."""
    cleaned = (raw_ip or "").split("%")[0].strip().strip("[]")
    if not cleaned:
        return True
    try:
        return _is_forbidden_ip(ipaddress.ip_address(cleaned))
    except ValueError:
        return True


def _has_nonstandard_ip_encoding(hostname: str) -> bool:
    h = hostname.strip("[]").lower()
    if not _OBFUSCATED_IP_HOST_RE.match(h):
        return False

    parts = h.split(".")
    if len(parts) != 4:
        return True
    for p in parts:
        if p.startswith("0x") or (len(p) > 1 and p.startswith("0")) or not p.isdigit():
            return True
    return False


def _prevalidate_url(url: str) -> tuple[urllib.parse.SplitResult, str, bool]:
    """
    Быстрая синхронная предвалидация URL без сетевых вызовов:
    проверяет схему, порт, обфусцированные IP, RFC 6761 localhost и литеральные IP.
    Возвращает (parsed, host_or_verified_ip, already_resolved).
    """
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Сетевая загрузка поддерживается только для http/https (получено: {scheme or 'empty'})")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFBlockedError("Некорректный URL: отсутствует имя хоста")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError("Некорректный порт в URL") from exc

    if port not in ALLOWED_PORTS:
        raise SSRFBlockedError(f"Порт {port} заблокирован политикой безопасности сканера")

    if _is_safe_demo_loopback(parsed):
        return parsed, "127.0.0.1", True

    clean_host = hostname.strip("[]")
    clean_low = clean_host.lower()
    if clean_low in {"localhost", "localhost.localdomain"} or clean_low.endswith(".localhost"):
        raise SSRFBlockedError(
            f"Запрос заблокирован защитой от SSRF: зарезервированный локальный хост ('{hostname}')"
        )

    if _has_nonstandard_ip_encoding(clean_host):
        raise SSRFBlockedError(
            f"Запрос заблокирован защитой от SSRF: нестандартная кодировка IP-адреса ('{hostname}')"
        )

    try:
        literal_ip = ipaddress.ip_address(clean_host)
        if _is_forbidden_ip(literal_ip):
            raise SSRFBlockedError(
                f"Запрос заблокирован защитой от SSRF: запрещенный IP-адрес ({literal_ip})"
            )
        return parsed, str(literal_ip), True
    except ValueError:
        pass

    return parsed, clean_host, False


def _validate_resolved_ips(hostname: str, ip_strings: list[str]) -> str:
    """Проверяет КАЖДЫЙ возвращенный IPv4/IPv6 адрес на принадлежность к внутренним сетям."""
    if not ip_strings:
        raise SSRFBlockedError(f"DNS не вернул IP-адресов для '{hostname}'")

    verified_v4: Optional[str] = None
    verified_v6: Optional[str] = None
    for raw_entry in ip_strings:
        raw_ip = str(raw_entry).split("%")[0].strip()
        if not raw_ip:
            continue
        ip_obj = ipaddress.ip_address(raw_ip)
        if _is_forbidden_ip(ip_obj):
            raise SSRFBlockedError(
                f"Запрос заблокирован защитой от SSRF: хост '{hostname}' указывает на внутренний IP ({raw_ip})"
            )
        if isinstance(ip_obj, ipaddress.IPv4Address) and verified_v4 is None:
            verified_v4 = raw_ip
        elif isinstance(ip_obj, ipaddress.IPv6Address) and verified_v6 is None:
            verified_v6 = raw_ip

    chosen = verified_v4 or verified_v6
    if not chosen:
        raise SSRFBlockedError(f"DNS не вернул валидных IP-адресов для '{hostname}'")
    return chosen


def _resolve_hostname_sync(clean_host: str, port: int, hostname: str) -> str:
    try:
        addr_info = socket.getaddrinfo(clean_host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"Не удалось разрешить DNS для '{hostname}': {exc}") from exc

    ip_strings = [sockaddr[0] for _family, _, _, _, sockaddr in addr_info if sockaddr]
    return _validate_resolved_ips(hostname, ip_strings)


def validate_and_resolve_url(url: str) -> tuple[urllib.parse.SplitResult, str]:
    parsed, host_or_ip, resolved = _prevalidate_url(url)
    if resolved:
        return parsed, host_or_ip

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    verified_ip = _resolve_hostname_sync(host_or_ip, port, parsed.hostname or host_or_ip)
    return parsed, verified_ip


def _get_aiodns_resolver(timeout: float):
    loop = asyncio.get_running_loop()
    resolver = _AIODNS_RESOLVERS.get(loop)
    if resolver is None:
        try:
            resolver = aiodns.DNSResolver(timeout=timeout, tries=1)  # type: ignore[union-attr]
        except TypeError:
            resolver = aiodns.DNSResolver(loop=loop, timeout=timeout, tries=1)  # type: ignore[union-attr]
        _AIODNS_RESOLVERS[loop] = resolver
    return resolver


async def _resolve_hostname_aiodns(clean_host: str, hostname: str, timeout: float) -> str:
    """
    Неблокирующее dual-stack (A + AAAA) разрешение через aiodns (c-ares) с жёстким таймаутом.
    Проверяет ВСЕ возвращенные IPv4 и IPv6 адреса (защита от dual-stack SSRF).
    """
    resolver = _get_aiodns_resolver(timeout)
    try:
        res_a, res_aaaa = await asyncio.wait_for(
            asyncio.gather(
                resolver.query(clean_host, "A"),
                resolver.query(clean_host, "AAAA"),
                return_exceptions=True,
            ),
            timeout=timeout,
        )
    except asyncio.TimeoutError as exc:
        raise SSRFBlockedError(
            f"Превышен лимит ожидания DNS ({timeout:.1f}с) для '{hostname}'"
        ) from exc

    ips: list[str] = []
    errors: list[str] = []
    for res_group in (res_a, res_aaaa):
        if isinstance(res_group, BaseException):
            errors.append(str(res_group))
            continue
        if isinstance(res_group, (list, tuple)):
            for rec in res_group:
                host_val = getattr(rec, "host", None) if not isinstance(rec, str) else rec
                if host_val:
                    ips.append(str(host_val))

    if not ips:
        err_hint = errors[0] if errors else "no A/AAAA records"
        raise SSRFBlockedError(f"Не удалось разрешить DNS для '{hostname}': {err_hint}")

    return _validate_resolved_ips(hostname, ips)


async def async_validate_and_resolve_url(
    url: str,
    timeout: float = DNS_TIMEOUT_SECONDS,
) -> tuple[urllib.parse.SplitResult, str]:
    """
    Асинхронная SSRF-валидация и разрешение DNS:
    - При установленном aiodns использует неблокирующий c-ares (0 заблокированных потоков ОС);
    - При отсутствии aiodns (Zero-Dependency режим) использует изолированный _DNS_EXECUTOR
      с жёстким asyncio.wait_for таймаутом.
    """
    parsed, host_or_ip, resolved = _prevalidate_url(url)
    if resolved:
        return parsed, host_or_ip

    hostname = parsed.hostname or host_or_ip
    if is_aiodns_available():
        verified_ip = await _resolve_hostname_aiodns(host_or_ip, hostname, timeout)
        return parsed, verified_ip

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    loop = asyncio.get_running_loop()
    try:
        verified_ip = await asyncio.wait_for(
            loop.run_in_executor(_DNS_EXECUTOR, _resolve_hostname_sync, host_or_ip, port, hostname),
            timeout=timeout,
        )
    except asyncio.TimeoutError as exc:
        raise SSRFBlockedError(
            f"Превышен лимит ожидания DNS ({timeout:.1f}с) для '{hostname}'"
        ) from exc
    return parsed, verified_ip


def _parse_rdn_fields(rdn_seq: object) -> dict[str, str]:
    fields: dict[str, str] = {}
    if not isinstance(rdn_seq, (tuple, list)):
        return fields
    for rdn in rdn_seq:
        if not isinstance(rdn, (tuple, list)):
            continue
        for pair in rdn:
            if isinstance(pair, (tuple, list)) and len(pair) >= 2:
                key = str(pair[0]).strip()
                val = str(pair[1]).strip()
                if key and val and key not in fields:
                    fields[key] = val
    return fields


def _extract_cert_metadata(
    ssl_sock: ssl.SSLSocket,
) -> tuple[Optional[int], list[str], Optional[str], Optional[bool]]:
    """
    Извлекает метаданные TLS-сертификата на этапе хендшейка (0 лишних сетевых запросов):
    - возраст сертификата (в часах) из notBefore;
    - список DNS-доменов из subjectAltName (SAN);
    - имя центра сертификации (Issuer O= / CN=, до 100 символов);
    - флаг DV-сертификата (True, если в Subject отсутствует organizationName).
    Вызывается только после строгой CA-валидации сертификата.
    """
    try:
        cert = ssl_sock.getpeercert()
        if not cert:
            return None, [], None, None
        age_hours: Optional[int] = None
        not_before = cert.get("notBefore")
        if not_before and isinstance(not_before, str):
            try:
                issued_ts = ssl.cert_time_to_seconds(not_before)
                age_sec = max(0.0, time.time() - issued_ts)
                age_hours = int(age_sec // 3600)
            except Exception:
                age_hours = None

        san_domains: list[str] = []
        seen: set[str] = set()
        raw_san = cert.get("subjectAltName") or ()
        for entry in raw_san:
            if not isinstance(entry, (tuple, list)) or len(entry) < 2:
                continue
            kind, val = entry[0], entry[1]
            if str(kind).upper() != "DNS" or not isinstance(val, str):
                continue
            dom = val.strip().lower().lstrip("*.").rstrip(".")
            if dom and "." in dom and dom not in seen:
                seen.add(dom)
                san_domains.append(dom)
                if len(san_domains) >= 200:
                    break

        issuer_fields = _parse_rdn_fields(cert.get("issuer"))
        raw_issuer = issuer_fields.get("organizationName") or issuer_fields.get("commonName") or ""
        ssl_issuer: Optional[str] = raw_issuer[:100] if raw_issuer else None

        subject_fields = _parse_rdn_fields(cert.get("subject"))
        ssl_is_dv: Optional[bool] = not bool(subject_fields.get("organizationName"))

        return age_hours, san_domains, ssl_issuer, ssl_is_dv
    except Exception:
        return None, [], None, None


def _extract_cert_age_hours(ssl_sock: ssl.SSLSocket) -> Optional[int]:
    """Извлекает возраст TLS-сертификата (в часах) из поля notBefore без дополнительных запросов."""
    age_hours, *_ = _extract_cert_metadata(ssl_sock)
    return age_hours


def _open_https_connection(
    verified_ip: str,
    hostname: str,
    port: int,
    timeout: float,
) -> tuple[
    http.client.HTTPConnection,
    bool,
    Optional[str],
    Optional[int],
    list[str],
    Optional[str],
    Optional[bool],
]:
    strict_ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((verified_ip, port), timeout=timeout)
    try:
        ssl_sock = strict_ctx.wrap_socket(raw_sock, server_hostname=hostname)
        cert_age_hours, cert_san_domains, cert_issuer, cert_is_dv = _extract_cert_metadata(ssl_sock)
        conn = http.client.HTTPConnection(hostname, port, timeout=timeout)
        conn.sock = ssl_sock
        return conn, True, None, cert_age_hours, cert_san_domains, cert_issuer, cert_is_dv
    except ssl.SSLError as ssl_exc:
        try:
            raw_sock.close()
        except Exception:
            pass
        fallback_ctx = ssl.create_default_context()
        fallback_ctx.check_hostname = False
        fallback_ctx.verify_mode = ssl.CERT_NONE
        raw_sock2 = socket.create_connection((verified_ip, port), timeout=timeout)
        try:
            ssl_sock2 = fallback_ctx.wrap_socket(raw_sock2, server_hostname=hostname)
        except Exception:
            try:
                raw_sock2.close()
            except Exception:
                pass
            raise
        conn = http.client.HTTPConnection(hostname, port, timeout=timeout)
        conn.sock = ssl_sock2
        return conn, False, str(ssl_exc)[:180], None, [], None, None
    except Exception:
        try:
            raw_sock.close()
        except Exception:
            pass
        raise


def _sync_http_get_hop(
    url: str,
    max_bytes: int,
    timeout: float = 5.0,
    pre_resolved: Optional[tuple[urllib.parse.SplitResult, str]] = None,
    allow_image_bytes: bool = False,
) -> tuple[
    int,
    dict[str, str],
    bytes,
    str,
    Optional[bool],
    Optional[str],
    Optional[int],
    list[str],
    Optional[str],
    Optional[bool],
]:
    """
    Выполняет один HTTP/HTTPS запрос, используя уже проверенный pre_resolved=(parsed, verified_ip)
    без повторного DNS-запроса, и проверяет Content-Type/Content-Disposition до чтения бинарного тела.
    Поля ssl_issuer [8] и ssl_is_dv [9] добавлены строго в конец кортежа для обратной совместимости.
    """
    if pre_resolved is not None:
        parsed, verified_ip = pre_resolved
    else:
        parsed, verified_ip = validate_and_resolve_url(url)

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    headers = {
        **BROWSER_HEADERS,
        "Host": hostname if parsed.port is None else f"{hostname}:{port}",
    }
    if allow_image_bytes:
        headers["Accept"] = "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8"
        headers["Sec-Fetch-Dest"] = "image"
        headers["Sec-Fetch-Mode"] = "no-cors"

    ssl_valid: Optional[bool] = None
    ssl_error: Optional[str] = None
    ssl_cert_age_hours: Optional[int] = None
    ssl_cert_san_domains: list[str] = []
    ssl_issuer: Optional[str] = None
    ssl_is_dv: Optional[bool] = None

    if scheme == "https":
        (
            conn,
            ssl_valid,
            ssl_error,
            ssl_cert_age_hours,
            ssl_cert_san_domains,
            ssl_issuer,
            ssl_is_dv,
        ) = _open_https_connection(verified_ip, hostname, port, timeout)
    else:
        conn = http.client.HTTPConnection(verified_ip, port, timeout=timeout)

    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}

        ct = resp_headers.get("content-type", "")
        cd = resp_headers.get("content-disposition", "")
        mime_base = ct.split(";")[0].strip().lower()

        blocked_prefixes = NON_FAVICON_MEDIA_PREFIXES if allow_image_bytes else NON_HTML_MEDIA_PREFIXES
        # Не выкачиваем бинарные исполняемые файлы и тяжелые медиапотоки
        if detect_direct_binary_malware(url, ct, cd) or mime_base.startswith(blocked_prefixes):
            return (
                status,
                resp_headers,
                b"",
                verified_ip,
                ssl_valid,
                ssl_error,
                ssl_cert_age_hours,
                ssl_cert_san_domains,
                ssl_issuer,
                ssl_is_dv,
            )

        read_limit = (max_bytes + 1) if allow_image_bytes else max_bytes
        body = resp.read(read_limit)
        return (
            status,
            resp_headers,
            body,
            verified_ip,
            ssl_valid,
            ssl_error,
            ssl_cert_age_hours,
            ssl_cert_san_domains,
            ssl_issuer,
            ssl_is_dv,
        )
    finally:
        conn.close()


async def fetch_favicon_bytes(
    favicon_url: str,
    *,
    timeout: float = 3.5,
    max_bytes: int = MAX_FAVICON_BYTES,
    hop_fn=None,
) -> Optional[bytes]:
    """
    SSRF-безопасная загрузка байт фавиконки (<= 128 КБ) с IP-pinning на каждом редиректе,
    поддержкой image/*, потоковой распаковкой gzip/deflate и совместимостью с оффлайн hop_fn.
    """
    current = (favicon_url or "").strip()
    if not current:
        return None

    dns_timeout = min(DNS_TIMEOUT_SECONDS, timeout)
    try:
        for hop_idx in range(MAX_FAVICON_REDIRECTS + 1):
            resolved = await async_validate_and_resolve_url(current, timeout=dns_timeout)
            if hop_fn is not None:
                hop_out = await asyncio.to_thread(hop_fn, current, max_bytes, timeout)
            else:
                hop_out = await asyncio.to_thread(
                    _sync_http_get_hop,
                    current,
                    max_bytes,
                    timeout,
                    resolved,
                    True,
                )
            status, raw_headers, raw_body = hop_out[0], hop_out[1], hop_out[2]
            headers = {str(k).lower(): str(v) for k, v in (raw_headers or {}).items()}

            if status in {301, 302, 303, 307, 308}:
                if hop_idx >= MAX_FAVICON_REDIRECTS:
                    return None
                loc = (headers.get("location") or "").strip()
                if not loc:
                    return None
                current = urllib.parse.urljoin(current, loc)
                continue

            if status != 200 or not raw_body:
                return None

            ct = headers.get("content-type", "")
            cd = headers.get("content-disposition", "")
            mime_base = ct.split(";")[0].strip().lower()
            if detect_direct_binary_malware(current, ct, cd) or mime_base.startswith(NON_FAVICON_MEDIA_PREFIXES):
                return None

            unpacked = safe_decompress_binary_bounded(
                bytes(raw_body),
                headers.get("content-encoding", ""),
                max_bytes,
            )
            return unpacked if unpacked else None
        return None
    except Exception:
        return None


async def fetch_qr_image_bytes(
    image_url: str,
    *,
    timeout: float = 3.5,
    max_bytes: int = MAX_QR_IMAGE_BYTES,
    hop_fn=None,
) -> Optional[bytes]:
    """
    SSRF-безопасная загрузка внешней QR-картинки (<= 256 КБ) с IP-pinning на каждом хопе,
    блокировкой не-графических медиапотоков/исполняемых файлов и защитой от gzip/deflate-бомб.
    """
    return await fetch_favicon_bytes(
        image_url,
        timeout=timeout,
        max_bytes=max_bytes,
        hop_fn=hop_fn,
    )


async def _fetch_single_script(script_url: str, sem: asyncio.Semaphore, hop_fn=None) -> str:
    async with sem:
        current = script_url
        try:
            for _ in range(MAX_SCRIPT_REDIRECTS + 1):
                resolved = await async_validate_and_resolve_url(current)
                if hop_fn is not None:
                    hop_out = await asyncio.to_thread(hop_fn, current, MAX_SCRIPT_BYTES, 4.0)
                else:
                    hop_out = await asyncio.to_thread(
                        _sync_http_get_hop, current, MAX_SCRIPT_BYTES, 4.0, resolved
                    )
                status, headers, body = hop_out[0], hop_out[1], hop_out[2]
                if status in {301, 302, 303, 307, 308}:
                    loc = headers.get("location")
                    if not loc:
                        return ""
                    current = urllib.parse.urljoin(current, loc)
                    continue
                if status >= 400:
                    return ""
                return decode_http_body(
                    body,
                    headers.get("content-type", ""),
                    headers.get("content-encoding", ""),
                    MAX_SCRIPT_BYTES,
                )
            return ""
        except Exception:
            return ""


_SENSITIVE_QUERY_KEYS = {
    "token", "reset", "reset_token", "auth_token", "access_token", "id_token",
    "code", "oobcode", "magic", "verify", "confirm", "unsubscribe",
    "invite", "nonce", "sig", "signature", "session", "ticket", "secret",
}

_SENSITIVE_PATH_MARKERS = (
    "/reset-password", "/password-reset", "/verify-email", "/confirm-email",
    "/unsubscribe", "/magic-link", "/magic_link", "/activate/", "/oauth/callback",
)


def is_one_time_or_sensitive_url(url: str) -> bool:
    """
    Определяет одноразовые/чувствительные ссылки (сброс пароля, magic-link, подтверждение email,
    отписка), которые нельзя открывать отдельным фоновым GET-запросом сканера, чтобы не погасить токен.
    """
    parsed = urllib.parse.urlsplit((url or "").strip())
    path_low = (parsed.path or "").lower()
    if any(marker in path_low for marker in _SENSITIVE_PATH_MARKERS):
        return True
    if parsed.query:
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        for k in qs:
            if k.strip().lower() in _SENSITIVE_QUERY_KEYS:
                return True
    return False


async def safe_fetch_page(
    target_url: str,
    rendered_html: Optional[str] = None,
    scan_external_scripts: bool = True,
    internal_demo_resolver=None,
    hop_fetcher=None,
    skip_network_fetch: bool = False,
) -> FetchResult:
    result = FetchResult(final_url=target_url, redirect_chain=[target_url])
    parsed_initial = urllib.parse.urlsplit(target_url)
    scheme = parsed_initial.scheme.lower()

    if scheme in {"data", "javascript", "vbscript", "blob", "mailto", "tel", "sms"}:
        if rendered_html:
            result.html_text = rendered_html[:MAX_HTML_BYTES]
        return result

    if internal_demo_resolver and _is_safe_demo_loopback(parsed_initial):
        demo_html = internal_demo_resolver(parsed_initial.path)
        if demo_html is not None:
            result.status_code = 200
            result.content_type = "text/html; charset=utf-8"
            result.ip_address = "127.0.0.1"
            result.ssl_valid = None
            result.html_text = demo_html
            return _extract_and_fetch_scripts(result, rendered_html, scan_external_scripts)

    # Приватность: если живой DOM (rendered_html) уже передан из открытой вкладки ИЛИ запрошен
    # skip_network_fetch (одноразовая ссылка с токеном), НЕ делаем повторный фоновый HTTP GET!
    if rendered_html or skip_network_fetch:
        if rendered_html:
            result.html_text = rendered_html[:MAX_HTML_BYTES]
            return await _extract_and_fetch_scripts_async(result, None, scan_external_scripts)
        return result

    current_url = target_url
    try:
        # Строго ОДИН DNS-резолв на хоп через неблокирующий aiodns (или изолированный таймаут-пул)
        resolved_hop = await async_validate_and_resolve_url(current_url)

        for _hop in range(MAX_REDIRECTS + 1):
            p_cur = resolved_hop[0]
            if hop_fetcher is not None:
                hop_out = await asyncio.to_thread(hop_fetcher, current_url, MAX_HTML_BYTES, 5.0)
                status, resp_headers, raw_body, verified_ip, ssl_valid, ssl_error = hop_out[:6]
                ssl_cert_age_hours = hop_out[6] if len(hop_out) > 6 else None
                ssl_cert_san_domains = list(hop_out[7]) if len(hop_out) > 7 and hop_out[7] else []
                ssl_issuer = hop_out[8] if len(hop_out) > 8 else None
                ssl_is_dv = hop_out[9] if len(hop_out) > 9 else None
            elif _is_safe_demo_loopback(p_cur) and p_cur.path.rstrip("/") == "/demo/ssrf-redirect":
                qs = urllib.parse.parse_qs(p_cur.query)
                target_loc = qs.get(
                    "target",
                    ["http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
                )[0]
                (
                    status,
                    resp_headers,
                    raw_body,
                    verified_ip,
                    ssl_valid,
                    ssl_error,
                    ssl_cert_age_hours,
                    ssl_cert_san_domains,
                    ssl_issuer,
                    ssl_is_dv,
                ) = (
                    302,
                    {"location": target_loc},
                    b"",
                    "127.0.0.1",
                    None,
                    None,
                    None,
                    [],
                    None,
                    None,
                )
            else:
                hop_out = await asyncio.to_thread(
                    _sync_http_get_hop, current_url, MAX_HTML_BYTES, 5.0, resolved_hop
                )
                status, resp_headers, raw_body, verified_ip, ssl_valid, ssl_error = hop_out[:6]
                ssl_cert_age_hours = hop_out[6] if len(hop_out) > 6 else None
                ssl_cert_san_domains = list(hop_out[7]) if len(hop_out) > 7 and hop_out[7] else []
                ssl_issuer = hop_out[8] if len(hop_out) > 8 else None
                ssl_is_dv = hop_out[9] if len(hop_out) > 9 else None

            result.status_code = status
            result.content_type = resp_headers.get("content-type", "")
            result.ip_address = verified_ip
            if ssl_valid is not None:
                result.ssl_valid = ssl_valid
                result.ssl_error = ssl_error
            if ssl_cert_age_hours is not None:
                result.ssl_cert_age_hours = ssl_cert_age_hours
            if ssl_valid is True:
                result.ssl_cert_san_domains = ssl_cert_san_domains
                result.ssl_issuer = str(ssl_issuer)[:100] if ssl_issuer else None
                result.ssl_is_dv = bool(ssl_is_dv) if ssl_is_dv is not None else None
            else:
                result.ssl_cert_san_domains = []
                result.ssl_issuer = None
                result.ssl_is_dv = None

            if status in {301, 302, 303, 307, 308}:
                location = resp_headers.get("location")
                if not location:
                    break
                next_url = urllib.parse.urljoin(current_url, location)
                try:
                    resolved_hop = await async_validate_and_resolve_url(next_url)
                except SSRFBlockedError as redir_ssrf_exc:
                    result.ssrf_redirect_blocked = next_url
                    result.redirect_chain.append(f"[BLOCKED SSRF] {next_url}")
                    raise SSRFBlockedError(
                        f"Редирект с '{current_url}' на внутренний адрес '{next_url}' заблокирован: {redir_ssrf_exc}"
                    ) from redir_ssrf_exc

                current_url = next_url
                result.final_url = current_url
                if current_url not in result.redirect_chain:
                    result.redirect_chain.append(current_url)
                continue

            # Проверяем прямую отдачу исполняемого бинарника (до парсинга HTML)
            direct_bin = detect_direct_binary_malware(
                current_url,
                result.content_type,
                resp_headers.get("content-disposition", ""),
            )
            if direct_bin:
                result.direct_malware_download = direct_bin
                break

            result.html_text = decode_http_body(
                raw_body,
                result.content_type,
                resp_headers.get("content-encoding", ""),
                MAX_HTML_BYTES,
            )
            break
        else:
            result.error = f"Превышен лимит редиректов ({MAX_REDIRECTS})"
    except SSRFBlockedError as ssrf_err:
        result.error = str(ssrf_err)
    except Exception as exc:
        result.error = f"Ошибка сетевого соединения: {exc}"

    return await _extract_and_fetch_scripts_async(result, rendered_html, scan_external_scripts)


def _extract_and_fetch_scripts(
    result: FetchResult,
    rendered_html: Optional[str],
    _scan_external_scripts: bool,
) -> FetchResult:
    if rendered_html:
        if result.html_text and rendered_html not in result.html_text:
            result.html_text = result.html_text + "\n<!-- LIVE_DOM_SNAPSHOT -->\n" + rendered_html[:MAX_HTML_BYTES]
        elif not result.html_text:
            result.html_text = rendered_html[:MAX_HTML_BYTES]

    if result.html_text:
        doc = parse_html_document(result.html_text)
        for script_node in doc.find_all("script"):
            src = script_node.get("src").strip()
            if src:
                full_src = urllib.parse.urljoin(result.final_url, src)
                if full_src.startswith(("http://", "https://")) and full_src not in result.external_script_urls:
                    result.external_script_urls.append(full_src)
            else:
                text = script_node.get_text(" ", strip=True)
                if text:
                    result.inline_scripts.append(text)

        for node in doc.find_all({"a", "body", "button", "div", "form", "img", "input", "svg"}):
            for attr_name, attr_val in node.attrs.items():
                if attr_name.startswith("on") and attr_val.strip():
                    result.inline_scripts.append(f"{attr_name}={attr_val}")
                elif attr_name in {"href", "src", "action"} and attr_val.strip().lower().startswith("javascript:"):
                    result.inline_scripts.append(attr_val.strip())
    return result


async def _extract_and_fetch_scripts_async(
    result: FetchResult,
    rendered_html: Optional[str],
    scan_external_scripts: bool,
) -> FetchResult:
    _extract_and_fetch_scripts(result, rendered_html, scan_external_scripts)

    if scan_external_scripts and result.external_script_urls:
        scripts_to_fetch = result.external_script_urls[:MAX_EXTERNAL_SCRIPTS]
        sem = asyncio.Semaphore(4)
        tasks = [_fetch_single_script(s_url, sem) for s_url in scripts_to_fetch]
        fetched_scripts = await asyncio.gather(*tasks, return_exceptions=True)
        for content in fetched_scripts:
            if isinstance(content, str) and content.strip():
                result.external_scripts_content.append(content)

    return result


MAX_UNSHORTEN_REDIRECTS = 6
UNSHORTEN_HOP_TIMEOUT_SECONDS = 4.0
MAX_UNSHORTEN_META_REFRESH_BYTES = 4096

KNOWN_SHORTENER_HOSTS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "bitly.com",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "cutt.ly",
        "is.gd",
        "v.gd",
        "rb.gy",
        "shorturl.at",
        "rebrand.ly",
        "clck.ru",
        "vk.cc",
        "ow.ly",
        "buff.ly",
        "lnkd.in",
        "s.id",
        "tiny.cc",
        "short.io",
        "bl.ink",
        "t.ly",
        "youtu.be",
        "amzn.to",
        "fb.me",
    }
)

_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_HTML_ATTR_RE = re.compile(
    r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"""
)
_META_REFRESH_URL_RE = re.compile(
    r"""^\s*\d+(?:\.\d+)?\s*[;,]\s*(?:url\s*=\s*)?['"]?([^'">\r\n]+)['"]?\s*$""",
    re.IGNORECASE,
)


@dataclass
class UnshortenResult:
    target_url: str
    final_url: str
    redirect_chain: list[str] = field(default_factory=list)
    hops_count: int = 0
    status_code: Optional[int] = None
    ssrf_blocked: bool = False
    ssrf_blocked_url: Optional[str] = None
    one_time_protected: bool = False
    error: Optional[str] = None


def is_known_shortener_host(hostname: str) -> bool:
    h = (hostname or "").strip().lower().rstrip(".")
    if not h:
        return False
    if h in KNOWN_SHORTENER_HOSTS:
        return True
    return any(h.endswith("." + sh) for sh in KNOWN_SHORTENER_HOSTS)


def extract_meta_refresh_url(html_snippet: str, base_url: str) -> Optional[str]:
    """
    Извлекает целевой URL из <meta http-equiv="refresh" content="0;url=..."> (включая внутри <noscript>,
    как на t.co) на основе ограниченного фрагмента <= 4 КБ без выполнения JS.
    """
    if not html_snippet:
        return None
    import html as _html

    snippet = html_snippet[: MAX_UNSHORTEN_META_REFRESH_BYTES * 2]
    for tag_match in _META_TAG_RE.finditer(snippet):
        attrs: dict[str, str] = {}
        for attr_match in _HTML_ATTR_RE.finditer(tag_match.group(0)):
            key = attr_match.group(1).lower()
            val = (
                attr_match.group(2)
                if attr_match.group(2) is not None
                else attr_match.group(3)
                if attr_match.group(3) is not None
                else attr_match.group(4) or ""
            )
            attrs[key] = _html.unescape(val).strip()

        if attrs.get("http-equiv", "").lower() != "refresh":
            continue
        content_val = attrs.get("content", "")
        if not content_val:
            continue
        m_url = _META_REFRESH_URL_RE.match(content_val)
        if not m_url:
            continue
        raw_target = m_url.group(1).strip().strip("'\"")
        if not raw_target:
            continue
        resolved = urllib.parse.urljoin(base_url, raw_target)
        scheme = (urllib.parse.urlsplit(resolved).scheme or "").lower()
        if scheme in {"http", "https"}:
            return resolved
    return None


def _sync_unshorten_hop(
    url: str,
    max_peek_bytes: int = 0,
    timeout: float = UNSHORTEN_HOP_TIMEOUT_SECONDS,
    pre_resolved: Optional[tuple[urllib.parse.SplitResult, str]] = None,
) -> tuple[int, dict[str, str], bytes, str]:
    """
    Выполняет один хоп безопасного раскрытия сокращателя с IP-pinning:
    - На 301/302/303/307/308 и любых не-HTML ответах читает ровно 0 байт тела;
    - На 200 text/html у известного сокращателя (max_peek_bytes > 0) читает не более 4096 байт
      для извлечения <meta http-equiv="refresh">.
    """
    if pre_resolved is not None:
        parsed, verified_ip = pre_resolved
    else:
        parsed, verified_ip = validate_and_resolve_url(url)

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    headers = {
        **BROWSER_HEADERS,
        "Host": hostname if parsed.port is None else f"{hostname}:{port}",
    }

    if scheme == "https":
        conn, *_ = _open_https_connection(verified_ip, hostname, port, timeout)
    else:
        conn = http.client.HTTPConnection(verified_ip, port, timeout=timeout)

    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}

        if status in {301, 302, 303, 307, 308} or max_peek_bytes <= 0 or status != 200:
            return status, resp_headers, b"", verified_ip

        ct = resp_headers.get("content-type", "")
        cd = resp_headers.get("content-disposition", "")
        mime_base = ct.split(";")[0].strip().lower()
        if mime_base not in {"text/html", "application/xhtml+xml"} or detect_direct_binary_malware(url, ct, cd):
            return status, resp_headers, b"", verified_ip

        bounded_peek = min(max_peek_bytes, MAX_UNSHORTEN_META_REFRESH_BYTES)
        raw_chunk = resp.read(bounded_peek)
        return status, resp_headers, raw_chunk[:bounded_peek], verified_ip
    finally:
        conn.close()


async def unshorten_url(
    target_url: str,
    *,
    max_redirects: int = MAX_UNSHORTEN_REDIRECTS,
    hop_timeout: float = UNSHORTEN_HOP_TIMEOUT_SECONDS,
    protect_one_time: bool = True,
    hop_fetcher=None,
) -> UnshortenResult:
    """
    Безопасно раскрывает цепочку редиректов сокращённой ссылки (HTTP 3xx + <= 4 КБ meta-refresh для t.co)
    с полной проверкой каждого хопа через async_validate_and_resolve_url (SSRF IP-pinning).
    """
    clean_url = (target_url or "").strip()
    res = UnshortenResult(
        target_url=clean_url,
        final_url=clean_url,
        redirect_chain=[clean_url] if clean_url else [],
    )
    if not clean_url:
        res.error = "Пустой URL"
        return res

    if protect_one_time and is_one_time_or_sensitive_url(clean_url):
        res.one_time_protected = True
        return res

    current_url = clean_url
    bounded_redirects = max(1, min(MAX_UNSHORTEN_REDIRECTS, int(max_redirects)))
    dns_timeout = min(DNS_TIMEOUT_SECONDS, hop_timeout)

    try:
        resolved_hop = await async_validate_and_resolve_url(current_url, timeout=dns_timeout)
    except SSRFBlockedError as exc:
        res.ssrf_blocked = True
        res.ssrf_blocked_url = current_url
        res.redirect_chain.append(f"[BLOCKED SSRF] {current_url}")
        res.error = str(exc)
        return res
    except Exception as exc:
        res.error = f"Ошибка проверки URL: {exc}"
        return res

    try:
        for hop_idx in range(bounded_redirects + 1):
            cur_host = (resolved_hop[0].hostname or "").lower().rstrip(".")
            peek_limit = MAX_UNSHORTEN_META_REFRESH_BYTES if is_known_shortener_host(cur_host) else 0

            if hop_fetcher is not None:
                hop_out = await asyncio.to_thread(hop_fetcher, current_url, peek_limit, hop_timeout)
                status, resp_headers, raw_body = hop_out[0], hop_out[1], hop_out[2]
                if peek_limit <= 0 or status in {301, 302, 303, 307, 308}:
                    raw_body = b""
                else:
                    raw_body = bytes(raw_body or b"")[:MAX_UNSHORTEN_META_REFRESH_BYTES]
            else:
                status, resp_headers, raw_body, _verified_ip = await asyncio.to_thread(
                    _sync_unshorten_hop,
                    current_url,
                    peek_limit,
                    hop_timeout,
                    resolved_hop,
                )

            res.status_code = status
            next_url: Optional[str] = None

            if status in {301, 302, 303, 307, 308}:
                loc = (resp_headers.get("location") or "").strip()
                if not loc:
                    break
                next_url = urllib.parse.urljoin(current_url, loc)
            elif status == 200 and peek_limit > 0 and raw_body:
                ct = resp_headers.get("content-type", "")
                mime_base = ct.split(";")[0].strip().lower()
                if mime_base in {"text/html", "application/xhtml+xml"}:
                    snippet = decode_http_body(
                        raw_body,
                        ct,
                        resp_headers.get("content-encoding", ""),
                        MAX_UNSHORTEN_META_REFRESH_BYTES,
                    )
                    next_url = extract_meta_refresh_url(snippet, current_url)

            if not next_url or next_url == current_url:
                break

            if hop_idx >= bounded_redirects:
                res.error = f"Превышен лимит переходов ({bounded_redirects})"
                break

            try:
                resolved_hop = await async_validate_and_resolve_url(next_url, timeout=dns_timeout)
            except SSRFBlockedError as redir_exc:
                res.ssrf_blocked = True
                res.ssrf_blocked_url = next_url
                res.redirect_chain.append(f"[BLOCKED SSRF] {next_url}")
                res.error = f"Редирект с '{current_url}' на внутренний адрес '{next_url}' заблокирован: {redir_exc}"
                return res

            current_url = next_url
            res.final_url = current_url
            res.hops_count += 1
            if current_url not in res.redirect_chain:
                res.redirect_chain.append(current_url)

            if protect_one_time and is_one_time_or_sensitive_url(current_url):
                res.one_time_protected = True
                break
    except SSRFBlockedError as ssrf_exc:
        res.ssrf_blocked = True
        res.error = str(ssrf_exc)
    except Exception as exc:
        res.error = f"Ошибка сетевого соединения: {exc}"

    return res
