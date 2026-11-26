from __future__ import annotations

import base64
import binascii
import html as _html
import importlib.util
import math
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Optional

from backend.common.image_raster import (
    DEFAULT_MAX_RASTER_BYTES,
    decode_raster_luminance,
)
from backend.common.runtime_env import activate_managed_accelerators
from backend.fetcher import _SENSITIVE_QUERY_KEYS, is_one_time_or_sensitive_url
from backend.html_dom import DomNode, parse_html_document

MAX_QR_URLS_PER_PAGE = 2
MAX_EXTERNAL_QR_IMAGES = 3
MAX_QR_IMAGE_BYTES = 262_144  # 256 KB network cap
MAX_QR_DATA_URI_CHARS = 400_000
MAX_QR_RASTER_DIMENSION = 512

OFFICIAL_APP_STORE_HOSTS: frozenset[str] = frozenset(
    {
        "apps.apple.com",
        "itunes.apple.com",
        "play.google.com",
        "rustore.ru",
        "www.rustore.ru",
        "apps.rustore.ru",
        "appgallery.huawei.com",
        "apps.microsoft.com",
        "galaxystore.samsung.com",
    }
)

QR_EXTRA_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "qr",
        "pair",
        "pairing",
        "login_token",
        "qr_token",
        "auth_key",
        "session_id",
        "sid",
        "passcode",
        "otp",
    }
)

_ALL_SENSITIVE_QR_KEYS: frozenset[str] = frozenset(_SENSITIVE_QUERY_KEYS) | QR_EXTRA_SENSITIVE_QUERY_KEYS

_SENSITIVE_QR_PATH_MARKERS: tuple[str, ...] = (
    "/qr-login",
    "/qr_login",
    "/qr/login",
    "/qr/pair",
    "/pair-device",
)

# ISO/IEC 18004 Annex E Table E.1 — Alignment pattern center coordinates for V1..V10
_ALIGNMENT_CENTERS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

# ISO/IEC 18004 Table 9 — (num_blocks_g1, data_cw_g1, num_blocks_g2, data_cw_g2) for V1..V10 × L/M/Q/H
_QR_BLOCK_TABLE: dict[tuple[int, str], tuple[int, int, int, int]] = {
    # Version 1 (26 total cw)
    (1, "L"): (1, 19, 0, 0),
    (1, "M"): (1, 16, 0, 0),
    (1, "Q"): (1, 13, 0, 0),
    (1, "H"): (1, 9, 0, 0),
    # Version 2 (44 total cw)
    (2, "L"): (1, 34, 0, 0),
    (2, "M"): (1, 28, 0, 0),
    (2, "Q"): (1, 22, 0, 0),
    (2, "H"): (1, 16, 0, 0),
    # Version 3 (70 total cw)
    (3, "L"): (1, 55, 0, 0),
    (3, "M"): (1, 44, 0, 0),
    (3, "Q"): (2, 17, 0, 0),
    (3, "H"): (2, 13, 0, 0),
    # Version 4 (100 total cw)
    (4, "L"): (1, 80, 0, 0),
    (4, "M"): (2, 32, 0, 0),
    (4, "Q"): (2, 24, 0, 0),
    (4, "H"): (4, 9, 0, 0),
    # Version 5 (134 total cw)
    (5, "L"): (1, 108, 0, 0),
    (5, "M"): (2, 43, 0, 0),
    (5, "Q"): (2, 15, 2, 16),
    (5, "H"): (2, 11, 2, 12),
    # Version 6 (172 total cw)
    (6, "L"): (2, 68, 0, 0),
    (6, "M"): (4, 27, 0, 0),
    (6, "Q"): (4, 19, 0, 0),
    (6, "H"): (4, 15, 0, 0),
    # Version 7 (196 total cw)
    (7, "L"): (2, 78, 0, 0),
    (7, "M"): (4, 31, 0, 0),
    (7, "Q"): (2, 14, 4, 15),
    (7, "H"): (4, 13, 1, 14),
    # Version 8 (242 total cw)
    (8, "L"): (2, 97, 0, 0),
    (8, "M"): (2, 38, 2, 39),
    (8, "Q"): (4, 18, 2, 19),
    (8, "H"): (4, 14, 2, 15),
    # Version 9 (292 total cw)
    (9, "L"): (2, 116, 0, 0),
    (9, "M"): (3, 36, 2, 37),
    (9, "Q"): (4, 16, 4, 17),
    (9, "H"): (4, 12, 4, 13),
    # Version 10 (346 total cw)
    (10, "L"): (2, 68, 2, 69),
    (10, "M"): (4, 43, 1, 44),
    (10, "Q"): (6, 19, 2, 20),
    (10, "H"): (6, 15, 2, 16),
}

_EC_BITS_TO_LEVEL: dict[int, str] = {
    0b01: "L",
    0b00: "M",
    0b11: "Q",
    0b10: "H",
}

_ALPHANUMERIC_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

_ECI_CHARSET_MAP: dict[int, str] = {
    0: "cp437",
    1: "iso-8859-1",
    2: "cp437",
    3: "iso-8859-1",
    4: "iso-8859-2",
    5: "iso-8859-3",
    6: "iso-8859-4",
    7: "iso-8859-5",
    8: "iso-8859-6",
    9: "iso-8859-7",
    10: "iso-8859-8",
    11: "iso-8859-9",
    13: "iso-8859-11",
    15: "iso-8859-13",
    16: "iso-8859-14",
    17: "iso-8859-15",
    18: "iso-8859-16",
    20: "shift_jis",
    21: "cp1250",
    22: "cp1251",
    23: "cp1252",
    24: "cp1256",
    25: "utf-16-be",
    26: "utf-8",
    27: "ascii",
    28: "big5",
    29: "gb18030",
    30: "euc_kr",
    899: "latin-1",
}


def _encode_format_bits(data5: int) -> int:
    rem = data5 << 10
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= 0x537 << i
    return ((data5 << 10) | rem) ^ 0x5412


# Предвычисленная таблица всех 32 кодовых слов Format Information (BCH(15,5) XOR 0x5412)
_FORMAT_CODEWORDS: tuple[tuple[int, str, int], ...] = tuple(
    (
        _encode_format_bits(d5),
        _EC_BITS_TO_LEVEL[(d5 >> 3) & 0b11],
        d5 & 0b111,
    )
    for d5 in range(32)
)

# Уровень 1 — внешние QR-API и JS-конструкторы
_JS_QR_PATTERNS: tuple[re.Pattern[str], ...] = (
    # new QRCode(el, "https://...")
    re.compile(
        r"""\bnew\s+QRCode\s*\(\s*[^,(){}\n]{1,120},\s*(['"`])((?:https?://|otpauth://|tg://|wc:)[^'"`\s]{3,1024})\1""",
        re.IGNORECASE,
    ),
    # new QRCode(el, { ... text: "https://..." })
    re.compile(
        r"""\bnew\s+QRCode\s*\(\s*[^,(){}\n]{1,120},\s*\{[^{}]{0,600}?\btext\s*:\s*(['"`])([^'"`]{4,1024})\1""",
        re.IGNORECASE | re.DOTALL,
    ),
    # QRCode.toDataURL("https://...") / QRCode.toCanvas(el, "https://...") / QRCode.toString("https://...")
    re.compile(
        r"""\bQRCode\s*\.\s*(?:toDataURL|toCanvas|toString)\s*\(\s*(?:[^,(){}\n]{1,120},\s*)?(['"`])([^'"`]{4,1024})\1""",
        re.IGNORECASE,
    ),
    # new QRious({ ... value: "https://..." })
    re.compile(
        r"""\bnew\s+QRious\s*\(\s*\{[^{}]{0,600}?\bvalue\s*:\s*(['"`])([^'"`]{4,1024})\1""",
        re.IGNORECASE | re.DOTALL,
    ),
    # kjua({ ... text: "https://..." })
    re.compile(
        r"""\bkjua\s*\(\s*\{[^{}]{0,600}?\btext\s*:\s*(['"`])([^'"`]{4,1024})\1""",
        re.IGNORECASE | re.DOTALL,
    ),
    # $(...).qrcode("https://...") or .qrcode({ ... text: "https://..." })
    re.compile(
        r"""\.\s*qrcode\s*\(\s*(?:\{[^{}]{0,600}?\btext\s*:\s*)?(['"`])([^'"`]{4,1024})\1""",
        re.IGNORECASE | re.DOTALL,
    ),
)

_EMBEDDED_URL_RE = re.compile(
    r"""((?:https?|otpauth|tg)://[^\s"'<>]+|wc:[0-9a-fA-F-]{8,}@?\d*[^\s"'<>]*)""",
    re.IGNORECASE,
)
_BARE_DOMAIN_URL_RE = re.compile(
    r"""^(?:www\.)?([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,24})+)(?:[/?#][^\s]*)?$"""
)

_SVG_PATH_TOKEN_RE = re.compile(
    r"[MmLlHhVvZzCcSsQqTtAa]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?"
)
_CSS_RULE_SIMPLE_RE = re.compile(r"([^{}@]+)\{([^{}]+)\}")
_CSS_BG_DECL_RE = re.compile(
    r"(?:^|;)\s*background(?:-color)?\s*:\s*([^;!]+)",
    re.IGNORECASE,
)
_HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3,8})$")
_RGB_COLOR_RE = re.compile(
    r"^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*([0-9.]+))?\s*\)$",
    re.IGNORECASE,
)
_QR_HINT_IMG_RE = re.compile(r"(?:qr|quish|2fa|auth|scan|login|verify|code)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class DecodedQrItem:
    raw_payload: str
    normalized_url: str
    is_http_url: bool
    source_kind: str
    is_sensitive_one_time: bool
    redacted_url: str


@dataclass
class QrExtractionResult:
    items: list[DecodedQrItem] = field(default_factory=list)
    http_urls: list[str] = field(default_factory=list)
    external_image_candidates: list[str] = field(default_factory=list)
    has_canvas_element: bool = False


def is_zxing_available() -> bool:
    """Проверяет доступность опционального колеса zxingcpp (Уровень 4)."""
    activate_managed_accelerators()
    return importlib.util.find_spec("zxingcpp") is not None


def is_official_app_store_url(raw_url: str) -> bool:
    try:
        host = (urllib.parse.urlsplit((raw_url or "").strip()).hostname or "").lower().rstrip(".")
    except Exception:
        return False
    return host in OFFICIAL_APP_STORE_HOSTS


def is_qr_one_time_or_sensitive_url(raw_url: str) -> bool:
    """
    Определяет одноразовые/чувствительные ссылки из QR-кодов (сессии входа, pairing, токены),
    которые нельзя запрашивать сетевым GET-запросом, чтобы не сжечь или не подтвердить токен.
    """
    s = (raw_url or "").strip()
    if not s:
        return False
    parsed = urllib.parse.urlsplit(s)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return True
    if is_one_time_or_sensitive_url(s):
        return True
    path_low = (parsed.path or "").lower()
    if any(m in path_low for m in _SENSITIVE_QR_PATH_MARKERS):
        return True
    if parsed.query:
        for k, _v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            if k.strip().lower() in _ALL_SENSITIVE_QR_KEYS:
                return True
    return False


def _redact_query_like_string(raw_qs: str) -> str:
    if not raw_qs:
        return ""
    pairs = urllib.parse.parse_qsl(raw_qs, keep_blank_values=True)
    if not pairs:
        return raw_qs
    out_parts: list[str] = []
    any_redacted = False
    for k, v in pairs:
        k_clean = k.strip().lower()
        safe_k = urllib.parse.quote(k, safe="-_.~")
        if k_clean in _ALL_SENSITIVE_QR_KEYS:
            out_parts.append(f"{safe_k}=[REDACTED]")
            any_redacted = True
        else:
            safe_v = urllib.parse.quote(v, safe="-_.~:/")
            out_parts.append(f"{safe_k}={safe_v}" if v or "=" in raw_qs else safe_k)
    return "&".join(out_parts) if any_redacted else raw_qs


def redact_sensitive_url_for_evidence(raw_url: str) -> str:
    """
    Маскирует секретные query/fragment-параметры (?token=[REDACTED]) и удаляет userinfo
    перед сохранением декодированного QR URL в Finding.evidence и scans_history.db.
    """
    s = (raw_url or "").strip()
    if not s:
        return ""
    try:
        parsed = urllib.parse.urlsplit(s)
    except Exception:
        return s[:260]

    netloc = parsed.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]

    redacted_query = _redact_query_like_string(parsed.query)
    redacted_frag = _redact_query_like_string(parsed.fragment) if "=" in parsed.fragment else parsed.fragment

    rebuilt = urllib.parse.urlunsplit(
        (
            parsed.scheme,
            netloc,
            parsed.path,
            redacted_query,
            redacted_frag,
        )
    )
    return rebuilt[:260]


def normalize_qr_payload_url(raw_payload: str) -> tuple[str, bool]:
    """
    Извлекает и нормализует URL из декодированной строки QR-кода.
    Возвращает (normalized_url, is_http_url). Корректно обрабатывает UPPERCASE URL
    из Alphanumeric-режима QR (например, 'HTTPS://EXAMPLE.COM/AUTH').
    """
    text = (raw_payload or "").strip()
    if not text:
        return "", False

    m_url = _EMBEDDED_URL_RE.search(text)
    candidate = m_url.group(1).rstrip(").,;\"'>]") if m_url else text

    low = candidate.lower()
    if low.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(candidate)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if not host:
            return "", False
        # Если весь URL пришёл из QR Alphanumeric mode в ВЕРХНЕМ регистре (без строчных букв),
        # приводим scheme и netloc к нижнему регистру, сохраняя путь/query (или снижая, если нет query)
        netloc = parsed.netloc
        if "@" in netloc:
            userinfo, hostport = netloc.rsplit("@", 1)
            netloc = f"{userinfo}@{hostport.lower()}"
        else:
            netloc = netloc.lower()
        norm = urllib.parse.urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, parsed.fragment))
        return norm, True

    if low.startswith(("otpauth://", "tg://", "wc:", "javascript:", "data:", "mailto:", "tel:", "sms:")):
        scheme_sep = ":"
        prefix, rest = candidate.split(scheme_sep, 1)
        return f"{prefix.lower()}:{rest}", False

    if " " not in candidate and _BARE_DOMAIN_URL_RE.match(candidate):
        with_https = "https://" + candidate
        parsed = urllib.parse.urlsplit(with_https)
        if parsed.hostname:
            norm = urllib.parse.urlunsplit(
                ("https", parsed.netloc.lower(), parsed.path or "/", parsed.query, parsed.fragment)
            )
            return norm, True

    return "", False


def build_decoded_qr_item(raw_payload: str, source_kind: str) -> Optional[DecodedQrItem]:
    payload = (raw_payload or "").strip()
    if not payload:
        return None
    norm_url, is_http = normalize_qr_payload_url(payload)
    if not norm_url:
        return None
    is_sens = is_qr_one_time_or_sensitive_url(norm_url)
    redacted = redact_sensitive_url_for_evidence(norm_url)
    return DecodedQrItem(
        raw_payload=payload[:1024],
        normalized_url=norm_url[:2048],
        is_http_url=is_http,
        source_kind=source_kind,
        is_sensitive_one_time=is_sens,
        redacted_url=redacted,
    )


# =====================================================================
# Уровень 1 — Статическое извлечение из QR-API и JS-конструкторов (0 мс)
# =====================================================================


def extract_qr_api_payload(raw_src: str) -> Optional[str]:
    """Распознаёт внешние сервисы генерации QR-кодов и извлекает целевой параметр без сетевого запроса."""
    s = _html.unescape((raw_src or "").strip())
    if not s or s.startswith("data:"):
        return None
    if s.startswith("//"):
        s = "https:" + s
    try:
        parsed = urllib.parse.urlsplit(s)
    except Exception:
        return None

    host = (parsed.hostname or "").lower().rstrip(".")
    path_low = (parsed.path or "").lower()
    if not host:
        return None

    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

    def _first_param(*names: str) -> Optional[str]:
        for name in names:
            for k, vals in qs.items():
                if k.lower() == name and vals:
                    val = urllib.parse.unquote(vals[0]).strip()
                    if val:
                        return val
        return None

    if host in {"api.qrserver.com", "goqr.me"} and "create-qr-code" in path_low:
        return _first_param("data")

    if host in {"chart.googleapis.com", "chart.apis.google.com"} and path_low.startswith("/chart"):
        cht = (_first_param("cht") or "").lower()
        if cht == "qr":
            return _first_param("chl")

    if host == "quickchart.io" or host.endswith(".quickchart.io"):
        if path_low.startswith("/qr"):
            return _first_param("text", "chl", "data")
        if path_low.startswith("/chart") and (_first_param("cht") or "").lower() == "qr":
            return _first_param("chl", "text")

    if host == "qrtag.net" or host.endswith(".qrtag.net"):
        if "/api/qr" in path_low:
            return _first_param("url", "data", "text")

    if host == "qrcode.tec-it.com" and "/api/qrcode" in path_low:
        return _first_param("data")

    if host == "api.mimfa.net" and "qrcode" in path_low:
        return _first_param("value", "data", "text")

    return None


def extract_js_qr_payloads(scripts_and_html: list[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for blob in scripts_and_html:
        if not blob:
            continue
        scan_slice = blob[:400_000]
        for pattern in _JS_QR_PATTERNS:
            for m in pattern.finditer(scan_slice):
                raw_val = m.group(2).strip()
                if raw_val and raw_val not in seen:
                    seen.add(raw_val)
                    found.append(raw_val)
    return found


# =====================================================================
# Уровень 2 — ISO/IEC 18004 декодер матрицы V1–V10 (с деинтерливингом и ECI)
# =====================================================================


def _has_finder_at_corner(matrix: list[list[bool]], r0: int, c0: int) -> bool:
    for dr in range(7):
        row = matrix[r0 + dr]
        for dc in range(7):
            dist = max(abs(dr - 3), abs(dc - 3))
            expected_dark = dist in (0, 1, 3)
            if bool(row[c0 + dc]) != expected_dark:
                return False
    return True


def _rotate_matrix_90_cw(matrix: list[list[bool]]) -> list[list[bool]]:
    n = len(matrix)
    return [[matrix[n - 1 - r][c] for r in range(n)] for c in range(n)]


def _transpose_matrix(matrix: list[list[bool]]) -> list[list[bool]]:
    n = len(matrix)
    return [[matrix[r][c] for r in range(n)] for c in range(n)]


def _invert_matrix(matrix: list[list[bool]]) -> list[list[bool]]:
    return [[not cell for cell in row] for row in matrix]


def _orient_matrix_by_finders(matrix: list[list[bool]]) -> list[list[bool]]:
    n = len(matrix)
    cur = matrix
    for _ in range(4):
        tl = _has_finder_at_corner(cur, 0, 0)
        tr = _has_finder_at_corner(cur, 0, n - 7)
        bl = _has_finder_at_corner(cur, n - 7, 0)
        br = _has_finder_at_corner(cur, n - 7, n - 7)
        if tl and tr and bl and not br:
            return cur
        cur = _rotate_matrix_90_cw(cur)
    return matrix


def _read_format_info_bits(matrix: list[list[bool]]) -> tuple[int, int]:
    n = len(matrix)
    # Copy 1 around Top-Left (bit 0 at (0,8) ... bit 14 at (8,0))
    copy1_coords = [
        (0, 8),
        (1, 8),
        (2, 8),
        (3, 8),
        (4, 8),
        (5, 8),
        (7, 8),
        (8, 8),
        (8, 7),
        (8, 5),
        (8, 4),
        (8, 3),
        (8, 2),
        (8, 1),
        (8, 0),
    ]
    bits1 = 0
    for bit_idx, (r, c) in enumerate(copy1_coords):
        if matrix[r][c]:
            bits1 |= 1 << bit_idx

    # Copy 2 split across Top-Right (bits 0..7) and Bottom-Left (bits 8..14)
    bits2 = 0
    for bit_idx in range(8):
        if matrix[8][n - 1 - bit_idx]:
            bits2 |= 1 << bit_idx
    for bit_idx in range(8, 15):
        if matrix[n - 15 + bit_idx][8]:
            bits2 |= 1 << bit_idx

    return bits1, bits2


def _decode_format_info(matrix: list[list[bool]]) -> Optional[tuple[str, int]]:
    bits1, bits2 = _read_format_info_bits(matrix)
    best_match: Optional[tuple[int, str, int]] = None
    for candidate_bits in (bits1, bits2):
        for cw_bits, ec_level, mask_id in _FORMAT_CODEWORDS:
            dist = (candidate_bits ^ cw_bits).bit_count()
            if dist <= 3 and (best_match is None or dist < best_match[0]):
                best_match = (dist, ec_level, mask_id)
                if dist == 0:
                    return ec_level, mask_id
    if best_match is not None:
        return best_match[1], best_match[2]
    return None


def _build_function_mask(version: int) -> list[list[bool]]:
    n = 17 + 4 * version
    func = [[False] * n for _ in range(n)]

    # 3 поисковых узора + разделители + области Format Info + Dark Module
    for r in range(9):
        for c in range(9):
            func[r][c] = True
    for r in range(9):
        for c in range(n - 8, n):
            func[r][c] = True
    for r in range(n - 8, n):
        for c in range(9):
            func[r][c] = True

    # Полосы синхронизации (Timing patterns)
    for i in range(n):
        func[6][i] = True
        func[i][6] = True

    # Выравнивающие узоры (Alignment patterns) 5x5 для V2..V10
    centers = _ALIGNMENT_CENTERS.get(version, ())
    for ar in centers:
        for ac in centers:
            if (ar <= 8 and ac <= 8) or (ar <= 8 and ac >= n - 8) or (ar >= n - 8 and ac <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    func[ar + dr][ac + dc] = True

    # Области Version Info (6x3 и 3x6) для V7..V10
    if version >= 7:
        for r in range(6):
            for c in range(n - 11, n - 8):
                func[r][c] = True
        for r in range(n - 11, n - 8):
            for c in range(6):
                func[r][c] = True

    return func


def _mask_bit(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2 + (r * c) % 3) % 2) == 0
    return (((r + c) % 2 + (r * c) % 3) % 2) == 0


def _extract_raw_codewords(matrix: list[list[bool]], version: int, mask_id: int) -> list[int]:
    n = len(matrix)
    func = _build_function_mask(version)
    bits: list[int] = []

    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        row_iter = range(n - 1, -1, -1) if upward else range(n)
        for r in row_iter:
            for c in (col, col - 1):
                if not func[r][c]:
                    unmasked = bool(matrix[r][c]) ^ _mask_bit(mask_id, r, c)
                    bits.append(1 if unmasked else 0)
        upward = not upward
        col -= 2

    codewords: list[int] = []
    full_bytes = len(bits) // 8
    for idx in range(full_bytes):
        base = idx * 8
        val = 0
        for b in range(8):
            val = (val << 1) | bits[base + b]
        codewords.append(val)
    return codewords


def _deinterleave_data_codewords(
    raw_codewords: list[int],
    version: int,
    ec_level: str,
) -> Optional[bytes]:
    spec = _QR_BLOCK_TABLE.get((version, ec_level))
    if spec is None:
        return None
    num_g1, data_g1, num_g2, data_g2 = spec
    total_blocks = num_g1 + num_g2
    total_data = num_g1 * data_g1 + num_g2 * data_g2
    if total_blocks < 1 or len(raw_codewords) < total_data:
        return None

    if total_blocks == 1:
        return bytes(raw_codewords[:total_data])

    block_lengths = [data_g1] * num_g1 + [data_g2] * num_g2
    blocks: list[bytearray] = [bytearray() for _ in range(total_blocks)]
    max_data_len = max(block_lengths)
    pos = 0
    for col_idx in range(max_data_len):
        for blk_idx in range(total_blocks):
            if col_idx < block_lengths[blk_idx]:
                if pos >= len(raw_codewords):
                    return None
                blocks[blk_idx].append(raw_codewords[pos])
                pos += 1

    return b"".join(bytes(b) for b in blocks)


class _BitReader:
    __slots__ = ("_data", "_bit_len", "_pos")

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._bit_len = len(data) * 8
        self._pos = 0

    @property
    def remaining(self) -> int:
        return self._bit_len - self._pos

    def read(self, count: int) -> Optional[int]:
        if count < 0 or self._pos + count > self._bit_len:
            return None
        val = 0
        for _ in range(count):
            byte_idx = self._pos >> 3
            bit_idx = 7 - (self._pos & 7)
            val = (val << 1) | ((self._data[byte_idx] >> bit_idx) & 1)
            self._pos += 1
        return val


def _read_eci_assignment(reader: _BitReader) -> Optional[int]:
    b1 = reader.read(8)
    if b1 is None:
        return None
    if (b1 & 0x80) == 0:
        return b1 & 0x7F
    if (b1 & 0xC0) == 0x80:
        b2 = reader.read(8)
        return None if b2 is None else (((b1 & 0x3F) << 8) | b2)
    if (b1 & 0xE0) == 0xC0:
        b23 = reader.read(16)
        return None if b23 is None else (((b1 & 0x1F) << 16) | b23)
    return None


def _decode_numeric_segment(reader: _BitReader, count: int) -> Optional[str]:
    out: list[str] = []
    rem = count
    while rem >= 3:
        grp = reader.read(10)
        if grp is None or grp >= 1000:
            return None
        out.append(f"{grp:03d}")
        rem -= 3
    if rem == 2:
        grp = reader.read(7)
        if grp is None or grp >= 100:
            return None
        out.append(f"{grp:02d}")
    elif rem == 1:
        grp = reader.read(4)
        if grp is None or grp >= 10:
            return None
        out.append(str(grp))
    return "".join(out)


def _decode_alphanumeric_segment(reader: _BitReader, count: int) -> Optional[str]:
    out: list[str] = []
    rem = count
    while rem >= 2:
        pair = reader.read(11)
        if pair is None or pair >= 2025:
            return None
        c1, c2 = divmod(pair, 45)
        out.append(_ALPHANUMERIC_CHARS[c1])
        out.append(_ALPHANUMERIC_CHARS[c2])
        rem -= 2
    if rem == 1:
        single = reader.read(6)
        if single is None or single >= 45:
            return None
        out.append(_ALPHANUMERIC_CHARS[single])
    return "".join(out)


def _decode_kanji_segment(reader: _BitReader, count: int) -> Optional[str]:
    raw = bytearray()
    for _ in range(count):
        val = reader.read(13)
        if val is None:
            return None
        assembled = ((val // 0xC0) << 8) | (val % 0xC0)
        assembled += 0x8140 if assembled < 0x1F00 else 0xC140
        raw.append((assembled >> 8) & 0xFF)
        raw.append(assembled & 0xFF)
    try:
        return raw.decode("shift_jis")
    except UnicodeDecodeError:
        return None


def _decode_byte_segment(reader: _BitReader, count: int, encoding: str) -> Optional[str]:
    raw_seg = bytearray()
    for _ in range(count):
        b = reader.read(8)
        if b is None:
            return None
        raw_seg.append(b)
    for enc in (encoding, "utf-8", "iso-8859-1"):
        try:
            return raw_seg.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return None


def _decode_data_mode_segment(
    reader: _BitReader,
    mode: int,
    version: int,
    encoding: str,
) -> Optional[str]:
    if mode == 0b0001:
        cnt = reader.read(10 if version <= 9 else 12)
        return None if cnt is None else _decode_numeric_segment(reader, cnt)
    if mode == 0b0010:
        cnt = reader.read(9 if version <= 9 else 11)
        return None if cnt is None else _decode_alphanumeric_segment(reader, cnt)
    if mode == 0b0100:
        cnt = reader.read(8 if version <= 9 else 16)
        return None if cnt is None else _decode_byte_segment(reader, cnt, encoding)
    if mode == 0b1000:
        cnt = reader.read(8 if version <= 9 else 10)
        return None if cnt is None else _decode_kanji_segment(reader, cnt)
    return None


def _decode_qr_bitstream(data_bytes: bytes, version: int) -> Optional[str]:
    reader = _BitReader(data_bytes)
    active_encoding = "utf-8"
    parts: list[str] = []

    while reader.remaining >= 4:
        mode = reader.read(4)
        if mode is None or mode == 0b0000:
            break
        if mode == 0b0111:
            eci_val = _read_eci_assignment(reader)
            if eci_val is None:
                return None
            active_encoding = _ECI_CHARSET_MAP.get(eci_val, "utf-8")
            continue
        if mode == 0b0101:
            continue
        if mode in (0b1001, 0b0011):
            if reader.read(8 if mode == 0b1001 else 16) is None:
                return None
            continue

        seg = _decode_data_mode_segment(reader, mode, version, active_encoding)
        if seg is None:
            return None
        parts.append(seg)

    result = "".join(parts)
    return result if result else None


def _decode_single_oriented_matrix(matrix: list[list[bool]]) -> Optional[str]:
    n = len(matrix)
    version = (n - 17) // 4
    oriented = _orient_matrix_by_finders(matrix)
    fmt = _decode_format_info(oriented)
    if fmt is None:
        return None
    ec_level, mask_id = fmt
    raw_cw = _extract_raw_codewords(oriented, version, mask_id)
    data_bytes = _deinterleave_data_codewords(raw_cw, version, ec_level)
    if data_bytes is None:
        return None
    return _decode_qr_bitstream(data_bytes, version)


def decode_qr_matrix(matrix: list[list[bool]]) -> Optional[str]:
    """
    Декодирует булеву матрицу N×N (N in {21, 25, ..., 57}, V1–V10) по стандарту ISO/IEC 18004.
    Автоматически обрабатывает поворот, инверсию цвета (белым по чёрному) и зеркальное отражение.
    """
    if not matrix:
        return None
    n = len(matrix)
    if n < 21 or n > 57 or (n - 17) % 4 != 0:
        return None
    if any(len(row) != n for row in matrix):
        return None

    variants = (
        matrix,
        _invert_matrix(matrix),
        _transpose_matrix(matrix),
        _transpose_matrix(_invert_matrix(matrix)),
    )
    for cand in variants:
        decoded = _decode_single_oriented_matrix(cand)
        if decoded:
            return decoded
    return None


# =====================================================================
# Растровый поиск Finder Patterns и сэмплирование матрицы (PNG / BMP / ICO)
# =====================================================================


def _compute_otsu_threshold(luma_rows: list[list[float]]) -> Optional[float]:
    hist = [0] * 256
    total = 0
    min_v = 255
    max_v = 0
    for row in luma_rows:
        for val in row:
            iv = max(0, min(255, int(round(val))))
            hist[iv] += 1
            total += 1
            if iv < min_v:
                min_v = iv
            if iv > max_v:
                max_v = iv

    if total == 0 or max_v - min_v < 16:
        return None

    sum_all = sum(i * hist[i] for i in range(256))
    sum_b = 0.0
    w_b = 0
    max_var = -1.0
    best_t = (min_v + max_v) / 2.0

    for t in range(256):
        w_b += hist[t]
        if w_b == 0:
            continue
        w_f = total - w_b
        if w_f == 0:
            break
        sum_b += t * hist[t]
        m_b = sum_b / w_b
        m_f = (sum_all - sum_b) / w_f
        between = float(w_b) * float(w_f) * ((m_b - m_f) ** 2)
        if between > max_var:
            max_var = between
            best_t = float(t) + 0.5

    return best_t


def _is_finder_ratio(counts: list[int] | tuple[int, ...]) -> tuple[bool, float]:
    d1, l1, d2, l2, d3 = counts
    if min(d1, l1, d2, l2, d3) <= 0:
        return False, 0.0
    total = d1 + l1 + d2 + l2 + d3
    if total < 7:
        return False, 0.0
    unit = total / 7.0
    tol = unit * 0.62
    ok = (
        abs(d1 - unit) <= tol
        and abs(l1 - unit) <= tol
        and abs(d2 - 3.0 * unit) <= 3.0 * tol
        and abs(l2 - unit) <= tol
        and abs(d3 - unit) <= tol
    )
    return ok, unit


def _vertical_finder_check(
    dark: list[list[bool]],
    start_y: int,
    cx: int,
    max_side: int,
    h_unit: float,
) -> Optional[tuple[float, float]]:
    height = len(dark)
    if cx < 0 or cx >= len(dark[0]) or not dark[start_y][cx]:
        return None

    # Center dark run (d2)
    y_up = start_y
    while y_up >= 0 and dark[y_up][cx]:
        y_up -= 1
    y_dn = start_y
    while y_dn < height and dark[y_dn][cx]:
        y_dn += 1
    d2 = y_dn - y_up - 1
    if d2 > max_side:
        return None

    # Upper light run (l1) & upper dark run (d1)
    u1 = y_up
    while u1 >= 0 and not dark[u1][cx] and (y_up - u1) <= max_side:
        u1 -= 1
    l1 = y_up - u1
    u0 = u1
    while u0 >= 0 and dark[u0][cx] and (u1 - u0) <= max_side:
        u0 -= 1
    d1 = u1 - u0

    # Lower light run (l2) & lower dark run (d3)
    b1 = y_dn
    while b1 < height and not dark[b1][cx] and (b1 - y_dn) <= max_side:
        b1 += 1
    l2 = b1 - y_dn
    b2 = b1
    while b2 < height and dark[b2][cx] and (b2 - b1) <= max_side:
        b2 += 1
    d3 = b2 - b1

    ok, v_unit = _is_finder_ratio((d1, l1, d2, l2, d3))
    if not ok or abs(v_unit - h_unit) > max(h_unit, v_unit) * 0.4:
        return None

    cy = (u0 + 1) + d1 + l1 + (d2 / 2.0) - 0.5
    return cy, (h_unit + v_unit) / 2.0


def _find_finder_centers(dark: list[list[bool]]) -> list[tuple[float, float, float]]:
    height = len(dark)
    width = len(dark[0]) if height else 0
    if width < 21 or height < 21:
        return []

    max_side = max(width, height)
    clusters: list[list[float]] = []  # [sum_x, sum_y, sum_u, count]

    for y in range(height):
        row = dark[y]
        runs: list[tuple[bool, int, int]] = []
        cur_val = row[0]
        run_start = 0
        for x in range(1, width):
            if row[x] != cur_val:
                runs.append((cur_val, run_start, x - run_start))
                cur_val = row[x]
                run_start = x
        runs.append((cur_val, run_start, width - run_start))

        for r_idx in range(len(runs) - 4):
            if not runs[r_idx][0]:
                continue
            counts = (
                runs[r_idx][2],
                runs[r_idx + 1][2],
                runs[r_idx + 2][2],
                runs[r_idx + 3][2],
                runs[r_idx + 4][2],
            )
            ok, h_unit = _is_finder_ratio(counts)
            if not ok:
                continue
            cx = runs[r_idx][1] + counts[0] + counts[1] + (counts[2] / 2.0) - 0.5
            cx_i = max(0, min(width - 1, int(round(cx))))
            v_res = _vertical_finder_check(dark, y, cx_i, max_side, h_unit)
            if v_res is None:
                continue
            cy, avg_u = v_res
            merged = False
            for cl in clusters:
                 cl_x = cl[0] / cl[3]
                 cl_y = cl[1] / cl[3]
                 cl_u = cl[2] / cl[3]
                 if math.hypot(cx - cl_x, cy - cl_y) <= max(2.5, cl_u * 2.5):
                     cl[0] += cx
                     cl[1] += cy
                     cl[2] += avg_u
                     cl[3] += 1.0
                     merged = True
                     break
            if not merged:
                clusters.append([cx, cy, avg_u, 1.0])

    clusters.sort(key=lambda item: item[3], reverse=True)
    return [(c[0] / c[3], c[1] / c[3], c[2] / c[3]) for c in clusters[:8]]


def _order_finder_triad(
    centers: list[tuple[float, float, float]],
) -> Optional[tuple[tuple[float, float, float], tuple[float, float, float], tuple[float, float, float]]]:
    if len(centers) < 3:
        return None
    best_score = float("inf")
    best_triad = None

    lim = min(len(centers), 6)
    for i in range(lim):
        for j in range(lim):
            if j == i:
                continue
            for k in range(lim):
                if k in (i, j):
                    continue
                p_tl, p_tr, p_bl = centers[i], centers[j], centers[k]
                vx1, vy1 = p_tr[0] - p_tl[0], p_tr[1] - p_tl[1]
                vx2, vy2 = p_bl[0] - p_tl[0], p_bl[1] - p_tl[1]
                d1 = math.hypot(vx1, vy1)
                d2 = math.hypot(vx2, vy2)
                if d1 < 10.0 or d2 < 10.0:
                    continue
                len_diff = abs(d1 - d2) / max(d1, d2)
                if len_diff > 0.22:
                    continue
                cos_angle = abs((vx1 * vx2 + vy1 * vy2) / (d1 * d2))
                if cos_angle > 0.25:
                    continue
                # Cross product > 0 в экранных координатах (ось Y вниз): TR справа, BL снизу от TL
                cross = vx1 * vy2 - vy1 * vx2
                if cross <= 0:
                    continue
                u_mean = (p_tl[2] + p_tr[2] + p_bl[2]) / 3.0
                u_spread = (
                    max(abs(p_tl[2] - u_mean), abs(p_tr[2] - u_mean), abs(p_bl[2] - u_mean)) / max(u_mean, 0.5)
                )
                score = len_diff + cos_angle + u_spread
                if score < best_score:
                    best_score = score
                    best_triad = (p_tl, p_tr, p_bl)

    return best_triad


def _sample_module_dark(
    dark: list[list[bool]],
    px: float,
    py: float,
    pitch: float,
) -> bool:
    h = len(dark)
    w = len(dark[0])
    if pitch < 3.5:
        ix = max(0, min(w - 1, int(round(px))))
        iy = max(0, min(h - 1, int(round(py))))
        return dark[iy][ix]

    delta = max(0.5, pitch * 0.2)
    votes = 0
    for dy in (-delta, 0.0, delta):
        iy = max(0, min(h - 1, int(round(py + dy))))
        row = dark[iy]
        for dx in (-delta, 0.0, delta):
            ix = max(0, min(w - 1, int(round(px + dx))))
            if row[ix]:
                votes += 1
    return votes >= 5


def _decode_from_binary_grid(dark: list[list[bool]]) -> Optional[str]:
    h = len(dark)
    w = len(dark[0]) if h else 0
    if w < 21 or h < 21:
        return None

    centers = _find_finder_centers(dark)
    triad = _order_finder_triad(centers)
    if triad is not None:
        tl, tr, bl = triad
        span_x = math.hypot(tr[0] - tl[0], tr[1] - tl[1])
        span_y = math.hypot(bl[0] - tl[0], bl[1] - tl[1])
        avg_span = (span_x + span_y) / 2.0
        avg_unit = max(0.8, (tl[2] + tr[2] + bl[2]) / 3.0)
        est_n = round(avg_span / avg_unit) + 7

        cand_versions = sorted(
            range(1, 11),
            key=lambda v: abs((17 + 4 * v) - est_n),
        )[:4]

        for ver in cand_versions:
            n = 17 + 4 * ver
            denom = float(n - 7)
            ux_c = (tr[0] - tl[0]) / denom
            uy_c = (tr[1] - tl[1]) / denom
            ux_r = (bl[0] - tl[0]) / denom
            uy_r = (bl[1] - tl[1]) / denom
            pitch = (math.hypot(ux_c, uy_c) + math.hypot(ux_r, uy_r)) / 2.0

            matrix: list[list[bool]] = []
            for r in range(n):
                row_vals: list[bool] = []
                dr = r - 3.0
                for c in range(n):
                    dc = c - 3.0
                    px = tl[0] + dc * ux_c + dr * ux_r
                    py = tl[1] + dc * uy_c + dr * uy_r
                    row_vals.append(_sample_module_dark(dark, px, py, pitch))
                matrix.append(row_vals)

            decoded = decode_qr_matrix(matrix)
            if decoded:
                return decoded

    # Fallback по плотному bounding-box (для 1px/модуль мини-PNG и равномерных сеток)
    min_x, min_y = w, h
    max_x, max_y = -1, -1
    for y in range(h):
        row = dark[y]
        for x in range(w):
            if row[x]:
                if x < min_x:
                    min_x = x
                if x > max_x:
                    max_x = x
                if y < min_y:
                    min_y = y
                if y > max_y:
                    max_y = y

    box_w = max_x - min_x + 1
    box_h = max_y - min_y + 1
    if box_w >= 21 and box_h >= 21 and 0.85 <= (box_w / box_h) <= 1.18:
        for ver in range(1, 11):
            n = 17 + 4 * ver
            if box_w < n or box_h < n:
                continue
            # Проверяем делимость с малым остатком (ровные целочисленные модули)
            rem_w = box_w / n
            rem_h = box_h / n
            if abs(rem_w - round(rem_w)) > 0.12 or abs(rem_h - round(rem_h)) > 0.12:
                continue
            pitch = (rem_w + rem_h) / 2.0
            matrix = [
                [
                    _sample_module_dark(
                        dark,
                        min_x + (c + 0.5) * rem_w - 0.5,
                        min_y + (r + 0.5) * rem_h - 0.5,
                        pitch,
                    )
                    for c in range(n)
                ]
                for r in range(n)
            ]
            decoded = decode_qr_matrix(matrix)
            if decoded:
                return decoded

    return None


def decode_qr_from_luminance(
    width: int,
    height: int,
    luma_rows: list[list[float]],
) -> Optional[str]:
    if width < 21 or height < 21 or width > MAX_QR_RASTER_DIMENSION or height > MAX_QR_RASTER_DIMENSION:
        return None
    thresh = _compute_otsu_threshold(luma_rows)
    if thresh is None:
        return None

    for invert in (False, True):
        dark = (
            [[val > thresh for val in row] for row in luma_rows]
            if invert
            else [[val <= thresh for val in row] for row in luma_rows]
        )
        decoded = _decode_from_binary_grid(dark)
        if decoded:
            return decoded
    return None


def _decode_with_zxing_fallback(
    raw_bytes: bytes,
    decoded_luma: Optional[tuple[int, int, list[list[float]]]],
) -> Optional[str]:
    """Уровень 4 (опциональный): декодирование V11–V40, QR с логотипами и JPEG через zxingcpp."""
    if not is_zxing_available():
        return None
    try:
        import zxingcpp  # type: ignore[import-not-found]

        if decoded_luma is not None:
            w, h, luma_rows = decoded_luma
            gray = bytes(
                max(0, min(255, int(round(val))))
                for row in luma_rows
                for val in row
            )
            mv = memoryview(gray).cast("B", shape=(h, w))
            barcodes = zxingcpp.read_barcodes(mv)
            for bc in barcodes:
                txt = getattr(bc, "text", "") or ""
                if txt.strip():
                    return str(txt).strip()

        if importlib.util.find_spec("PIL") is not None:
            import io
            from PIL import Image  # type: ignore[import-not-found]

            with Image.open(io.BytesIO(raw_bytes)) as im:
                if im.width <= 2048 and im.height <= 2048:
                    barcodes = zxingcpp.read_barcodes(im.convert("L"))
                    for bc in barcodes:
                        txt = getattr(bc, "text", "") or ""
                        if txt.strip():
                            return str(txt).strip()
    except Exception:
        return None
    return None


def decode_qr_image_bytes(
    raw_bytes: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_RASTER_BYTES,
) -> Optional[str]:
    """Декодирует растровый PNG/BMP/ICO (Уровень 2) или SVG-байты, с опциональным fallback на zxingcpp (Уровень 4)."""
    if not raw_bytes or len(raw_bytes) > max_bytes:
        return None

    trimmed = raw_bytes.lstrip()
    if trimmed.startswith(b"\xef\xbb\xbf"):
        trimmed = trimmed[3:].lstrip()
    if trimmed[:256].lower().startswith((b"<svg", b"<?xml")):
        try:
            svg_txt = trimmed.decode("utf-8", errors="replace")
        except Exception:
            svg_txt = ""
        if "<svg" in svg_txt.lower():
            return decode_qr_from_svg_text(svg_txt)

    decoded_luma = decode_raster_luminance(
        raw_bytes,
        max_bytes=max_bytes,
        max_dimension=MAX_QR_RASTER_DIMENSION,
        prefer_largest_ico=True,
    )
    if decoded_luma is not None:
        w, h, luma_rows = decoded_luma
        res = decode_qr_from_luminance(w, h, luma_rows)
        if res:
            return res

    return _decode_with_zxing_fallback(raw_bytes, decoded_luma)


def decode_data_uri_bytes(data_uri: str, *, max_bytes: int = DEFAULT_MAX_RASTER_BYTES) -> Optional[bytes]:
    s = (data_uri or "").strip()
    if not s or len(s) > MAX_QR_DATA_URI_CHARS or not s.lower().startswith("data:"):
        return None
    comma_idx = s.find(",")
    if comma_idx == -1:
        return None
    header = s[5:comma_idx].lower()
    payload = s[comma_idx + 1 :].strip()
    if ";base64" in header:
        compact = "".join(payload.split())
        if len(compact) > (max_bytes * 4) // 3 + 64:
            return None
        try:
            raw = base64.b64decode(compact, validate=False)
        except (binascii.Error, ValueError):
            return None
    else:
        raw = urllib.parse.unquote_to_bytes(payload)
    if not raw or len(raw) > max_bytes:
        return None
    return raw


# =====================================================================
# Векторный декодер <svg> (<rect> и <path d="..."> с поддержкой quiet zone)
# =====================================================================


def _classify_css_color_is_dark(raw_color: str) -> Optional[bool]:
    c = (raw_color or "").strip().lower()
    if not c:
        return None
    if c in {"none", "transparent", "white", "#fff", "#ffffff", "#ffff", "#ffffffff"}:
        return False
    if c in {"black", "currentcolor", "#000", "#000000", "#000f", "#000000ff", "navy", "darkblue"}:
        return True

    m_hex = _HEX_COLOR_RE.match(c)
    if m_hex:
        hx = m_hex.group(1)
        if len(hx) in (3, 4):
            r = int(hx[0] * 2, 16)
            g = int(hx[1] * 2, 16)
            b = int(hx[2] * 2, 16)
            a = int(hx[3] * 2, 16) if len(hx) == 4 else 255
        elif len(hx) in (6, 8):
            r = int(hx[0:2], 16)
            g = int(hx[2:4], 16)
            b = int(hx[4:6], 16)
            a = int(hx[6:8], 16) if len(hx) == 8 else 255
        else:
            return None
        if a < 64:
            return False
        luma = 0.299 * r + 0.587 * g + 0.114 * b
        return luma < 140.0

    m_rgb = _RGB_COLOR_RE.match(c)
    if m_rgb:
        r = min(255, int(m_rgb.group(1)))
        g = min(255, int(m_rgb.group(2)))
        b = min(255, int(m_rgb.group(3)))
        alpha_s = m_rgb.group(4)
        if alpha_s is not None:
            try:
                if float(alpha_s) < 0.25:
                    return False
            except ValueError:
                pass
        return (0.299 * r + 0.587 * g + 0.114 * b) < 140.0

    return None


def _extract_inline_style_prop(style_str: str, prop_names: tuple[str, ...]) -> str:
    if not style_str:
        return ""
    for part in style_str.split(";"):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        if k.strip().lower() in prop_names:
            return v.strip().split("!important")[0].strip()
    return ""


def _parse_svg_number(raw: str) -> Optional[float]:
    s = (raw or "").strip().lower()
    if not s or s.endswith("%"):
        return None
    for unit in ("px", "pt", "mm", "cm", "in"):
        if s.endswith(unit):
            s = s[: -len(unit)].strip()
            break
    try:
        return float(s)
    except ValueError:
        return None


@dataclass
class _SvgShapeData:
    filled_boxes: list[tuple[float, float, float, float]] = field(default_factory=list)
    polygons: list[list[tuple[float, float]]] = field(default_factory=list)
    strokes: list[tuple[float, float, float, float, float]] = field(default_factory=list)


def _record_closed_svg_poly(
    cur_poly: list[tuple[float, float]],
    is_filled: bool,
    out: _SvgShapeData,
) -> None:
    if not is_filled or len(cur_poly) < 3:
        return
    xs = [p[0] for p in cur_poly]
    ys = [p[1] for p in cur_poly]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)
    if max_x <= min_x or max_y <= min_y:
        return
    if len(cur_poly) <= 5 and all(
        (abs(px - min_x) < 1e-4 or abs(px - max_x) < 1e-4)
        and (abs(py - min_y) < 1e-4 or abs(py - max_y) < 1e-4)
        for px, py in cur_poly
    ):
        out.filled_boxes.append((min_x, min_y, max_x - min_x, max_y - min_y))
    else:
        out.polygons.append(list(cur_poly))


def _parse_svg_path_into_shapes(
    d_attr: str,
    *,
    is_filled: bool,
    is_stroked: bool,
    stroke_width: float,
    out: _SvgShapeData,
) -> None:
    tokens = _SVG_PATH_TOKEN_RE.findall(d_attr or "")
    if not tokens:
        return

    idx = 0
    n_tok = len(tokens)
    cmd = ""
    cx, cy = 0.0, 0.0
    start_x, start_y = 0.0, 0.0
    cur_poly: list[tuple[float, float]] = []

    def _next_float() -> Optional[float]:
        nonlocal idx
        if idx >= n_tok or tokens[idx][0].isalpha():
            return None
        val = float(tokens[idx])
        idx += 1
        return val

    while idx < n_tok:
        tok = tokens[idx]
        if tok[0].isalpha():
            cmd = tok
            idx += 1
            if cmd in ("Z", "z"):
                _record_closed_svg_poly(cur_poly, is_filled, out)
                cx, cy = start_x, start_y
                cur_poly = []
                continue

        cmd_low = cmd.lower()
        base_x = cx if cmd.islower() else 0.0
        base_y = cy if cmd.islower() else 0.0
        if cmd_low == "m":
            x, y = _next_float(), _next_float()
            if x is None or y is None:
                break
            cx, cy = base_x + x, base_y + y
            start_x, start_y = cx, cy
            cur_poly = [(cx, cy)]
            cmd = "l" if cmd == "m" else "L"
        elif cmd_low == "l":
            x, y = _next_float(), _next_float()
            if x is None or y is None:
                break
            nx, ny = base_x + x, base_y + y
            if is_stroked:
                out.strokes.append((cx, cy, nx, ny, stroke_width))
            cx, cy = nx, ny
            cur_poly.append((cx, cy))
        elif cmd_low == "h":
            delta = _next_float()
            if delta is None:
                break
            nx = base_x + delta
            if is_stroked:
                out.strokes.append((cx, cy, nx, cy, stroke_width))
            cx = nx
            cur_poly.append((cx, cy))
        elif cmd_low == "v":
            delta = _next_float()
            if delta is None:
                break
            ny = base_y + delta
            if is_stroked:
                out.strokes.append((cx, cy, cx, ny, stroke_width))
            cy = ny
            cur_poly.append((cx, cy))
        elif cmd_low in {"c", "s", "q", "t", "a"}:
            arity = {"c": 6, "s": 4, "q": 4, "t": 2, "a": 7}[cmd_low]
            vals = [_next_float() for _ in range(arity)]
            if any(v is None for v in vals):
                break
            cx = base_x + float(vals[-2])  # type: ignore[arg-type]
            cy = base_y + float(vals[-1])  # type: ignore[arg-type]
            cur_poly.append((cx, cy))
        else:
            idx += 1


def _point_in_polygon_evenodd(px: float, py: float, poly: list[tuple[float, float]]) -> bool:
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if (yi > py) != (yj > py):
            x_inter = (xj - xi) * (py - yi) / (yj - yi + 1e-12) + xi
            if px < x_inter:
                inside = not inside
        j = i
    return inside


def _trim_quiet_zone_matrix(grid: list[list[bool]]) -> Optional[list[list[bool]]]:
    h = len(grid)
    w = len(grid[0]) if h else 0
    min_r, max_r = h, -1
    min_c, max_c = w, -1
    for r in range(h):
        row = grid[r]
        for c in range(w):
            if row[c]:
                if r < min_r:
                    min_r = r
                if r > max_r:
                    max_r = r
                if c < min_c:
                    min_c = c
                if c > max_c:
                    max_c = c
    if max_r < min_r or max_c < min_c:
        return None
    sub_h = max_r - min_r + 1
    sub_w = max_c - min_c + 1
    if sub_h != sub_w:
        return None
    return [row[min_c : max_c + 1] for row in grid[min_r : max_r + 1]]


def _collect_svg_shapes(svg_node: DomNode) -> _SvgShapeData:
    shapes = _SvgShapeData()
    for rect in svg_node.find_all("rect"):
        style_str = rect.get("style")
        fill_val = _extract_inline_style_prop(style_str, ("fill",)) or rect.get("fill")
        if _classify_css_color_is_dark(fill_val) is False:
            continue
        rx = _parse_svg_number(rect.get("x") or "0")
        ry = _parse_svg_number(rect.get("y") or "0")
        rw = _parse_svg_number(rect.get("width"))
        rh = _parse_svg_number(rect.get("height"))
        if rx is not None and ry is not None and rw and rh and rw > 0 and rh > 0:
            shapes.filled_boxes.append((rx, ry, rw, rh))

    for path_node in svg_node.find_all("path"):
        d_val = path_node.get("d").strip()
        if not d_val or len(d_val) > 350_000:
            continue
        style_str = path_node.get("style")
        fill_val = _extract_inline_style_prop(style_str, ("fill",)) or path_node.get("fill")
        stroke_val = _extract_inline_style_prop(style_str, ("stroke",)) or path_node.get("stroke")
        sw_raw = _extract_inline_style_prop(style_str, ("stroke-width",)) or path_node.get("stroke-width")
        sw = _parse_svg_number(sw_raw) or 1.0

        fill_dark = _classify_css_color_is_dark(fill_val)
        stroke_dark = _classify_css_color_is_dark(stroke_val)
        is_stroked = stroke_dark is True
        is_filled = (fill_dark is True) or (fill_dark is None and not is_stroked)
        if is_filled or is_stroked:
            _parse_svg_path_into_shapes(
                d_val,
                is_filled=is_filled,
                is_stroked=is_stroked,
                stroke_width=max(0.2, sw),
                out=shapes,
            )
    return shapes


def _resolve_svg_viewbox(svg_node: DomNode, shapes: _SvgShapeData) -> tuple[float, float, float, float]:
    vb_raw = svg_node.get("viewbox").strip()
    vb_x, vb_y, vb_w, vb_h = 0.0, 0.0, 0.0, 0.0
    if vb_raw:
        parts = [p for p in re.split(r"[\s,]+", vb_raw) if p]
        if len(parts) == 4:
            try:
                vb_x, vb_y, vb_w, vb_h = (float(parts[0]), float(parts[1]), float(parts[2]), float(parts[3]))
            except ValueError:
                vb_w, vb_h = 0.0, 0.0
    if vb_w <= 0 or vb_h <= 0:
        w_num = _parse_svg_number(svg_node.get("width"))
        h_num = _parse_svg_number(svg_node.get("height"))
        if w_num and h_num and w_num > 0 and h_num > 0:
            vb_w, vb_h = w_num, h_num
    if vb_w <= 0 or vb_h <= 0:
        xs = [rx + rw for rx, _ry, rw, _rh in shapes.filled_boxes]
        ys = [ry + rh for _rx, ry, _rw, rh in shapes.filled_boxes]
        xs.extend(px for poly in shapes.polygons for px, _py in poly)
        ys.extend(py for poly in shapes.polygons for _px, py in poly)
        xs.extend(max(x0, x1) for x0, _y0, x1, _y1, _sw in shapes.strokes)
        ys.extend(max(y0, y1) + sw / 2.0 for _x0, y0, _x1, y1, sw in shapes.strokes)
        if xs and ys:
            vb_w, vb_h = max(xs), max(ys)
    return vb_x, vb_y, vb_w, vb_h


def _decode_svg_unit_grid(
    shapes: _SvgShapeData,
    vb_x: float,
    vb_y: float,
    ivb_w: int,
) -> Optional[str]:
    grid = [[False] * ivb_w for _ in range(ivb_w)]
    for rx, ry, rw, rh in shapes.filled_boxes:
        c0 = max(0, int(round(rx - vb_x)))
        r0 = max(0, int(round(ry - vb_y)))
        c1 = min(ivb_w, int(round(rx - vb_x + rw)))
        r1 = min(ivb_w, int(round(ry - vb_y + rh)))
        for r in range(r0, r1):
            for c in range(c0, c1):
                grid[r][c] = True

    for x0, y0, x1, y1, _sw in shapes.strokes:
        if abs(y0 - y1) < 1e-3:
            r = int(math.floor(y0 - vb_y))
            if 0 <= r < ivb_w:
                for c in range(max(0, int(round(min(x0, x1) - vb_x))), min(ivb_w, int(round(max(x0, x1) - vb_x)))):
                    grid[r][c] = True
        elif abs(x0 - x1) < 1e-3:
            c = int(math.floor(x0 - vb_x))
            if 0 <= c < ivb_w:
                for r in range(max(0, int(round(min(y0, y1) - vb_y))), min(ivb_w, int(round(max(y0, y1) - vb_y)))):
                    grid[r][c] = True

    for poly in shapes.polygons:
        for r in range(ivb_w):
            py = vb_y + r + 0.5
            for c in range(ivb_w):
                if _point_in_polygon_evenodd(vb_x + c + 0.5, py, poly):
                    grid[r][c] = not grid[r][c]

    trimmed = _trim_quiet_zone_matrix(grid)
    if trimmed is not None:
        res = decode_qr_matrix(trimmed)
        if res:
            return res
    return decode_qr_matrix(grid)


def _rasterize_svg_shapes(
    shapes: _SvgShapeData,
    vb_x: float,
    vb_y: float,
    vb_w: float,
    vb_h: float,
) -> Optional[str]:
    canvas_n = 256
    scale_x = canvas_n / vb_w
    scale_y = canvas_n / vb_h
    luma_canvas = [[255.0] * canvas_n for _ in range(canvas_n)]

    boxes_to_paint = list(shapes.filled_boxes)
    for x0, y0, x1, y1, sw in shapes.strokes:
        half = sw / 2.0
        bx0 = min(x0, x1) - (half if abs(x0 - x1) < 1e-4 else 0.0)
        bx1 = max(x0, x1) + (half if abs(x0 - x1) < 1e-4 else 0.0)
        by0 = min(y0, y1) - (half if abs(y0 - y1) < 1e-4 else 0.0)
        by1 = max(y0, y1) + (half if abs(y0 - y1) < 1e-4 else 0.0)
        boxes_to_paint.append((bx0, by0, bx1 - bx0, by1 - by0))

    for rx, ry, rw, rh in boxes_to_paint:
        x0_px = max(0, int(math.floor((rx - vb_x) * scale_x)))
        y0_px = max(0, int(math.floor((ry - vb_y) * scale_y)))
        x1_px = min(canvas_n, int(math.ceil((rx - vb_x + rw) * scale_x)))
        y1_px = min(canvas_n, int(math.ceil((ry - vb_y + rh) * scale_y)))
        for py in range(y0_px, y1_px):
            row = luma_canvas[py]
            for px in range(x0_px, x1_px):
                row[px] = 0.0

    for poly in shapes.polygons:
        for py in range(canvas_n):
            uy = vb_y + (py + 0.5) / scale_y
            row = luma_canvas[py]
            for px in range(canvas_n):
                if _point_in_polygon_evenodd(vb_x + (px + 0.5) / scale_x, uy, poly):
                    row[px] = 0.0 if row[px] > 127.0 else 255.0

    return decode_qr_from_luminance(canvas_n, canvas_n, luma_canvas)


def decode_qr_from_svg_node(svg_node: DomNode) -> Optional[str]:
    shapes = _collect_svg_shapes(svg_node)
    if not shapes.filled_boxes and not shapes.polygons and not shapes.strokes:
        return None

    vb_x, vb_y, vb_w, vb_h = _resolve_svg_viewbox(svg_node, shapes)
    if vb_w <= 0 or vb_h <= 0:
        return None

    shapes.filled_boxes = [
        (rx, ry, rw, rh)
        for (rx, ry, rw, rh) in shapes.filled_boxes
        if not (rw >= 0.8 * vb_w and rh >= 0.8 * vb_h)
    ]
    if not shapes.filled_boxes and not shapes.polygons and not shapes.strokes:
        return None

    ivb_w = int(round(vb_w))
    ivb_h = int(round(vb_h))
    if ivb_w == ivb_h and 21 <= ivb_w <= 73 and abs(vb_w - ivb_w) < 1e-3:
        res_unit = _decode_svg_unit_grid(shapes, vb_x, vb_y, ivb_w)
        if res_unit:
            return res_unit

    return _rasterize_svg_shapes(shapes, vb_x, vb_y, vb_w, vb_h)


def decode_qr_from_svg_text(svg_text: str) -> Optional[str]:
    doc = parse_html_document(svg_text)
    for svg_node in doc.find_all("svg"):
        res = decode_qr_from_svg_node(svg_node)
        if res:
            return res
    return None


# =====================================================================
# Декодер HTML-табличных QR-кодов (<table> со строгой проверкой R == C)
# =====================================================================


def _extract_stylesheet_bg_map(doc: DomNode) -> dict[str, bool]:
    """Собирает карту '.class' / '#id' -> is_dark из тегов <style> для табличных QR-кодов."""
    bg_map: dict[str, bool] = {}
    for style_node in doc.find_all("style"):
        css = style_node.get_text(" ", strip=True)
        if not css:
            continue
        for rule_m in _CSS_RULE_SIMPLE_RE.finditer(css):
            sels = rule_m.group(1).strip()
            decls = rule_m.group(2).strip()
            bg_m = _CSS_BG_DECL_RE.search(decls)
            if not bg_m:
                continue
            raw_val = bg_m.group(1).strip().split()[0]
            dark_flag = _classify_css_color_is_dark(raw_val)
            if dark_flag is None:
                continue
            for sel in sels.split(","):
                s = sel.strip().lower()
                for m_cls in re.finditer(r"(\.[a-z0-9_-]+|#[a-z0-9_-]+)", s):
                    bg_map[m_cls.group(1)] = dark_flag
    return bg_map


def _resolve_td_dark_state(td: DomNode, css_bg_map: dict[str, bool]) -> tuple[Optional[bool], str]:
    bg_inline = _extract_inline_style_prop(td.get("style"), ("background-color", "background"))
    if bg_inline:
        bg_inline = bg_inline.split()[0]
    bg_attr = td.get("bgcolor").strip()
    cls_attr = td.get("class").strip().lower()
    td_id = td.get("id").strip().lower()

    dark_val = _classify_css_color_is_dark(bg_inline)
    if dark_val is None and bg_attr:
        dark_val = _classify_css_color_is_dark(bg_attr)
    if dark_val is None and td_id and f"#{td_id}" in css_bg_map:
        dark_val = css_bg_map[f"#{td_id}"]
    if dark_val is None and cls_attr:
        for tok in cls_attr.split():
            if f".{tok}" in css_bg_map:
                dark_val = css_bg_map[f".{tok}"]
                break
    return dark_val, cls_attr


def decode_qr_from_table_node(table_node: DomNode, css_bg_map: dict[str, bool]) -> Optional[str]:
    """
    Извлекает матрицу QR-кода из HTML <table> со строгой проверкой квадратной целостности
    (R == C, каждая строка без пропусков равна R), отклоняя таблицы, обрезанные MAX_DOM_NODES.
    """
    tr_nodes = table_node.find_all("tr")
    r_count = len(tr_nodes)
    if r_count < 21 or r_count > 65:
        return None

    cell_states: list[list[Optional[bool]]] = []
    class_tokens_grid: list[list[str]] = []

    for tr in tr_nodes:
        cells = [ch for ch in tr.children if ch.tag in {"td", "th"}]
        if not cells:
            return None
        row_bools: list[Optional[bool]] = []
        row_classes: list[str] = []
        for td in cells:
            colspan_raw = td.get("colspan", "1").strip()
            try:
                colspan = int(colspan_raw) if colspan_raw else 1
            except ValueError:
                return None
            if colspan < 1 or colspan > r_count:
                return None
            dark_val, cls_attr = _resolve_td_dark_state(td, css_bg_map)
            row_bools.extend([dark_val] * colspan)
            row_classes.extend([cls_attr] * colspan)

        if len(row_bools) != r_count:
            return None
        cell_states.append(row_bools)
        class_tokens_grid.append(row_classes)

    has_unresolved = any(v is None for row in cell_states for v in row)
    distinct_classes = sorted({cls for row in class_tokens_grid for cls in row}) if has_unresolved else []
    if has_unresolved and len(distinct_classes) == 2:
        c_first = distinct_classes[0]
        bool_grid = [
            [
                (cell_states[r][c] if cell_states[r][c] is not None else (class_tokens_grid[r][c] == c_first))
                for c in range(r_count)
            ]
            for r in range(r_count)
        ]
    else:
        bool_grid = [[bool(v) for v in row] for row in cell_states]

    trimmed = _trim_quiet_zone_matrix(bool_grid)
    if trimmed is not None:
        decoded = decode_qr_matrix(trimmed)
        if decoded:
            return decoded

    return decode_qr_matrix(bool_grid)


# =====================================================================
# Комплексный экстрактор страницы (Stage 1 + Extension Snapshot + Stage 2)
# =====================================================================


def _is_candidate_external_qr_img(img_node: DomNode, resolved_src: str) -> bool:
    if not resolved_src.startswith(("http://", "https://")):
        return False
    path_low = (urllib.parse.urlsplit(resolved_src).path or "").lower()
    if path_low.endswith((".mp4", ".webm", ".mp3", ".woff", ".woff2", ".ttf", ".pdf")):
        return False

    w_num = _parse_svg_number(img_node.get("width"))
    h_num = _parse_svg_number(img_node.get("height"))
    if w_num is not None and h_num is not None:
        if w_num < 40 or h_num < 40 or w_num > 800 or h_num > 800:
            return False
        ratio = w_num / h_num if h_num > 0 else 0.0
        if 0.8 <= ratio <= 1.25:
            return True
        return False

    attrs_blob = f"{resolved_src} {img_node.get('alt')} {img_node.get('id')} {img_node.get('class')}"
    return bool(_QR_HINT_IMG_RE.search(attrs_blob))


def _extract_qr_from_img_nodes(
    doc: DomNode,
    final_url: str,
    has_qr_mention: bool,
    res: QrExtractionResult,
    record_fn: Any,
) -> None:
    seen_ext_imgs: set[str] = set()
    for img_node in doc.find_all("img"):
        if len(res.http_urls) >= MAX_QR_URLS_PER_PAGE:
            break
        raw_src = img_node.get("src").strip()
        if not raw_src:
            continue
        if raw_src.lower().startswith("data:image/"):
            raw_b = decode_data_uri_bytes(raw_src)
            if raw_b:
                record_fn(decode_qr_image_bytes(raw_b), "data_uri")
            continue

        resolved_src = urllib.parse.urljoin(final_url, raw_src)
        api_payload = extract_qr_api_payload(resolved_src)
        if api_payload:
            record_fn(api_payload, "qr_api")
            continue

        if (
            len(res.external_image_candidates) < MAX_EXTERNAL_QR_IMAGES
            and resolved_src not in seen_ext_imgs
            and (_is_candidate_external_qr_img(img_node, resolved_src) or (has_qr_mention and len(seen_ext_imgs) == 0))
            and resolved_src.startswith(("http://", "https://"))
        ):
            seen_ext_imgs.add(resolved_src)
            res.external_image_candidates.append(resolved_src)


def extract_qr_from_page(
    *,
    final_url: str,
    html_text: str,
    unpacked_fragments: Optional[list[str]] = None,
    normalized_scripts: Optional[list[str]] = None,
    all_scripts_text: Optional[list[str]] = None,
    canvas_data_urls: Optional[list[str]] = None,
    has_qr_mention: bool = False,
) -> QrExtractionResult:
    """
    Выполняет синхронное извлечение QR-кодов на Уровнях 1–3 (без сети):
    - Уровень 1: внешние QR-API в <img src> и клиентские JS-вызовы (QRCode, QRious, kjua);
    - Уровень 2: data:image/*, <svg> (<rect>/<path>), HTML <table>;
    - Уровень 3: data-uc-qr-png из content.js и canvas_data_urls из Playwright;
    - Собирает до MAX_EXTERNAL_QR_IMAGES внешних квадратных/QR <img> для безопасной догрузки.
    """
    res = QrExtractionResult()
    seen_any_urls: set[str] = set()

    def _record_payload(raw_payload: Optional[str], source_kind: str) -> None:
        if not raw_payload or len(res.http_urls) >= MAX_QR_URLS_PER_PAGE:
            return
        item = build_decoded_qr_item(raw_payload, source_kind)
        if item is None or item.normalized_url in seen_any_urls:
            return
        seen_any_urls.add(item.normalized_url)
        res.items.append(item)
        if item.is_http_url and len(res.http_urls) < MAX_QR_URLS_PER_PAGE:
            res.http_urls.append(item.normalized_url)

    combined_html = (
        f"{html_text or ''}\n" + "\n".join(unpacked_fragments)
        if unpacked_fragments
        else (html_text or "")
    )
    doc = parse_html_document(combined_html) if combined_html.strip() else DomNode(tag="document")
    res.has_canvas_element = doc.find("canvas") is not None

    # 1 & 2. Снятие <canvas data-uc-qr-png="..."> из content.js и canvas_data_urls из Playwright
    canvas_png_sources = [
        c.get("data-uc-qr-png").strip()
        for c in doc.find_all("canvas")
        if c.get("data-uc-qr-png").strip().startswith("data:image/png;base64,")
    ]
    if canvas_data_urls:
        canvas_png_sources.extend(canvas_data_urls)
    for data_url in canvas_png_sources:
        if len(res.http_urls) >= MAX_QR_URLS_PER_PAGE:
            break
        raw_b = decode_data_uri_bytes(data_url)
        if raw_b:
            _record_payload(decode_qr_image_bytes(raw_b), "canvas_png")

    # 3. Проверка <img> (QR-API, data:image/*, внешние кандидаты)
    _extract_qr_from_img_nodes(doc, final_url, has_qr_mention, res, _record_payload)

    # 4. Клиентские JS-генераторы
    js_blobs = [*(normalized_scripts or []), *(all_scripts_text or []), combined_html]
    for js_payload in extract_js_qr_payloads(js_blobs):
        if len(res.http_urls) >= MAX_QR_URLS_PER_PAGE:
            break
        _record_payload(js_payload, "js_constructor")

    # 5. Векторные <svg>
    for svg_node in doc.find_all("svg")[:12]:
        if len(res.http_urls) >= MAX_QR_URLS_PER_PAGE:
            break
        _record_payload(decode_qr_from_svg_node(svg_node), "svg")

    # 6. HTML-табличные QR-коды (<table>)
    tables = doc.find_all("table")
    if tables and len(res.http_urls) < MAX_QR_URLS_PER_PAGE:
        css_bg_map = _extract_stylesheet_bg_map(doc)
        for tbl in tables[:8]:
            if len(res.http_urls) >= MAX_QR_URLS_PER_PAGE:
                break
            _record_payload(decode_qr_from_table_node(tbl, css_bg_map), "html_table")

    return res


def record_external_qr_payload(res: QrExtractionResult, raw_payload: Optional[str]) -> None:
    """Добавляет декодированный URL из внешней загруженной QR-картинки с соблюдением лимита <= 2 URL."""
    if not raw_payload or len(res.http_urls) >= MAX_QR_URLS_PER_PAGE:
        return
    item = build_decoded_qr_item(raw_payload, "external_img")
    if item is None:
        return
    if any(existing.normalized_url == item.normalized_url for existing in res.items):
        return
    res.items.append(item)
    if item.is_http_url and item.normalized_url not in res.http_urls:
        res.http_urls.append(item.normalized_url)
