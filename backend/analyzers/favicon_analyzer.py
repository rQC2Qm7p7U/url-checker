from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import struct
import urllib.parse
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from backend.analyzers.url_analyzer import (
    BRAND_OFFICIAL_DOMAINS,
    cert_san_proves_brand_ownership,
    get_effective_brands_map,
)
from backend.common.cache import TTLLRUCache
from backend.common.domain_utils import get_registrable_domain
from backend.html_dom import DomNode, parse_html_document
from backend.models import Finding

MAX_FAVICON_BYTES = 131_072  # 128 KB hard ceiling
MAX_PNG_DIMENSION = 256
DHASH_GRID_WIDTH = 9
DHASH_GRID_HEIGHT = 8
DHASH_MIN_BITS = 10
DHASH_MAX_BITS = 54
DHASH_MIN_STDDEV = 12.0
DHASH_MAX_HAMMING_DISTANCE = 3

_FAVICON_HASHES_PATH = Path(__file__).resolve().parent.parent / "favicon_hashes.json"

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_SVG_START_RE = re.compile(rb"^<svg(?:\s|>|/)", re.IGNORECASE)
_SVG_ANYWHERE_RE = re.compile(rb"<svg(?:\s|>|/)", re.IGNORECASE)
_HTML_MARKER_RE = re.compile(rb"<\s*(?:!doctype\s+html\b|html(?:\s|>|/))", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DHASH64_HEX_RE = re.compile(r"^[0-9a-f]{16}$")
_ICON_SIZE_TOKEN_RE = re.compile(r"^(\d{1,4})x(\d{1,4})$", re.IGNORECASE)

# Публичные сторонние агрегаторы фавиконок (каталоги закладок / дашборды не должны считаться AiTM-клонами)
_FAVICON_AGGREGATOR_HOSTS = frozenset(
    {
        "icons.duckduckgo.com",
        "favicone.com",
        "icon.horse",
        "favicon.yandex.net",
        "favicons.githubusercontent.com",
    }
)


@dataclass(frozen=True, slots=True)
class FaviconDigest:
    sha256: str
    mmh3: int
    dhash64: Optional[str] = None
    valid_entropy: bool = False


@dataclass(frozen=True, slots=True)
class FaviconCandidate:
    url_or_data: str
    is_data_uri: bool
    rel: str
    raw_href: str
    is_default_fallback: bool = False


@dataclass(frozen=True, slots=True)
class FaviconBrandMatch:
    brand: str
    match_type: str  # "sha256" | "mmh3" | "dhash64"
    matched_value: str
    hamming_distance: int = 0
    digest: Optional[FaviconDigest] = None
    source_url_or_data: str = ""


@dataclass(frozen=True, slots=True)
class FaviconHashDB:
    sha256_to_brand: dict[str, str]
    mmh3_to_brand: dict[int, str]
    dhash_entries: tuple[tuple[str, int, str], ...]  # (brand, dhash_int, dhash_hex)
    ignored_sha256: frozenset[str]
    ignored_mmh3: frozenset[int]
    ignored_dhash_ints: tuple[int, ...]


# Кэш компактных дайджестов (~120 байт на запись -> <= 60 КБ RAM на 512 URL)
FAVICON_DIGEST_CACHE: TTLLRUCache[str, Optional[FaviconDigest]] = TTLLRUCache(
    max_entries=512,
    ttl_seconds=3600.0,
)


def clear_favicon_cache() -> None:
    """Очищает in-memory кэш вычисленных дайджестов фавиконок."""
    FAVICON_DIGEST_CACHE.clear()


# =====================================================================
# 1. Проверка магических байт (защита от HTML Soft-404 и мусорных ответов)
# =====================================================================


def detect_favicon_format(raw_bytes: bytes) -> Optional[str]:
    """
    Проверяет сигнатуру фавиконки до расчёта хэшей.
    Возвращает тип ('png', 'ico', 'gif', 'webp', 'jpeg', 'svg') или None (например, для HTML Soft-404).
    """
    if not raw_bytes or len(raw_bytes) > MAX_FAVICON_BYTES:
        return None

    if raw_bytes.startswith(_PNG_SIGNATURE):
        return "png"

    if len(raw_bytes) >= 6 and raw_bytes[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"):
        count = struct.unpack_from("<H", raw_bytes, 4)[0]
        if 1 <= count <= 256:
            return "ico"
        return None

    if raw_bytes.startswith((b"GIF87a", b"GIF89a")):
        return "gif"

    if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        return "webp"

    if raw_bytes.startswith(b"\xff\xd8\xff"):
        return "jpeg"

    trimmed = raw_bytes.lstrip()
    if trimmed.startswith(b"\xef\xbb\xbf"):
        trimmed = trimmed[3:].lstrip()
    if not trimmed:
        return None

    head = trimmed[:8192]
    if _HTML_MARKER_RE.search(head):
        return None

    if _SVG_START_RE.match(head):
        return "svg"
    if head[:5].lower() == b"<?xml" and _SVG_ANYWHERE_RE.search(head):
        return "svg"

    return None


def is_valid_favicon_bytes(raw_bytes: bytes) -> bool:
    return detect_favicon_format(raw_bytes) is not None


# =====================================================================
# 2. Криптографический SHA-256 и Shodan-совместимый MurmurHash3_x86_32
# =====================================================================


def murmurhash3_x86_32(data: bytes, seed: int = 0) -> int:
    """
    Чистая Python-реализация знакового 32-битного MurmurHash3_x86_32 (100% совместимая с mmh3.hash).
    """
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4

    for block_idx in range(nblocks):
        k1 = struct.unpack_from("<I", data, block_idx * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_idx = nblocks * 4
    rem = length & 3
    k1 = 0
    if rem == 3:
        k1 ^= data[tail_idx + 2] << 16
    if rem >= 2:
        k1 ^= data[tail_idx + 1] << 8
    if rem >= 1:
        k1 ^= data[tail_idx]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 >= 0x80000000:
        return h1 - 0x100000000
    return h1


def shodan_favicon_mmh3(raw_bytes: bytes) -> int:
    """
    Вычисляет Shodan http.favicon.hash:
    MurmurHash3_x86_32 от RFC 2045 base64.encodebytes(raw_bytes) (с переносами '\\n' каждые 76 символов).
    """
    b64_rfc2045 = base64.encodebytes(raw_bytes)
    return murmurhash3_x86_32(b64_rfc2045, seed=0)


# =====================================================================
# 3. Чистый Python-декодер PNG и Windows .ICO -> перцептивный dHash64
# =====================================================================


def _composite_luma_on_white(r: int, g: int, b: int, a: int) -> float:
    """Композитинг прозрачности (alpha < 64 -> белый фон #FFFFFF) и расчёт яркости BT.601."""
    if a < 64:
        return 255.0
    if a < 255:
        inv = 255 - a
        r = (r * a + 255 * inv) // 255
        g = (g * a + 255 * inv) // 255
        b = (b * a + 255 * inv) // 255
    return 0.299 * r + 0.587 * g + 0.114 * b


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unpack_subbyte_samples(row: bytes | bytearray, width: int, bit_depth: int) -> list[int]:
    samples: list[int] = []
    mask = (1 << bit_depth) - 1
    per_byte = 8 // bit_depth
    for byte_val in row:
        for shift_idx in range(per_byte):
            if len(samples) >= width:
                return samples
            shift = 8 - bit_depth * (shift_idx + 1)
            samples.append((byte_val >> shift) & mask)
    return samples


def _decode_png_luminance(data: bytes) -> Optional[tuple[int, int, list[list[float]]]]:
    """
    Безопасный декодер PNG на чистом Python (<= 128 КБ, холст <= 256x256, защита от zip-бомб).
    Поддерживает IHDR, PLTE, tRNS, IDAT и все 5 scanline-фильтров (None, Sub, Up, Average, Paeth)
    для Grayscale (0), RGB (2), Palette (3), Grayscale+Alpha (4) и RGBA (6).
    """
    if not data or len(data) > MAX_FAVICON_BYTES or not data.startswith(_PNG_SIGNATURE):
        return None

    offset = 8
    data_len = len(data)
    width = 0
    height = 0
    bit_depth = 0
    color_type = -1
    row_bytes = 0
    bpp = 1
    expected_raw = 0
    max_allow = 0

    palette: list[tuple[int, int, int]] = []
    trns_bytes = b""
    decomp = zlib.decompressobj()
    decompressed = bytearray()
    ihdr_seen = False

    while offset + 8 <= data_len:
        chunk_len, chunk_type = struct.unpack_from(">I4s", data, offset)
        chunk_start = offset + 8
        chunk_end = chunk_start + chunk_len
        if chunk_end + 4 > data_len:
            return None
        chunk_data = data[chunk_start:chunk_end]
        offset = chunk_end + 4  # skip 4-byte CRC

        if not ihdr_seen:
            if chunk_type != b"IHDR" or chunk_len != 13:
                return None
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(
                ">IIBBBBB", chunk_data
            )
            if (
                width < 1
                or height < 1
                or width > MAX_PNG_DIMENSION
                or height > MAX_PNG_DIMENSION
                or comp != 0
                or filt != 0
                or interlace != 0
            ):
                return None

            valid_depths = {
                0: {1, 2, 4, 8, 16},
                2: {8, 16},
                3: {1, 2, 4, 8},
                4: {8, 16},
                6: {8, 16},
            }.get(color_type)
            if not valid_depths or bit_depth not in valid_depths:
                return None

            spp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
            bits_per_pixel = spp * bit_depth
            bpp = max(1, (bits_per_pixel + 7) // 8)
            row_bytes = (width * bits_per_pixel + 7) // 8
            expected_raw = height * (1 + row_bytes)
            max_allow = expected_raw + 16
            ihdr_seen = True

        elif chunk_type == b"PLTE":
            if chunk_len == 0 or chunk_len % 3 != 0 or chunk_len > 768:
                return None
            palette = [
                (chunk_data[i], chunk_data[i + 1], chunk_data[i + 2])
                for i in range(0, chunk_len, 3)
            ]

        elif chunk_type == b"tRNS":
            trns_bytes = chunk_data

        elif chunk_type == b"IDAT":
            remaining = max_allow + 1 - len(decompressed)
            if remaining <= 0:
                return None
            try:
                part = decomp.decompress(chunk_data, remaining)
            except zlib.error:
                return None
            decompressed.extend(part)
            if len(decompressed) > max_allow or decomp.unconsumed_tail:
                return None

        elif chunk_type == b"IEND":
            break

    if not ihdr_seen:
        return None
    if color_type == 3 and not palette:
        return None

    try:
        rem = max(0, max_allow + 1 - len(decompressed))
        tail = decomp.flush(rem)
        decompressed.extend(tail)
    except zlib.error:
        return None

    if len(decompressed) < expected_raw or len(decompressed) > max_allow:
        return None

    trans_gray: Optional[int] = None
    trans_rgb: Optional[tuple[int, int, int]] = None
    if color_type == 0 and len(trns_bytes) >= 2:
        raw_tg = struct.unpack_from(">H", trns_bytes, 0)[0]
        trans_gray = (raw_tg >> 8) if bit_depth == 16 else raw_tg
    elif color_type == 2 and len(trns_bytes) >= 6:
        tr, tg, tb = struct.unpack_from(">HHH", trns_bytes, 0)
        if bit_depth == 16:
            trans_rgb = (tr >> 8, tg >> 8, tb >> 8)
        else:
            trans_rgb = (tr & 0xFF, tg & 0xFF, tb & 0xFF)

    prev_row = bytearray(row_bytes)
    cur_row = bytearray(row_bytes)
    luma_rows: list[list[float]] = []
    pos = 0
    stride = 1 + row_bytes

    for _y in range(height):
        filter_type = decompressed[pos]
        scan = decompressed[pos + 1 : pos + stride]
        pos += stride

        if filter_type == 0:
            cur_row[:] = scan
        elif filter_type == 1:
            for i in range(row_bytes):
                left = cur_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (scan[i] + left) & 0xFF
        elif filter_type == 2:
            for i in range(row_bytes):
                cur_row[i] = (scan[i] + prev_row[i]) & 0xFF
        elif filter_type == 3:
            for i in range(row_bytes):
                left = cur_row[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                cur_row[i] = (scan[i] + ((left + up) >> 1)) & 0xFF
        elif filter_type == 4:
            for i in range(row_bytes):
                left = cur_row[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                up_left = prev_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (scan[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        else:
            return None

        row_luma: list[float] = []
        if color_type == 0:
            if bit_depth < 8:
                max_val = (1 << bit_depth) - 1
                for s in _unpack_subbyte_samples(cur_row, width, bit_depth):
                    g8 = (s * 255) // max_val
                    a = 0 if (trans_gray is not None and s == trans_gray) else 255
                    row_luma.append(_composite_luma_on_white(g8, g8, g8, a))
            elif bit_depth == 8:
                for x in range(width):
                    g8 = cur_row[x]
                    a = 0 if (trans_gray is not None and g8 == trans_gray) else 255
                    row_luma.append(_composite_luma_on_white(g8, g8, g8, a))
            else:  # 16-bit
                for x in range(width):
                    g8 = cur_row[x * 2]
                    a = 0 if (trans_gray is not None and g8 == trans_gray) else 255
                    row_luma.append(_composite_luma_on_white(g8, g8, g8, a))

        elif color_type == 2:
            step = 3 if bit_depth == 8 else 6
            ch_stride = 1 if bit_depth == 8 else 2
            for x in range(width):
                base = x * step
                r = cur_row[base]
                g = cur_row[base + ch_stride]
                b = cur_row[base + 2 * ch_stride]
                a = 0 if (trans_rgb is not None and (r, g, b) == trans_rgb) else 255
                row_luma.append(_composite_luma_on_white(r, g, b, a))

        elif color_type == 3:
            indices = (
                _unpack_subbyte_samples(cur_row, width, bit_depth)
                if bit_depth < 8
                else list(cur_row[:width])
            )
            pal_len = len(palette)
            trns_len = len(trns_bytes)
            for idx in indices:
                if idx >= pal_len:
                    row_luma.append(255.0)
                    continue
                r, g, b = palette[idx]
                a = trns_bytes[idx] if idx < trns_len else 255
                row_luma.append(_composite_luma_on_white(r, g, b, a))

        elif color_type == 4:
            step = 2 if bit_depth == 8 else 4
            a_off = 1 if bit_depth == 8 else 2
            for x in range(width):
                base = x * step
                g8 = cur_row[base]
                a = cur_row[base + a_off]
                row_luma.append(_composite_luma_on_white(g8, g8, g8, a))

        elif color_type == 6:
            step = 4 if bit_depth == 8 else 8
            ch_stride = 1 if bit_depth == 8 else 2
            for x in range(width):
                base = x * step
                r = cur_row[base]
                g = cur_row[base + ch_stride]
                b = cur_row[base + 2 * ch_stride]
                a = cur_row[base + 3 * ch_stride]
                row_luma.append(_composite_luma_on_white(r, g, b, a))

        luma_rows.append(row_luma)
        prev_row, cur_row = cur_row, prev_row

    return width, height, luma_rows


def _resolve_dib_dimensions(
    b_width: int,
    b_height: int,
    bi_width: int,
    bi_height: int,
) -> tuple[int, int]:
    entry_w = 256 if b_width == 0 else b_width
    entry_h = 256 if b_height == 0 else b_height
    width = bi_width if bi_width > 0 else entry_w

    abs_bih = abs(bi_height)
    if b_height != 0 and abs_bih in (b_height * 2, b_height):
        height = b_height
    elif b_height == 0 and abs_bih == 512:
        height = 256
    elif abs_bih >= 2:
        height = abs_bih // 2
    else:
        height = entry_h
    return width, height


def _decode_ico_dib_entry(
    entry_bytes: bytes,
    b_width: int,
    b_height: int,
) -> Optional[tuple[int, int, list[list[float]]]]:
    if len(entry_bytes) < 40:
        return None

    (
        bi_size,
        bi_width,
        bi_height,
        _bi_planes,
        bi_bit_count,
        bi_compression,
        _bi_size_image,
        _x_ppm,
        _y_ppm,
        bi_clr_used,
        _bi_clr_important,
    ) = struct.unpack_from("<IiiHHIIiiII", entry_bytes, 0)

    if bi_size < 40 or bi_size > len(entry_bytes) or bi_compression != 0:
        return None
    if bi_bit_count not in {1, 4, 8, 24, 32}:
        return None

    width, height = _resolve_dib_dimensions(b_width, b_height, bi_width, bi_height)
    if width < 1 or height < 1 or width > MAX_PNG_DIMENSION or height > MAX_PNG_DIMENSION:
        return None

    palette: list[tuple[int, int, int]] = []
    if bi_bit_count in {1, 4, 8}:
        max_colors = 1 << bi_bit_count
        num_colors = bi_clr_used if (0 < bi_clr_used <= max_colors) else max_colors
        pal_end = bi_size + num_colors * 4
        if pal_end > len(entry_bytes):
            return None
        for c_idx in range(num_colors):
            b, g, r, _res = struct.unpack_from("<BBBB", entry_bytes, bi_size + c_idx * 4)
            palette.append((r, g, b))
        xor_offset = pal_end
    else:
        xor_offset = bi_size + (bi_clr_used * 4 if bi_clr_used > 0 else 0)
        if xor_offset > len(entry_bytes):
            return None

    xor_stride = ((width * bi_bit_count + 31) // 32) * 4
    xor_end = xor_offset + xor_stride * height
    if xor_end > len(entry_bytes):
        return None

    and_stride = ((width + 31) // 32) * 4
    has_and_mask = (xor_end + and_stride * height) <= len(entry_bytes)

    # В 32-bit DIB проверяем, заполнен ли альфа-канал (некоторые legacy 0RGB .ico хранят alpha=0 и маску в AND)
    use_alpha_channel = False
    if bi_bit_count == 32:
        for row_idx in range(height):
            row_start = xor_offset + row_idx * xor_stride
            for x in range(width):
                if entry_bytes[row_start + x * 4 + 3] != 0:
                    use_alpha_channel = True
                    break
            if use_alpha_channel:
                break

    top_down = bi_height < 0
    luma_rows: list[list[float]] = [[] for _ in range(height)]

    for dib_row in range(height):
        vis_y = dib_row if top_down else (height - 1 - dib_row)
        xor_row = entry_bytes[xor_offset + dib_row * xor_stride : xor_offset + (dib_row + 1) * xor_stride]
        and_row = (
            entry_bytes[xor_end + dib_row * and_stride : xor_end + (dib_row + 1) * and_stride]
            if has_and_mask
            else b""
        )

        row_luma: list[float] = []
        for x in range(width):
            and_transparent = bool(and_row and ((and_row[x >> 3] >> (7 - (x & 7))) & 1))

            if bi_bit_count == 32:
                px_off = x * 4
                b, g, r, a = xor_row[px_off], xor_row[px_off + 1], xor_row[px_off + 2], xor_row[px_off + 3]
                if not use_alpha_channel:
                    a = 0 if and_transparent else 255
                elif a == 0 and and_transparent:
                    a = 0
            elif bi_bit_count == 24:
                px_off = x * 3
                b, g, r = xor_row[px_off], xor_row[px_off + 1], xor_row[px_off + 2]
                a = 0 if and_transparent else 255
            elif bi_bit_count == 8:
                idx = xor_row[x]
                r, g, b = palette[idx] if idx < len(palette) else (255, 255, 255)
                a = 0 if and_transparent else 255
            elif bi_bit_count == 4:
                byte_val = xor_row[x >> 1]
                idx = ((byte_val >> 4) & 0x0F) if (x & 1) == 0 else (byte_val & 0x0F)
                r, g, b = palette[idx] if idx < len(palette) else (255, 255, 255)
                a = 0 if and_transparent else 255
            else:  # 1-bit
                idx = (xor_row[x >> 3] >> (7 - (x & 7))) & 1
                r, g, b = palette[idx] if idx < len(palette) else (255, 255, 255)
                a = 0 if and_transparent else 255

            row_luma.append(_composite_luma_on_white(r, g, b, a))

        luma_rows[vis_y] = row_luma

    return width, height, luma_rows


def _ico_size_priority(width: int, height: int) -> int:
    if (width, height) == (32, 32):
        return 5
    if (width, height) == (16, 16):
        return 4
    if (width, height) == (48, 48):
        return 3
    if 1 <= width == height <= 128:
        return 2
    if 1 <= width <= MAX_PNG_DIMENSION and 1 <= height <= MAX_PNG_DIMENSION:
        return 1
    return 0


def _decode_ico_luminance(data: bytes) -> Optional[tuple[int, int, list[list[float]]]]:
    """
    Декодер Windows .ICO/.CUR с выбором оптимального кадра (32x32 -> 16x16 -> 48x48, макс. битность),
    поддержкой встроенного PNG и 1/4/8/24/32-bit DIB (с учётом удвоенной высоты biHeight // 2).
    """
    if not data or len(data) > MAX_FAVICON_BYTES or len(data) < 22:
        return None

    reserved, ico_type, count = struct.unpack_from("<HHH", data, 0)
    if reserved != 0 or ico_type not in (1, 2) or count < 1 or count > 64:
        return None
    if 6 + count * 16 > len(data):
        return None

    candidates: list[tuple[tuple[int, int, int], int, int, bytes]] = []
    for idx in range(count):
        (
            b_width,
            b_height,
            _b_colors,
            _b_res,
            _w_planes,
            w_bit_count,
            dw_bytes,
            dw_offset,
        ) = struct.unpack_from("<BBBBHHII", data, 6 + idx * 16)

        if dw_bytes == 0 or dw_offset + dw_bytes > len(data):
            continue
        entry_bytes = data[dw_offset : dw_offset + dw_bytes]

        if entry_bytes.startswith(_PNG_SIGNATURE):
            if len(entry_bytes) < 24 or entry_bytes[12:16] != b"IHDR":
                continue
            pw, ph, _pdepth, pcol = struct.unpack_from(">IIBB", entry_bytes, 16)
            eff_w, eff_h = pw, ph
            eff_bpp = 32 if pcol in (4, 6) else 24
        elif len(entry_bytes) >= 40:
            _bi_sz, bi_w, bi_h, _bi_pl, bi_bpp = struct.unpack_from("<IiiHH", entry_bytes, 0)
            eff_w, eff_h = _resolve_dib_dimensions(b_width, b_height, bi_w, bi_h)
            eff_bpp = bi_bpp or w_bit_count
        else:
            continue

        prio = _ico_size_priority(eff_w, eff_h)
        if prio == 0:
            continue
        candidates.append(((prio, eff_bpp, dw_bytes), b_width, b_height, entry_bytes))

    candidates.sort(key=lambda item: item[0], reverse=True)
    for _rank, b_width, b_height, entry_bytes in candidates:
        if entry_bytes.startswith(_PNG_SIGNATURE):
            decoded = _decode_png_luminance(entry_bytes)
        else:
            decoded = _decode_ico_dib_entry(entry_bytes, b_width, b_height)
        if decoded is not None:
            return decoded

    return None


def _build_box_spans(src_len: int, dst_len: int) -> list[list[tuple[int, float]]]:
    spans: list[list[tuple[int, float]]] = []
    scale = src_len / dst_len
    for g in range(dst_len):
        start = g * scale
        end = (g + 1) * scale
        first_px = int(math.floor(start))
        last_px = min(src_len - 1, max(first_px, int(math.ceil(end)) - 1))
        cell_weights: list[tuple[int, float]] = []
        for px in range(first_px, last_px + 1):
            w = min(end, px + 1.0) - max(start, float(px))
            if w > 1e-9:
                cell_weights.append((px, w))
        spans.append(cell_weights)
    return spans


def _compute_dhash64_from_luminance(
    width: int,
    height: int,
    luma_rows: list[list[float]],
) -> tuple[str, bool]:
    """
    Блочное усреднение яркости в сетку 9x8, расчёт 64-битного dHash ('016x')
    и фильтра энтропии (10 <= bit_count <= 54 и stddev >= 12.0).
    """
    x_spans = _build_box_spans(width, DHASH_GRID_WIDTH)
    y_spans = _build_box_spans(height, DHASH_GRID_HEIGHT)
    cell_area = (width / DHASH_GRID_WIDTH) * (height / DHASH_GRID_HEIGHT)

    grid: list[list[float]] = []
    flat_vals: list[float] = []
    for gy in range(DHASH_GRID_HEIGHT):
        row_out: list[float] = []
        y_weights = y_spans[gy]
        for gx in range(DHASH_GRID_WIDTH):
            acc = 0.0
            x_weights = x_spans[gx]
            for py, wy in y_weights:
                src_row = luma_rows[py]
                row_acc = 0.0
                for px, wx in x_weights:
                    row_acc += src_row[px] * wx
                acc += row_acc * wy
            val = acc / cell_area if cell_area > 0 else 255.0
            row_out.append(val)
            flat_vals.append(val)
        grid.append(row_out)

    bits = 0
    for gy in range(DHASH_GRID_HEIGHT):
        g_row = grid[gy]
        for gx in range(DHASH_GRID_WIDTH - 1):
            bits = (bits << 1) | (1 if g_row[gx] > g_row[gx + 1] else 0)

    dhash_hex = f"{bits:016x}"
    bit_count = bits.bit_count()
    mean = sum(flat_vals) / len(flat_vals)
    variance = sum((v - mean) ** 2 for v in flat_vals) / len(flat_vals)
    stddev = math.sqrt(variance)
    valid_entropy = (
        width >= 2
        and height >= 2
        and DHASH_MIN_BITS <= bit_count <= DHASH_MAX_BITS
        and stddev >= DHASH_MIN_STDDEV
    )
    return dhash_hex, valid_entropy


def compute_favicon_digest(raw_bytes: bytes) -> Optional[FaviconDigest]:
    """
    Валидирует магические байты и строит иммутабельный FaviconDigest(sha256, mmh3, dhash64, valid_entropy).
    Возвращает None для HTML Soft-404, пустых/повреждённых данных и файлов > 128 КБ.
    """
    fmt = detect_favicon_format(raw_bytes)
    if fmt is None:
        return None

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    mmh3_val = shodan_favicon_mmh3(raw_bytes)

    decoded: Optional[tuple[int, int, list[list[float]]]] = None
    if fmt == "png":
        decoded = _decode_png_luminance(raw_bytes)
    elif fmt == "ico":
        decoded = _decode_ico_luminance(raw_bytes)

    if decoded is not None:
        w, h, luma_rows = decoded
        dhash_hex, valid_entropy = _compute_dhash64_from_luminance(w, h, luma_rows)
        return FaviconDigest(
            sha256=sha256_hex,
            mmh3=mmh3_val,
            dhash64=dhash_hex,
            valid_entropy=valid_entropy,
        )

    return FaviconDigest(
        sha256=sha256_hex,
        mmh3=mmh3_val,
        dhash64=None,
        valid_entropy=False,
    )


def hamming_distance_hex64(hex_a: str, hex_b: str) -> int:
    """Возвращает расстояние Хэмминга между двумя 64-битными hex-хэшами."""
    return (int(hex_a, 16) ^ int(hex_b, 16)).bit_count()


# =====================================================================
# 4. Выбор кандидата <link rel="icon"> с учётом <base href> и фильтрацией
# =====================================================================


def decode_data_image_uri(data_uri: str, max_bytes: int = MAX_FAVICON_BYTES) -> Optional[bytes]:
    """Декодирует inline data:image/... URI в памяти (0 мс, без сетевых запросов)."""
    s = (data_uri or "").strip()
    if not s or len(s) > max_bytes * 2 + 256:
        return None
    if not s[:11].lower().startswith("data:image/"):
        return None
    comma_idx = s.find(",")
    if comma_idx == -1:
        return None

    header = s[5:comma_idx].lower()
    payload = s[comma_idx + 1 :].strip()
    if not payload:
        return None

    if ";base64" in header:
        # SingleFile и клоны могут оставлять URL-экранирование (%0A, %2B) или пробелы внутри base64
        cleaned = urllib.parse.unquote(payload) if "%" in payload else payload
        if len(cleaned) > max_bytes * 2:
            return None
        try:
            raw = base64.b64decode(cleaned, validate=False)
        except (binascii.Error, ValueError):
            return None
    else:
        raw = urllib.parse.unquote_to_bytes(payload)

    if not raw or len(raw) > max_bytes:
        return None
    return raw


def _is_favicon_aggregator_url(resolved_url: str) -> bool:
    parsed = urllib.parse.urlsplit(resolved_url)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return False
    path_low = (parsed.path or "").lower()

    if any(host == agg or host.endswith("." + agg) for agg in _FAVICON_AGGREGATOR_HOSTS):
        return True
    if (host == "google.com" or host.endswith(".google.com")) and path_low.startswith("/s2/favicons"):
        return True
    if (host == "gstatic.com" or host.endswith(".gstatic.com")) and path_low.startswith("/faviconv2"):
        return True
    return False


def _parse_sizes_info(sizes_attr: str) -> tuple[bool, int]:
    """
    Возвращает (should_ignore_large, size_rank_bonus):
    - Игнорирует огромные PWA-иконки sizes='256x256' / '512x512' (>= 256x256);
    - Предпочитает 32x32 -> 16x16 -> 48x48.
    """
    raw = (sizes_attr or "").strip().lower()
    if not raw or raw == "any":
        return False, 1

    dims: list[tuple[int, int]] = []
    for token in raw.split():
        m = _ICON_SIZE_TOKEN_RE.match(token)
        if m:
            dims.append((int(m.group(1)), int(m.group(2))))

    if not dims:
        return False, 1

    if all(max(w, h) >= 256 for w, h in dims):
        return True, 0

    best_bonus = 1
    for w, h in dims:
        if (w, h) == (32, 32):
            best_bonus = max(best_bonus, 5)
        elif (w, h) == (16, 16):
            best_bonus = max(best_bonus, 4)
        elif (w, h) == (48, 48):
            best_bonus = max(best_bonus, 3)
        elif max(w, h) <= 180:
            best_bonus = max(best_bonus, 2)
    return False, best_bonus


def _resolve_document_base_url(doc: DomNode, final_url: str) -> str:
    for base_node in doc.find_all("base"):
        raw_base = base_node.get("href", "").strip()
        if not raw_base:
            continue
        candidate_base = urllib.parse.urljoin(final_url, raw_base)
        parsed = urllib.parse.urlsplit(candidate_base)
        if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
            return candidate_base
    return final_url


def extract_best_favicon_candidate(
    html_or_doc: str | DomNode,
    final_url: str,
) -> Optional[FaviconCandidate]:
    """
    Выбирает лучший кандидат фавиконки со страницы:
    1) Inline data:image/... (0 мс, оффлайн);
    2) <link rel="icon" | "shortcut icon"> (предпочтение 32x32 -> 16x16 -> 48x48 и .ico/.png);
    3) <link rel="apple-touch-icon">;
    4) Браузерный fallback urljoin(final_url, "/favicon.ico") (от final_url, а не <base>).
    """
    doc = html_or_doc if isinstance(html_or_doc, DomNode) else parse_html_document(html_or_doc or "")
    base_url = _resolve_document_base_url(doc, final_url)

    ranked: list[tuple[tuple[int, int, int, int], FaviconCandidate]] = []

    for idx, link in enumerate(doc.find_all("link")):
        rel_raw = link.get("rel", "").strip()
        href_raw = link.get("href", "").strip()
        if not rel_raw or not href_raw:
            continue

        rel_tokens = set(rel_raw.lower().split())
        if "mask-icon" in rel_tokens:
            continue

        is_std_icon = "icon" in rel_tokens
        is_apple_icon = bool(rel_tokens & {"apple-touch-icon", "apple-touch-icon-precomposed"})
        if not is_std_icon and not is_apple_icon:
            continue

        ignore_large, size_bonus = _parse_sizes_info(link.get("sizes", ""))
        if ignore_large:
            continue

        if href_raw[:11].lower().startswith("data:image/"):
            header_low = href_raw[:64].lower()
            fmt_bonus = 3 if ("icon" in header_low or "png" in header_low) else 2
            tier = 4
            icon_kind_bonus = 2 if is_std_icon else 1
            ranked.append(
                (
                    (tier, icon_kind_bonus, fmt_bonus + size_bonus, -idx),
                    FaviconCandidate(
                        url_or_data=href_raw,
                        is_data_uri=True,
                        rel=rel_raw,
                        raw_href=href_raw,
                        is_default_fallback=False,
                    ),
                )
            )
            continue

        resolved = urllib.parse.urljoin(base_url, href_raw)
        parsed = urllib.parse.urlsplit(resolved)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            continue
        if _is_favicon_aggregator_url(resolved):
            continue

        path_low = (parsed.path or "").lower()
        type_low = link.get("type", "").lower()
        if path_low.endswith((".ico", ".png")) or "icon" in type_low or "png" in type_low:
            fmt_bonus = 3
        elif path_low.endswith(".svg") or "svg" in type_low:
            fmt_bonus = 1
        else:
            fmt_bonus = 2

        tier = 3 if is_std_icon else 2
        ranked.append(
            (
                (tier, size_bonus, fmt_bonus, -idx),
                FaviconCandidate(
                    url_or_data=resolved,
                    is_data_uri=False,
                    rel=rel_raw,
                    raw_href=href_raw,
                    is_default_fallback=False,
                ),
            )
        )

    if ranked:
        ranked.sort(key=lambda item: item[0], reverse=True)
        return ranked[0][1]

    parsed_final = urllib.parse.urlsplit((final_url or "").strip())
    if parsed_final.scheme.lower() in {"http", "https"} and parsed_final.hostname:
        fallback_url = urllib.parse.urljoin(final_url, "/favicon.ico")
        return FaviconCandidate(
            url_or_data=fallback_url,
            is_data_uri=False,
            rel="default-favicon",
            raw_href="/favicon.ico",
            is_default_fallback=True,
        )

    return None


# =====================================================================
# 5. Загрузка и валидация базы эталонных хэшей (favicon_hashes.json)
# =====================================================================


def validate_favicon_hashes_data(
    raw_data: dict[str, Any],
    brands_map: Optional[dict[str, set[str]]] = None,
) -> list[str]:
    """
    Проверяет схему favicon_hashes.json, наличие всех брендов в brands.json
    и полное отсутствие межбрендовых коллизий (SHA-256, mmh3 и dHash64 <= 3 бит).
    """
    errors: list[str] = []
    known_brands = brands_map if brands_map is not None else BRAND_OFFICIAL_DOMAINS

    if not isinstance(raw_data, dict):
        return ["Root of favicon_hashes.json must be a JSON object"]

    if not isinstance(raw_data.get("version"), int):
        errors.append("Missing or non-integer 'version' field")

    ig = raw_data.get("ignored_generic")
    if not isinstance(ig, dict):
        errors.append("'ignored_generic' must be an object")
        ig = {}

    ig_sha256: set[str] = set()
    ig_mmh3: set[int] = set()
    ig_dhash: list[str] = []

    for h in ig.get("sha256", []):
        if not isinstance(h, str) or not _SHA256_HEX_RE.match(h):
            errors.append(f"Invalid ignored_generic.sha256 entry: {h!r}")
        else:
            ig_sha256.add(h)

    for m in ig.get("mmh3", []):
        if isinstance(m, bool) or not isinstance(m, int) or not (-2147483648 <= m <= 2147483647):
            errors.append(f"Invalid ignored_generic.mmh3 entry: {m!r}")
        else:
            ig_mmh3.add(m)

    for dh in ig.get("dhash64", []):
        if not isinstance(dh, str) or not _DHASH64_HEX_RE.match(dh):
            errors.append(f"Invalid ignored_generic.dhash64 entry: {dh!r}")
        else:
            ig_dhash.append(dh)

    brands_obj = raw_data.get("brands")
    if not isinstance(brands_obj, dict) or not brands_obj:
        errors.append("'brands' must be a non-empty object")
        return errors

    seen_sha256: dict[str, str] = {}
    seen_mmh3: dict[int, str] = {}
    seen_dhash: list[tuple[str, str]] = []

    for brand_raw, entry in brands_obj.items():
        brand = str(brand_raw).strip().lower()
        if brand != brand_raw:
            errors.append(f"Brand key {brand_raw!r} must be lowercase")
        if brand not in known_brands:
            errors.append(f"Brand '{brand}' is not present in brands.json")
        if not isinstance(entry, dict):
            errors.append(f"Entry for brand '{brand}' must be an object")
            continue

        sha_list = entry.get("sha256", [])
        mmh3_list = entry.get("mmh3", [])
        dhash_list = entry.get("dhash64", [])
        if not isinstance(sha_list, list) or not isinstance(mmh3_list, list) or not isinstance(dhash_list, list):
            errors.append(f"Brand '{brand}' sha256/mmh3/dhash64 fields must be lists")
            continue
        if not (sha_list or mmh3_list or dhash_list):
            errors.append(f"Brand '{brand}' must define at least one hash")

        for sh in sha_list:
            if not isinstance(sh, str) or not _SHA256_HEX_RE.match(sh):
                errors.append(f"Brand '{brand}' has invalid sha256: {sh!r}")
                continue
            if sh in ig_sha256:
                errors.append(f"Brand '{brand}' sha256 {sh} collides with ignored_generic")
            prev_b = seen_sha256.get(sh)
            if prev_b and prev_b != brand:
                errors.append(f"Inter-brand sha256 collision on {sh}: '{prev_b}' vs '{brand}'")
            seen_sha256[sh] = brand

        for mh in mmh3_list:
            if isinstance(mh, bool) or not isinstance(mh, int) or not (-2147483648 <= mh <= 2147483647):
                errors.append(f"Brand '{brand}' has invalid signed 32-bit mmh3: {mh!r}")
                continue
            if mh in ig_mmh3:
                errors.append(f"Brand '{brand}' mmh3 {mh} collides with ignored_generic")
            prev_b = seen_mmh3.get(mh)
            if prev_b and prev_b != brand:
                errors.append(f"Inter-brand mmh3 collision on {mh}: '{prev_b}' vs '{brand}'")
            seen_mmh3[mh] = brand

        for dh in dhash_list:
            if not isinstance(dh, str) or not _DHASH64_HEX_RE.match(dh):
                errors.append(f"Brand '{brand}' has invalid dhash64: {dh!r}")
                continue
            bc = int(dh, 16).bit_count()
            if not (DHASH_MIN_BITS <= bc <= DHASH_MAX_BITS):
                errors.append(
                    f"Brand '{brand}' dhash64 {dh} fails entropy bit_count bounds ({bc} not in {DHASH_MIN_BITS}..{DHASH_MAX_BITS})"
                )
            for ig_dh in ig_dhash:
                dist_ig = hamming_distance_hex64(dh, ig_dh)
                if dist_ig <= DHASH_MAX_HAMMING_DISTANCE:
                    errors.append(
                        f"Brand '{brand}' dhash64 {dh} collides with ignored_generic {ig_dh} (distance={dist_ig})"
                    )
            for other_brand, other_dh in seen_dhash:
                if other_brand == brand:
                    continue
                dist = hamming_distance_hex64(dh, other_dh)
                if dist <= DHASH_MAX_HAMMING_DISTANCE:
                    errors.append(
                        f"Inter-brand dhash64 collision (distance={dist} <= {DHASH_MAX_HAMMING_DISTANCE}): "
                        f"'{other_brand}' ({other_dh}) vs '{brand}' ({dh})"
                    )
            seen_dhash.append((brand, dh))

    return errors


def compile_favicon_hash_db(raw_data: dict[str, Any]) -> FaviconHashDB:
    ig = raw_data.get("ignored_generic") or {}
    ig_sha = frozenset(
        s.lower() for s in ig.get("sha256", []) if isinstance(s, str) and _SHA256_HEX_RE.match(s.lower())
    )
    ig_mmh3 = frozenset(
        m for m in ig.get("mmh3", []) if isinstance(m, int) and not isinstance(m, bool)
    )
    ig_dhash_ints = tuple(
        int(dh, 16)
        for dh in ig.get("dhash64", [])
        if isinstance(dh, str) and _DHASH64_HEX_RE.match(dh.lower())
    )

    sha_map: dict[str, str] = {}
    mmh3_map: dict[int, str] = {}
    dhash_list: list[tuple[str, int, str]] = []

    brands_obj = raw_data.get("brands") or {}
    if isinstance(brands_obj, dict):
        for raw_brand, entry in brands_obj.items():
            if not isinstance(entry, dict):
                continue
            brand = str(raw_brand).strip().lower()
            if not brand:
                continue
            for sh in entry.get("sha256", []):
                if isinstance(sh, str):
                    sh_low = sh.lower()
                    if _SHA256_HEX_RE.match(sh_low) and sh_low not in ig_sha:
                        sha_map.setdefault(sh_low, brand)
            for mh in entry.get("mmh3", []):
                if isinstance(mh, int) and not isinstance(mh, bool) and mh not in ig_mmh3:
                    mmh3_map.setdefault(mh, brand)
            for dh in entry.get("dhash64", []):
                if isinstance(dh, str):
                    dh_low = dh.lower()
                    if _DHASH64_HEX_RE.match(dh_low):
                        dh_int = int(dh_low, 16)
                        if DHASH_MIN_BITS <= dh_int.bit_count() <= DHASH_MAX_BITS:
                            dhash_list.append((brand, dh_int, dh_low))

    return FaviconHashDB(
        sha256_to_brand=sha_map,
        mmh3_to_brand=mmh3_map,
        dhash_entries=tuple(dhash_list),
        ignored_sha256=ig_sha,
        ignored_mmh3=ig_mmh3,
        ignored_dhash_ints=ig_dhash_ints,
    )


def _load_default_favicon_db() -> FaviconHashDB:
    if _FAVICON_HASHES_PATH.is_file():
        try:
            raw = json.loads(_FAVICON_HASHES_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return compile_favicon_hash_db(raw)
        except Exception:
            pass
    return compile_favicon_hash_db({"version": 1, "ignored_generic": {}, "brands": {}})


DEFAULT_FAVICON_DB: FaviconHashDB = _load_default_favicon_db()


def reload_default_favicon_db() -> FaviconHashDB:
    global DEFAULT_FAVICON_DB
    DEFAULT_FAVICON_DB = _load_default_favicon_db()
    return DEFAULT_FAVICON_DB


# =====================================================================
# 6. Сопоставление с брендом, владение доменом/SAN и генерация Finding
# =====================================================================


def match_favicon_digest(
    digest: Optional[FaviconDigest],
    *,
    page_reg_domain: str = "",
    is_trusted_domain: bool = False,
    is_user_allowlisted: bool = False,
    tls_san_domains: Optional[list[str]] = None,
    effective_brands: Optional[dict[str, set[str]]] = None,
    db: Optional[FaviconHashDB] = None,
    source_url_or_data: str = "",
) -> Optional[FaviconBrandMatch]:
    """
    Сопоставляет FaviconDigest с эталонной базой брендов и проверяет,
    что домен страницы НЕ принадлежит бренду (ни по official_domains/custom_brands, ни по TLS SAN).
    """
    if digest is None or is_trusted_domain or is_user_allowlisted:
        return None

    active_db = db if db is not None else DEFAULT_FAVICON_DB
    if digest.sha256 in active_db.ignored_sha256 or digest.mmh3 in active_db.ignored_mmh3:
        return None

    brands_map = effective_brands if effective_brands is not None else get_effective_brands_map()

    def _domain_owns_brand(brand_key: str) -> bool:
        official_set = brands_map.get(brand_key, set())
        if page_reg_domain and page_reg_domain in official_set:
            return True
        if cert_san_proves_brand_ownership(page_reg_domain, official_set, tls_san_domains):
            return True
        return False

    brand_sha = active_db.sha256_to_brand.get(digest.sha256)
    if brand_sha and not _domain_owns_brand(brand_sha):
        return FaviconBrandMatch(
            brand=brand_sha,
            match_type="sha256",
            matched_value=digest.sha256,
            hamming_distance=0,
            digest=digest,
            source_url_or_data=source_url_or_data,
        )

    brand_mmh3 = active_db.mmh3_to_brand.get(digest.mmh3)
    if brand_mmh3 and not _domain_owns_brand(brand_mmh3):
        return FaviconBrandMatch(
            brand=brand_mmh3,
            match_type="mmh3",
            matched_value=str(digest.mmh3),
            hamming_distance=0,
            digest=digest,
            source_url_or_data=source_url_or_data,
        )

    if digest.dhash64 is not None and digest.valid_entropy and active_db.dhash_entries:
        cand_int = int(digest.dhash64, 16)
        for ig_int in active_db.ignored_dhash_ints:
            if (cand_int ^ ig_int).bit_count() <= DHASH_MAX_HAMMING_DISTANCE:
                return None

        best_brand = ""
        best_ref_hex = ""
        best_dist = DHASH_MAX_HAMMING_DISTANCE + 1
        for ref_brand, ref_int, ref_hex in active_db.dhash_entries:
            dist = (cand_int ^ ref_int).bit_count()
            if dist < best_dist:
                best_dist = dist
                best_brand = ref_brand
                best_ref_hex = ref_hex
                if dist == 0:
                    break

        if best_brand and best_dist <= DHASH_MAX_HAMMING_DISTANCE and not _domain_owns_brand(best_brand):
            return FaviconBrandMatch(
                brand=best_brand,
                match_type="dhash64",
                matched_value=best_ref_hex,
                hamming_distance=best_dist,
                digest=digest,
                source_url_or_data=source_url_or_data,
            )

    return None


def has_duplicate_aitm_icon_finding(
    dom_findings: list[Finding],
    candidate: Optional[FaviconCandidate] = None,
) -> bool:
    """
    Дедупликация с dom_analyzer: если DOM_AITM_BRAND_CANONICAL_MISMATCH уже выставлен
    по этому же <link rel="icon">, повторный штраф за фавиконку не начисляется.
    """
    for f in dom_findings:
        if f.id != "DOM_AITM_BRAND_CANONICAL_MISMATCH":
            continue
        ev_low = (f.evidence or "").lower()
        if ev_low.startswith("<link") and "icon" in ev_low:
            if candidate is None or not candidate.raw_href:
                return True
            if candidate.raw_href[:80].lower() in ev_low:
                return True
    return False


def _format_source_preview(source: str) -> str:
    if not source:
        return "unknown"
    if source[:11].lower().startswith("data:image/"):
        comma = source.find(",")
        prefix = source[: min(comma + 1, 48)] if comma != -1 else source[:48]
        return f"{prefix}... ({len(source)} chars)"
    return source[:140]


def build_favicon_finding(
    match: FaviconBrandMatch,
    *,
    final_url: str,
    dom_findings: list[Finding],
    password_inputs: int = 0,
    seed_phrase_inputs: int = 0,
    has_first_step_login_form: bool = False,
    touches_wallet_provider: bool = False,
    candidate: Optional[FaviconCandidate] = None,
) -> Optional[Finding]:
    """
    Строит один из двух раздельных Finding ID:
    - DOM_FAVICON_BRAND_SPOOF_LOGIN (high, +48) при наличии сбора чувствительных данных / BitB / Web3;
    - DOM_FAVICON_BRAND_MISMATCH (medium, +28) без статической формы входа (триггер для Stage 2 Playwright).
    """
    if has_duplicate_aitm_icon_finding(dom_findings, candidate):
        return None

    has_bitb = any(f.id == "DOM_BITB_FAKE_WINDOW" for f in dom_findings)
    has_sensitive_lure = (
        password_inputs > 0
        or seed_phrase_inputs > 0
        or has_first_step_login_form
        or has_bitb
        or touches_wallet_provider
    )

    page_host = (urllib.parse.urlsplit(final_url).hostname or final_url or "unknown").lower()
    brand_upper = match.brand.upper()
    if match.match_type == "sha256":
        method_label = f"SHA-256={match.matched_value[:16]}..."
    elif match.match_type == "mmh3":
        method_label = f"Shodan mmh3={match.matched_value}"
    else:
        method_label = f"dHash64={match.matched_value} (Hamming={match.hamming_distance})"

    src_preview = _format_source_preview(match.source_url_or_data)
    evidence = f"Brand={match.brand} | {method_label} | Icon={src_preview}"

    if has_sensitive_lure:
        return Finding(
            id="DOM_FAVICON_BRAND_SPOOF_LOGIN",
            category="phishing",
            severity="high",
            score_impact=48,
            title=f"Подмена визуального отпечатка фавиконки бренда '{brand_upper}' на странице входа (AiTM / Клон)",
            description=(
                f"Страница сбора учетных данных или крипто-авторизации на чужом домене '{page_host}' "
                f"использует оригинальную фавиконку бренда '{brand_upper}' ({method_label}) — "
                "характерный признак AiTM-прокси (Evilginx / Tycoon2FA) или визуального фишингового клона."
            ),
            evidence=evidence,
        )

    return Finding(
        id="DOM_FAVICON_BRAND_MISMATCH",
        category="phishing",
        severity="medium",
        score_impact=28,
        title=f"Несоответствие фавиконки бренда '{brand_upper}' домену страницы",
        description=(
            f"На домене '{page_host}', не принадлежащем '{brand_upper}', обнаружена фирменная фавиконка "
            f"этого бренда ({method_label}). Возможна замаскированная фишинговая страница или SPA-загрузчик."
        ),
        evidence=evidence,
    )


async def resolve_candidate_digest(
    candidate: Optional[FaviconCandidate],
    *,
    allow_network_fetch: bool,
    favicon_fetcher: Optional[Callable[[str], Awaitable[Optional[bytes]]]] = None,
    cache: Optional[TTLLRUCache[str, Optional[FaviconDigest]]] = None,
) -> Optional[FaviconDigest]:
    """
    Преобразует FaviconCandidate в FaviconDigest:
    - data:image/* декодируется в памяти за 0 мс без сети;
    - HTTP(S) URL проверяется в TTLLRUCache(512) и при промахе скачивается через favicon_fetcher.
    """
    if candidate is None:
        return None

    if candidate.is_data_uri:
        raw_inline = decode_data_image_uri(candidate.url_or_data)
        if raw_inline is None:
            return None
        return compute_favicon_digest(raw_inline)

    active_cache = cache if cache is not None else FAVICON_DIGEST_CACHE
    hit, cached_digest = active_cache.get(candidate.url_or_data)
    if hit:
        return cached_digest

    if not allow_network_fetch or favicon_fetcher is None:
        return None

    raw_net = await favicon_fetcher(candidate.url_or_data)
    digest = compute_favicon_digest(raw_net) if raw_net else None
    active_cache.put(candidate.url_or_data, digest)
    return digest


def resolve_page_reg_domain(final_url: str) -> str:
    host = (urllib.parse.urlsplit((final_url or "").strip()).hostname or "").lower().strip(".")
    return get_registrable_domain(host) if host else ""
