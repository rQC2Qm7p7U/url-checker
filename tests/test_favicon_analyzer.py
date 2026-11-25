from __future__ import annotations

import asyncio
import base64
import gzip
import json
import struct
import tempfile
import unittest
import urllib.parse
import zlib
from pathlib import Path
from unittest.mock import patch

import tests.helpers  # noqa: F401  (sets isolated URL_CHECKER_DATA_DIR before backend imports)

from backend.analyzers.favicon_analyzer import (
    FAVICON_DIGEST_CACHE,
    FaviconDigest,
    build_favicon_finding,
    clear_favicon_cache,
    compile_favicon_hash_db,
    compute_favicon_digest,
    decode_data_image_uri,
    detect_favicon_format,
    extract_best_favicon_candidate,
    hamming_distance_hex64,
    match_favicon_digest,
    murmurhash3_x86_32,
    resolve_candidate_digest,
    shodan_favicon_mmh3,
    validate_favicon_hashes_data,
)
from backend.analyzers.url_analyzer import BRAND_OFFICIAL_DOMAINS
from backend.common.cache import TTLLRUCache
from backend.fetcher import (
    MAX_FAVICON_BYTES,
    FetchResult,
    _sync_http_get_hop,
    fetch_favicon_bytes,
    validate_and_resolve_url,
)
from backend.headless import HeadlessInspectResult
from backend.models import Finding, ScanRequest
from backend.scanner.engine import execute_scan
from backend.storage import ScanStorage
from backend.user_rules import UserRulesStore
from scripts.sync_favicons import run_favicon_sync

ROOT_DIR = Path(__file__).resolve().parent.parent


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def _encode_rgba_png(
    width: int,
    height: int,
    pixels: list[list[tuple[int, int, int, int]]],
    *,
    filter_type: int = 0,
) -> bytes:
    """Строит валидный RGBA PNG с заданным scanline-фильтром (0..4)."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    bpp = 4
    row_bytes = width * 4
    prev = bytearray(row_bytes)
    raw_stream = bytearray()

    for y in range(height):
        cur = bytearray(row_bytes)
        for x in range(width):
            r, g, b, a = pixels[y][x]
            off = x * 4
            cur[off], cur[off + 1], cur[off + 2], cur[off + 3] = r, g, b, a

        filt_row = bytearray(row_bytes)
        if filter_type == 0:
            filt_row[:] = cur
        elif filter_type == 1:
            for i in range(row_bytes):
                left = cur[i - bpp] if i >= bpp else 0
                filt_row[i] = (cur[i] - left) & 0xFF
        elif filter_type == 2:
            for i in range(row_bytes):
                filt_row[i] = (cur[i] - prev[i]) & 0xFF
        elif filter_type == 3:
            for i in range(row_bytes):
                left = cur[i - bpp] if i >= bpp else 0
                filt_row[i] = (cur[i] - ((left + prev[i]) >> 1)) & 0xFF
        elif filter_type == 4:
            for i in range(row_bytes):
                left = cur[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                filt_row[i] = (cur[i] - _paeth(left, up, up_left)) & 0xFF

        raw_stream.append(filter_type)
        raw_stream.extend(filt_row)
        prev = cur

    idat = zlib.compress(bytes(raw_stream), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _encode_palette_png(
    width: int,
    height: int,
    palette_rgba: list[tuple[int, int, int, int]],
    index_grid: list[list[int]],
) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 3, 0, 0, 0)
    plte = b"".join(struct.pack("BBB", r, g, b) for r, g, b, _a in palette_rgba)
    trns = bytes(a for _r, _g, _b, a in palette_rgba)
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw.extend(index_grid[y])
    idat = zlib.compress(bytes(raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"PLTE", plte)
        + _png_chunk(b"tRNS", trns)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _make_msft_quadrant_pixels(size: int = 32) -> tuple[
    list[list[tuple[int, int, int, int]]],
    list[tuple[int, int, int, int]],
    list[list[int]],
]:
    palette = [
        (255, 255, 255, 0),    # 0: transparent
        (0xF2, 0x50, 0x22, 255),  # 1: top-left orange-red
        (0x7F, 0xBA, 0x00, 255),  # 2: top-right green
        (0x00, 0xA4, 0xEF, 255),  # 3: bottom-left blue
        (0xFF, 0xB9, 0x00, 255),  # 4: bottom-right yellow
    ]
    pad = max(1, (size * 3) // 32)
    mid_lo = (size // 2) - 2
    mid_hi = size // 2
    hi = size - 1 - pad

    rgba_rows: list[list[tuple[int, int, int, int]]] = []
    idx_rows: list[list[int]] = []
    for y in range(size):
        r_row: list[tuple[int, int, int, int]] = []
        i_row: list[int] = []
        for x in range(size):
            if pad <= x <= mid_lo and pad <= y <= mid_lo:
                idx = 1
            elif mid_hi + 1 <= x <= hi and pad <= y <= mid_lo:
                idx = 2
            elif pad <= x <= mid_lo and mid_hi + 1 <= y <= hi:
                idx = 3
            elif mid_hi + 1 <= x <= hi and mid_hi + 1 <= y <= hi:
                idx = 4
            else:
                idx = 0
            i_row.append(idx)
            r_row.append(palette[idx])
        rgba_rows.append(r_row)
        idx_rows.append(i_row)
    return rgba_rows, palette, idx_rows


def _build_ico_from_entries(entries: list[tuple[int, int, int, bytes]]) -> bytes:
    """entries: list of (width, height, bit_count, payload_bytes)."""
    header = struct.pack("<HHH", 0, 1, len(entries))
    dir_offset = 6 + 16 * len(entries)
    dir_parts: list[bytes] = []
    data_parts: list[bytes] = []
    cur_off = dir_offset
    for w, h, bpp, payload in entries:
        bw = 0 if w >= 256 else w
        bh = 0 if h >= 256 else h
        dir_parts.append(struct.pack("<BBBBHHII", bw, bh, 0, 0, 1, bpp, len(payload), cur_off))
        data_parts.append(payload)
        cur_off += len(payload)
    return header + b"".join(dir_parts) + b"".join(data_parts)


def _encode_ico_32bit_bgra_dib(width: int, height: int, pixels: list[list[tuple[int, int, int, int]]]) -> bytes:
    # Важно: biHeight в .ico удваивается (height * 2), строки идут снизу вверх
    xor_rows = bytearray()
    and_stride = ((width + 31) // 32) * 4
    and_rows = bytearray()
    for dib_y in range(height):
        vis_y = height - 1 - dib_y
        for x in range(width):
            r, g, b, a = pixels[vis_y][x]
            xor_rows.extend((b, g, r, a))
        and_row = bytearray(and_stride)
        for x in range(width):
            if pixels[vis_y][x][3] == 0:
                and_row[x >> 3] |= 1 << (7 - (x & 7))
        and_rows.extend(and_row)

    bih = struct.pack(
        "<IiiHHIIiiII",
        40,
        width,
        height * 2,
        1,
        32,
        0,
        len(xor_rows) + len(and_rows),
        0,
        0,
        0,
        0,
    )
    return bih + bytes(xor_rows) + bytes(and_rows)


def _encode_ico_indexed_dib(
    width: int,
    height: int,
    bit_count: int,
    palette_rgba: list[tuple[int, int, int, int]],
    index_grid: list[list[int]],
) -> bytes:
    assert bit_count in (4, 8)
    num_colors = 1 << bit_count
    rgbquads = bytearray()
    for i in range(num_colors):
        if i < len(palette_rgba):
            r, g, b, _a = palette_rgba[i]
        else:
            r, g, b = 0, 0, 0
        rgbquads.extend((b, g, r, 0))

    xor_stride = ((width * bit_count + 31) // 32) * 4
    and_stride = ((width + 31) // 32) * 4
    xor_rows = bytearray()
    and_rows = bytearray()

    for dib_y in range(height):
        vis_y = height - 1 - dib_y
        x_row = bytearray(xor_stride)
        a_row = bytearray(and_stride)
        for x in range(width):
            idx = index_grid[vis_y][x]
            if bit_count == 8:
                x_row[x] = idx
            else:
                if (x & 1) == 0:
                    x_row[x >> 1] |= (idx & 0x0F) << 4
                else:
                    x_row[x >> 1] |= idx & 0x0F
            if palette_rgba[idx][3] == 0:
                a_row[x >> 3] |= 1 << (7 - (x & 7))
        xor_rows.extend(x_row)
        and_rows.extend(a_row)

    bih = struct.pack(
        "<IiiHHIIiiII",
        40,
        width,
        height * 2,
        1,
        bit_count,
        0,
        len(xor_rows) + len(and_rows),
        0,
        0,
        num_colors,
        0,
    )
    return bih + bytes(rgbquads) + bytes(xor_rows) + bytes(and_rows)


class TestFaviconAnalyzerCore(unittest.TestCase):
    def setUp(self) -> None:
        clear_favicon_cache()

    def tearDown(self) -> None:
        clear_favicon_cache()

    def test_magic_bytes_validation_and_soft_404_rejection(self) -> None:
        rgba, _, _ = _make_msft_quadrant_pixels(16)
        png_bytes = _encode_rgba_png(16, 16, rgba)
        ico_bytes = _build_ico_from_entries([(16, 16, 32, png_bytes)])

        self.assertEqual(detect_favicon_format(png_bytes), "png")
        self.assertEqual(detect_favicon_format(ico_bytes), "ico")
        self.assertEqual(detect_favicon_format(b"GIF89a\x01\x00\x01\x00\x00\x00\x00;"), "gif")
        self.assertEqual(detect_favicon_format(b"RIFF\x24\x00\x00\x00WEBPVP8 "), "webp")
        self.assertEqual(detect_favicon_format(b"\xff\xd8\xff\xe0\x00\x10JFIF"), "jpeg")
        self.assertEqual(
            detect_favicon_format(b'  \xef\xbb\xbf<?xml version="1.0"?><svg viewBox="0 0 16 16"></svg>'),
            "svg",
        )
        self.assertEqual(detect_favicon_format(b'<svg xmlns="http://www.w3.org/2000/svg"></svg>'), "svg")

        # HTML Soft-404 (даже если внутри HTML есть встроенная <svg> иконка!) обязан отбрасываться
        soft_404_html = b"<!DOCTYPE html><html><head><title>404</title></head><body><svg></svg></body></html>"
        self.assertIsNone(detect_favicon_format(soft_404_html))
        self.assertIsNone(compute_favicon_digest(soft_404_html))
        self.assertIsNone(detect_favicon_format(b"<html><body>Not found</body></html>"))
        self.assertIsNone(detect_favicon_format(b'{"error": "not_found"}'))
        self.assertIsNone(detect_favicon_format(b""))
        self.assertIsNone(detect_favicon_format(png_bytes + b"\x00" * 140_000))

    def test_shodan_murmurhash3_x86_32_vectors_and_rfc2045_linewraps(self) -> None:
        # Канонические SMHasher векторы MurmurHash3_x86_32 (включая отрицательные signed int32 и хвосты 1..3 байта)
        self.assertEqual(murmurhash3_x86_32(b"", seed=0), 0)
        self.assertEqual(murmurhash3_x86_32(b"", seed=1), 0x514E28B7)
        self.assertEqual(murmurhash3_x86_32(b"a", seed=0), 1009084850)
        self.assertEqual(murmurhash3_x86_32(b"ab", seed=0), -1681926305)
        self.assertEqual(murmurhash3_x86_32(b"abc", seed=0), -1277324294)  # 0xB3DD93FA signed int32
        self.assertEqual(murmurhash3_x86_32(b"hello", seed=0), 0x248BFA47)
        self.assertEqual(murmurhash3_x86_32(b"Hello, world!", seed=0x9747B28C), 0x24884CBA)

        # На полезной нагрузке > 57 байт RFC 2045 base64.encodebytes вставляет '\n' каждые 76 символов (Shodan-совместимость)
        payload = bytes(range(120))
        with_newlines = base64.encodebytes(payload)
        without_newlines = base64.b64encode(payload)
        self.assertIn(b"\n", with_newlines.rstrip(b"\n"))
        self.assertEqual(shodan_favicon_mmh3(payload), murmurhash3_x86_32(with_newlines, seed=0))
        self.assertNotEqual(shodan_favicon_mmh3(payload), murmurhash3_x86_32(without_newlines, seed=0))

    def test_png_all_five_filters_palette_trns_and_decompression_bomb_guard(self) -> None:
        rgba32, palette, idx_grid = _make_msft_quadrant_pixels(32)
        digests = [compute_favicon_digest(_encode_rgba_png(32, 32, rgba32, filter_type=f)) for f in range(5)]
        for f_type, dig in enumerate(digests):
            self.assertIsNotNone(dig, f"Filter {f_type} failed to decode")
            assert dig is not None
            self.assertEqual(dig.dhash64, "88c8c8888c8c8c8c")
            self.assertTrue(dig.valid_entropy)

        # Indexed Palette PNG (color_type=3 + PLTE + tRNS) должен давать идентичный dhash64
        pal_png = _encode_palette_png(32, 32, palette, idx_grid)
        pal_dig = compute_favicon_digest(pal_png)
        self.assertIsNotNone(pal_dig)
        assert pal_dig is not None
        self.assertEqual(pal_dig.dhash64, "88c8c8888c8c8c8c")
        self.assertTrue(pal_dig.valid_entropy)

        # Однотонная белая/пустая заглушка отсекается фильтром энтропии (valid_entropy=False)
        solid_pixels = [[(240, 240, 240, 255) for _ in range(16)] for _ in range(16)]
        solid_dig = compute_favicon_digest(_encode_rgba_png(16, 16, solid_pixels))
        self.assertIsNotNone(solid_dig)
        assert solid_dig is not None
        self.assertFalse(solid_dig.valid_entropy)

        # PNG Decompression Bomb: маленький IDAT, распаковывающийся в миллионы нулей при холсте 16x16
        ihdr_16 = struct.pack(">IIBBBBB", 16, 16, 8, 6, 0, 0, 0)
        bomb_idat = zlib.compress(b"\x00" * (4 * 1024 * 1024), level=9)
        self.assertLess(len(bomb_idat), 16_384)
        bomb_png = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", ihdr_16)
            + _png_chunk(b"IDAT", bomb_idat)
            + _png_chunk(b"IEND", b"")
        )
        bomb_dig = compute_favicon_digest(bomb_png)
        self.assertIsNotNone(bomb_dig)
        assert bomb_dig is not None
        self.assertIsNone(bomb_dig.dhash64)
        self.assertFalse(bomb_dig.valid_entropy)

    def test_ico_png_32bit_bgra_and_4bit_8bit_paletted_dib_cross_format_equivalence(self) -> None:
        rgba32, palette, idx_grid = _make_msft_quadrant_pixels(32)
        png32 = _encode_rgba_png(32, 32, rgba32)
        png_dig = compute_favicon_digest(png32)
        assert png_dig is not None and png_dig.dhash64 is not None

        ico_embedded_png = _build_ico_from_entries([(32, 32, 32, png32)])
        ico_bgra32 = _build_ico_from_entries([(32, 32, 32, _encode_ico_32bit_bgra_dib(32, 32, rgba32))])
        ico_pal8 = _build_ico_from_entries(
            [(32, 32, 8, _encode_ico_indexed_dib(32, 32, 8, palette, idx_grid))]
        )
        ico_pal4 = _build_ico_from_entries(
            [(32, 32, 4, _encode_ico_indexed_dib(32, 32, 4, palette, idx_grid))]
        )

        for label, ico_raw in (
            ("png-in-ico", ico_embedded_png),
            ("32bit-bgra", ico_bgra32),
            ("8bit-paletted", ico_pal8),
            ("4bit-paletted", ico_pal4),
        ):
            dig = compute_favicon_digest(ico_raw)
            self.assertIsNotNone(dig, label)
            assert dig is not None and dig.dhash64 is not None
            self.assertTrue(dig.valid_entropy, label)
            dist = hamming_distance_hex64(png_dig.dhash64, dig.dhash64)
            self.assertEqual(dist, 0, f"{label} dhash mismatch: {dig.dhash64} vs {png_dig.dhash64}")

        # Мультикадровый .ico (16x16 пустой + 32x32 бренд + 48x48 пустой) обязан выбрать 32x32
        blank16 = _encode_rgba_png(16, 16, [[(255, 255, 255, 255) for _ in range(16)] for _ in range(16)])
        blank48 = _encode_rgba_png(48, 48, [[(255, 255, 255, 255) for _ in range(48)] for _ in range(48)])
        multi_ico = _build_ico_from_entries(
            [
                (16, 16, 32, blank16),
                (48, 48, 32, blank48),
                (32, 32, 4, _encode_ico_indexed_dib(32, 32, 4, palette, idx_grid)),
            ]
        )
        multi_dig = compute_favicon_digest(multi_ico)
        assert multi_dig is not None
        self.assertEqual(multi_dig.dhash64, png_dig.dhash64)

    def test_extract_best_favicon_candidate_base_href_filters_and_priority(self) -> None:
        # 1) Учёт <base href="...">, игнорирование mask-icon, 512x512 и сторонних агрегаторов
        html_cloned = """
        <html>
          <head>
            <base href="https://cdn.evil-clone-assets.org/portal/v2/">
            <link rel="mask-icon" href="safari-pinned-tab.svg" color="#5bbad5">
            <link rel="icon" sizes="512x512" href="pwa-512.png">
            <link rel="icon" sizes="256x256" href="pwa-256.png">
            <link rel="icon" href="https://www.google.com/s2/favicons?domain=paypal.com&sz=64">
            <link rel="icon" href="https://t0.gstatic.com/faviconV2?client=SOCIAL&url=https://apple.com">
            <link rel="icon" href="https://icons.duckduckgo.com/ip3/microsoft.com.ico">
            <link rel="icon" href="https://favicone.com/chase.com">
            <link rel="apple-touch-icon" href="apple-180.png">
            <link rel="shortcut icon" sizes="32x32" href="img/brand32.ico">
          </head>
          <body></body>
        </html>
        """
        cand = extract_best_favicon_candidate(html_cloned, "https://phish-gateway.xyz/auth")
        self.assertIsNotNone(cand)
        assert cand is not None
        self.assertFalse(cand.is_data_uri)
        self.assertFalse(cand.is_default_fallback)
        self.assertEqual(cand.url_or_data, "https://cdn.evil-clone-assets.org/portal/v2/img/brand32.ico")

        # 2) Inline data:image/... имеет наивысший приоритет над сетевыми <link>
        html_inline = """
        <html><head>
          <link rel="icon" href="https://phish.xyz/remote.ico">
          <link rel="icon" href="data:image/png;base64,iVBORw0KGgo=">
        </head></html>
        """
        cand_inline = extract_best_favicon_candidate(html_inline, "https://phish.xyz/login")
        assert cand_inline is not None
        self.assertTrue(cand_inline.is_data_uri)
        self.assertTrue(cand_inline.url_or_data.startswith("data:image/png;base64,"))
        self.assertEqual(decode_data_image_uri(cand_inline.url_or_data), b"\x89PNG\r\n\x1a\n")

        # 3) При отсутствии подходящих <link> fallback '/favicon.ico' строится от final_url, а НЕ от чужого <base>!
        html_only_filtered = """
        <html><head>
          <base href="https://static.other-host.org/app/">
          <link rel="mask-icon" href="pinned.svg">
          <link rel="icon" href="https://www.google.com/s2/favicons?domain=github.com">
        </head></html>
        """
        cand_fb = extract_best_favicon_candidate(html_only_filtered, "https://aitm-proxy.top/signin/step1")
        assert cand_fb is not None
        self.assertTrue(cand_fb.is_default_fallback)
        self.assertEqual(cand_fb.url_or_data, "https://aitm-proxy.top/favicon.ico")

    def test_favicon_hashes_json_schema_brands_membership_and_zero_collisions(self) -> None:
        db_path = ROOT_DIR / "backend" / "favicon_hashes.json"
        raw_db = json.loads(db_path.read_text(encoding="utf-8"))
        errors = validate_favicon_hashes_data(raw_db, BRAND_OFFICIAL_DOMAINS)
        self.assertEqual(errors, [], f"favicon_hashes.json validation failed: {errors}")

        # Проверим, что валидатор гарантированно ловит межбрендовую коллизию dHash (расстояние <= 3 бит)
        bad_db = {
            "version": 1,
            "ignored_generic": {"sha256": [], "mmh3": [], "dhash64": []},
            "brands": {
                "microsoft": {"sha256": [], "mmh3": [], "dhash64": ["88c8c8888c8c8c8c"]},
                "paypal": {"sha256": [], "mmh3": [], "dhash64": ["88c8c8888c8c8c8d"]},  # 1 bit diff
            },
        }
        bad_errs = validate_favicon_hashes_data(bad_db, BRAND_OFFICIAL_DOMAINS)
        self.assertTrue(any("Inter-brand dhash64 collision" in e for e in bad_errs))

    def test_sync_favicons_dry_run_apply_and_collision_rejection(self) -> None:
        rgba32, _, _ = _make_msft_quadrant_pixels(32)
        msft_png = _encode_rgba_png(32, 32, rgba32)
        # Инвертированный паттерн для второго бренда (большое расстояние Хэмминга)
        inv_pixels = [[(255 - r, 255 - g, 255 - b, 255) for r, g, b, _a in row] for row in rgba32]
        paypal_png = _encode_rgba_png(32, 32, inv_pixels)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            brands_file = tmp / "brands.json"
            db_file = tmp / "favicon_hashes.json"
            brands_file.write_text(
                json.dumps({"brands": {"microsoft": ["microsoft.com"], "paypal": ["paypal.com"]}}),
                encoding="utf-8",
            )
            initial_db = {
                "version": 1,
                "ignored_generic": {"sha256": [], "mmh3": [], "dhash64": []},
                "brands": {
                    "microsoft": {"sha256": [], "mmh3": [-1486895734], "dhash64": []},
                    "paypal": {"sha256": [], "mmh3": [1652699220], "dhash64": []},
                },
            }
            db_file.write_text(json.dumps(initial_db), encoding="utf-8")
            before_bytes = db_file.read_bytes()

            def fake_http(url: str, **_kwargs) -> bytes:
                if "microsoft.com" in url:
                    return b'<html><head><link rel="icon" href="/fav.png"></head></html>' if url.endswith("/") else msft_png
                # Намеренно отдаём ту же иконку Microsoft для PayPal -> обязана быть отклонена как коллизия!
                if "paypal.com" in url:
                    return msft_png if url.endswith(".ico") else b"<html></html>"
                return paypal_png

            dry_rep = run_favicon_sync(
                favicon_db_path=db_file,
                brands_path=brands_file,
                apply_changes=False,
                http_get_bytes=fake_http,
            )
            self.assertFalse(dry_rep.applied)
            self.assertEqual(dry_rep.validation_errors, [])
            self.assertEqual(db_file.read_bytes(), before_bytes)
            by_brand = {o.brand: o for o in dry_rep.outcomes}
            self.assertTrue(by_brand["microsoft"].added_sha256)
            self.assertIn("collides with brand 'microsoft'", by_brand["paypal"].skipped_collision)

            apply_rep = run_favicon_sync(
                favicon_db_path=db_file,
                brands_path=brands_file,
                apply_changes=True,
                http_get_bytes=fake_http,
            )
            self.assertTrue(apply_rep.applied)
            saved_db = json.loads(db_file.read_text(encoding="utf-8"))
            self.assertEqual(len(saved_db["brands"]["microsoft"]["sha256"]), 1)
            self.assertEqual(saved_db["brands"]["paypal"]["sha256"], [])

    def test_ownership_san_deduplication_and_digest_cache(self) -> None:
        rgba32, palette, idx_grid = _make_msft_quadrant_pixels(32)
        # Фишер пересохранил иконку Microsoft в 4-битный .ico (меняются sha256 и mmh3, но сохраняется dHash64!)
        reencoded_ico = _build_ico_from_entries(
            [(32, 32, 4, _encode_ico_indexed_dib(32, 32, 4, palette, idx_grid))]
        )
        dig = compute_favicon_digest(reencoded_ico)
        assert dig is not None

        db = compile_favicon_hash_db(
            json.loads((ROOT_DIR / "backend" / "favicon_hashes.json").read_text(encoding="utf-8"))
        )

        # 1) Чужой домен -> совпадение с microsoft по dhash64
        m_foreign = match_favicon_digest(
            dig,
            page_reg_domain="evilginx-login.xyz",
            db=db,
            source_url_or_data="https://evilginx-login.xyz/favicon.ico",
        )
        self.assertIsNotNone(m_foreign)
        assert m_foreign is not None
        self.assertEqual(m_foreign.brand, "microsoft")
        self.assertEqual(m_foreign.match_type, "dhash64")

        # 2) Официальный домен (microsoftonline.com) -> None (0 FP)
        self.assertIsNone(
            match_favicon_digest(dig, page_reg_domain="microsoftonline.com", db=db)
        )

        # 3) Дочерний корпоративный домен, подтверждённый валидным TLS SAN сертификатом с microsoft.com -> None (0 FP)
        self.assertIsNone(
            match_favicon_digest(
                dig,
                page_reg_domain="msft-enterprise-sso.net",
                tls_san_domains=["*.msft-enterprise-sso.net", "microsoft.com"],
                db=db,
            )
        )

        # 4) Дедупликация с DOM_AITM_BRAND_CANONICAL_MISMATCH на том же <link rel="icon">
        cand = extract_best_favicon_candidate(
            '<link rel="shortcut icon" href="https://aadcdn.msftauth.net/shared/1.0/content/images/favicon_a.ico">',
            "https://evilginx-login.xyz/auth",
        )
        dup_dom = [
            Finding(
                id="DOM_AITM_BRAND_CANONICAL_MISMATCH",
                category="phishing",
                severity="critical",
                score_impact=55,
                title="AiTM",
                description="AiTM",
                evidence='<link rel="shortcut icon" href="https://aadcdn.msftauth.net/shared/1.0/content/images/favicon_a.ico">',
            )
        ]
        self.assertIsNone(
            build_favicon_finding(
                m_foreign,
                final_url="https://evilginx-login.xyz/auth",
                dom_findings=dup_dom,
                password_inputs=1,
                candidate=cand,
            )
        )

        # 5) TTLLRUCache хранит только FaviconDigest (повторный вызов не дёргает сеть)
        local_cache: TTLLRUCache[str, FaviconDigest | None] = TTLLRUCache(max_entries=8, ttl_seconds=3600)
        fetch_calls = 0

        async def _count_fetch(_url: str) -> bytes:
            nonlocal fetch_calls
            fetch_calls += 1
            return reencoded_ico

        net_cand = extract_best_favicon_candidate("", "https://evilginx-login.xyz/login")
        d1 = asyncio.run(
            resolve_candidate_digest(
                net_cand, allow_network_fetch=True, favicon_fetcher=_count_fetch, cache=local_cache
            )
        )
        d2 = asyncio.run(
            resolve_candidate_digest(
                net_cand, allow_network_fetch=True, favicon_fetcher=_count_fetch, cache=local_cache
            )
        )
        self.assertEqual(fetch_calls, 1)
        self.assertEqual(d1, d2)
        self.assertEqual(len(FAVICON_DIGEST_CACHE), 0)

    def test_fetcher_allow_image_bytes_gzip_deflate_zip_bomb_and_ssrf_guard(self) -> None:
        rgba32, palette, idx_grid = _make_msft_quadrant_pixels(32)
        ico_raw = _build_ico_from_entries(
            [(32, 32, 4, _encode_ico_indexed_dib(32, 32, 4, palette, idx_grid))]
        )
        png_raw = _encode_rgba_png(32, 32, rgba32)
        gzipped_ico = gzip.compress(ico_raw, compresslevel=9)
        deflated_png = zlib.compress(png_raw, level=9)

        # 1) Проверка _sync_http_get_hop: allow_image_bytes=False сбрасывает image/png в b"",
        #    а allow_image_bytes=True читает image/png, но блокирует video/* и исполняемые .exe!
        class _FakeHTTPResp:
            def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
                self.status = status
                self._headers = headers
                self._body = body

            def getheaders(self) -> list[tuple[str, str]]:
                return self._headers

            def read(self, amt: int = -1) -> bytes:
                return self._body[:amt] if amt >= 0 else self._body

        class _FakeHTTPConn:
            resp_to_return: _FakeHTTPResp

            def __init__(self, *_args, **_kwargs) -> None:
                pass

            def request(self, *_args, **_kwargs) -> None:
                pass

            def getresponse(self) -> _FakeHTTPResp:
                return self.resp_to_return

            def close(self) -> None:
                pass

        resolved = (urllib.parse.urlsplit("http://cdn.example/fav.png"), "93.184.216.34")
        with patch("backend.fetcher.http.client.HTTPConnection", _FakeHTTPConn):
            _FakeHTTPConn.resp_to_return = _FakeHTTPResp(200, [("Content-Type", "image/png")], png_raw)
            _st0, _h0, body_html_mode, *_ = _sync_http_get_hop(
                "http://cdn.example/fav.png", MAX_FAVICON_BYTES, 3.0, resolved, allow_image_bytes=False
            )
            self.assertEqual(body_html_mode, b"")

            _st1, _h1, body_img_mode, *_ = _sync_http_get_hop(
                "http://cdn.example/fav.png", MAX_FAVICON_BYTES, 3.0, resolved, allow_image_bytes=True
            )
            self.assertEqual(body_img_mode, png_raw)

            _FakeHTTPConn.resp_to_return = _FakeHTTPResp(200, [("Content-Type", "video/mp4")], b"MP4DATA")
            _st2, _h2, body_vid_mode, *_ = _sync_http_get_hop(
                "http://cdn.example/clip.mp4", MAX_FAVICON_BYTES, 3.0, resolved, allow_image_bytes=True
            )
            self.assertEqual(body_vid_mode, b"")

            _FakeHTTPConn.resp_to_return = _FakeHTTPResp(
                200, [("Content-Type", "application/x-msdownload")], b"MZ\x90\x00"
            )
            _st3, _h3, body_exe_mode, *_ = _sync_http_get_hop(
                "http://cdn.example/drop.exe", MAX_FAVICON_BYTES, 3.0, resolved, allow_image_bytes=True
            )
            self.assertEqual(body_exe_mode, b"")

        # 2) Проверка fetch_favicon_bytes: gzip, raw deflate, zip-bomb > 128 KB, 302 редирект и SSRF-блок
        async def _fake_async_resolve(url_str: str, timeout: float = 2.5):
            parsed = urllib.parse.urlsplit(url_str)
            host = (parsed.hostname or "").lower()
            if host in {"127.0.0.1", "169.254.169.254", "localhost"}:
                return validate_and_resolve_url(url_str)
            return parsed, "93.184.216.34"

        zip_bomb_gz = gzip.compress(b"\x00" * (MAX_FAVICON_BYTES + 65_536), compresslevel=9)
        self.assertLess(len(zip_bomb_gz), 4096)

        def _fav_hop(url_str: str, _max_b: int, _timeout: float):
            if url_str == "https://phish.example/favicon.ico":
                return 302, {"Location": "/assets/msft.ico"}, b""
            if url_str == "https://phish.example/assets/msft.ico":
                return 200, {"Content-Type": "image/x-icon", "Content-Encoding": "gzip"}, gzipped_ico
            if url_str == "https://phish.example/deflate.png":
                return 200, {"Content-Type": "image/png", "Content-Encoding": "deflate"}, deflated_png
            if url_str == "https://phish.example/bomb.ico":
                return 200, {"Content-Type": "image/x-icon", "Content-Encoding": "gzip"}, zip_bomb_gz
            if url_str == "https://phish.example/ssrf.ico":
                return 302, {"Location": "http://169.254.169.254/latest/meta-data/"}, b""
            return 404, {"Content-Type": "text/plain"}, b"Not Found"

        with patch("backend.fetcher.async_validate_and_resolve_url", side_effect=_fake_async_resolve):
            unpacked_ico = asyncio.run(
                fetch_favicon_bytes("https://phish.example/favicon.ico", hop_fn=_fav_hop)
            )
            self.assertEqual(unpacked_ico, ico_raw)

            unpacked_png = asyncio.run(
                fetch_favicon_bytes("https://phish.example/deflate.png", hop_fn=_fav_hop)
            )
            self.assertEqual(unpacked_png, png_raw)

            self.assertIsNone(
                asyncio.run(fetch_favicon_bytes("https://phish.example/bomb.ico", hop_fn=_fav_hop))
            )
            self.assertIsNone(
                asyncio.run(fetch_favicon_bytes("https://phish.example/ssrf.ico", hop_fn=_fav_hop))
            )


class TestFaviconEngineAndScoringIntegration(unittest.TestCase):
    def setUp(self) -> None:
        clear_favicon_cache()
        self._tmp = tempfile.TemporaryDirectory()
        self.storage = ScanStorage(db_path=Path(self._tmp.name) / "favicon_int.db")
        rgba32, palette, idx_grid = _make_msft_quadrant_pixels(32)
        self.msft_ico = _build_ico_from_entries(
            [(32, 32, 4, _encode_ico_indexed_dib(32, 32, 4, palette, idx_grid))]
        )
        self.msft_png = _encode_rgba_png(32, 32, rgba32)
        self.msft_data_uri = "data:image/png;base64," + base64.b64encode(self.msft_png).decode("ascii")

    def tearDown(self) -> None:
        self.storage.close()
        self._tmp.cleanup()
        clear_favicon_cache()

    def test_aitm_login_form_triggers_spoof_login_and_compound_critical_hard_block(self) -> None:
        # Evilginx / SingleFile клон с обфусцированным текстом (без слова Microsoft в URL/Title),
        # но с оригинальной фавиконкой и формой входа -> CRITICAL / hard_block
        async def _fake_page(**_kwargs):
            return FetchResult(
                final_url="https://sso-auth-gateway.xyz/session",
                status_code=200,
                content_type="text/html; charset=utf-8",
                redirect_chain=["https://sso-auth-gateway.xyz/session"],
                ssl_valid=True,
                html_text=(
                    f'<html><head><title>Corporate Portal Sign In</title>'
                    f'<link rel="icon" href="{self.msft_data_uri}"></head>'
                    f'<body><form action="/post"><input type="password" name="pw"></form></body></html>'
                ),
            )

        rep = asyncio.run(
            execute_scan(
                ScanRequest(url="https://sso-auth-gateway.xyz/session", force_rescan=True),
                storage=self.storage,
                page_fetcher=_fake_page,
            )
        )
        f_ids = {f.id for f in rep.findings}
        self.assertIn("DOM_FAVICON_BRAND_SPOOF_LOGIN", f_ids)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", f_ids)
        self.assertEqual(rep.verdict, "CRITICAL")
        self.assertGreaterEqual(rep.risk_score, 88)
        self.assertEqual(rep.recommended_action, "hard_block")
        compound = next(f for f in rep.findings if f.id == "COMPOUND_CREDENTIAL_PHISHING")
        self.assertIn("MICROSOFT", compound.title)
        dom_check = next(c for c in rep.checks if c.id == "dom_phishing")
        self.assertEqual(dom_check.status, "fail")

    def test_mismatch_without_login_avoids_false_hard_block_and_escalates_to_stage2(self) -> None:
        fav_calls: list[str] = []

        async def _fake_fav_fetch(url: str):
            fav_calls.append(url)
            return self.msft_ico

        # 1) Страница с фавиконкой бренда БЕЗ формы входа + шумные эвристики (DANGEROUS 50..79)
        #    НЕ должна вызывать ложный hard_block (только soft_warn), если Stage 2 не нашёл форму!
        async def _page_no_login_noisy(**_kwargs):
            return FetchResult(
                final_url="https://promo-landing.org/welcome",
                status_code=200,
                content_type="text/html; charset=utf-8",
                redirect_chain=["https://promo-landing.org/welcome"],
                ssl_valid=True,
                html_text=(
                    "<html><head><title>Welcome to Annual Tech Conference</title>"
                    '<link rel="icon" href="/static/fav.ico"></head>'
                    '<body oncontextmenu="return false">'
                    "<p>Welcome to our annual independent developer community event registration overview page.</p>"
                    "</body></html>"
                ),
                inline_scripts=["navigator.clipboard.readText();"],
            )

        hl_calls_1 = 0

        async def _hl_unavailable(_url: str):
            nonlocal hl_calls_1
            hl_calls_1 += 1
            return HeadlessInspectResult(executed=False)

        rep_soft = asyncio.run(
            execute_scan(
                ScanRequest(url="https://promo-landing.org/welcome", force_rescan=True),
                storage=self.storage,
                page_fetcher=_page_no_login_noisy,
                headless_inspector=_hl_unavailable,
                favicon_fetcher=_fake_fav_fetch,
            )
        )
        self.assertEqual(hl_calls_1, 1)  # Авто-эскалация в Stage 2 была запрошена!
        soft_ids = {f.id for f in rep_soft.findings}
        self.assertIn("DOM_FAVICON_BRAND_MISMATCH", soft_ids)
        self.assertNotIn("DOM_FAVICON_BRAND_SPOOF_LOGIN", soft_ids)
        self.assertEqual(rep_soft.verdict, "DANGEROUS")
        self.assertEqual(rep_soft.recommended_action, "soft_warn")  # НЕ hard_block!

        # 2) Авто-эскалация в Stage 2 Playwright: в живом DOM появляется форма пароля при неизменном <link rel="icon">
        #    -> 0 повторных скачиваний фавиконки + апгрейд до DOM_FAVICON_BRAND_SPOOF_LOGIN и CRITICAL / hard_block!
        clear_favicon_cache()
        fav_calls.clear()

        async def _page_cloaked_gate(**_kwargs):
            return FetchResult(
                final_url="https://cloaked-aitm-gate.org/check",
                status_code=200,
                content_type="text/html; charset=utf-8",
                redirect_chain=["https://cloaked-aitm-gate.org/check"],
                ssl_valid=True,
                html_text=(
                    "<html><head><title>Checking your browser connection security</title>"
                    '<link rel="icon" href="https://cloaked-aitm-gate.org/fav.ico"></head>'
                    "<body><p>Please wait a moment while we verify your session parameters before redirecting.</p></body></html>"
                ),
            )

        async def _hl_reveals_password(_url: str):
            return HeadlessInspectResult(
                executed=True,
                rendered_html=(
                    "<html><head><link rel='icon' href='https://cloaked-aitm-gate.org/fav.ico'></head>"
                    "<body><form action='/harvest'><input type='password' name='passwd'></form></body></html>"
                ),
            )

        rep_upgraded = asyncio.run(
            execute_scan(
                ScanRequest(url="https://cloaked-aitm-gate.org/check", force_rescan=True),
                storage=self.storage,
                page_fetcher=_page_cloaked_gate,
                headless_inspector=_hl_reveals_password,
                favicon_fetcher=_fake_fav_fetch,
            )
        )
        self.assertEqual(fav_calls, ["https://cloaked-aitm-gate.org/fav.ico"])  # Ровно 1 загрузка, без пересчёта!
        upg_ids = {f.id for f in rep_upgraded.findings}
        self.assertIn("DOM_FAVICON_BRAND_SPOOF_LOGIN", upg_ids)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", upg_ids)
        self.assertNotIn("DOM_FAVICON_BRAND_MISMATCH", upg_ids)
        self.assertEqual(rep_upgraded.verdict, "CRITICAL")
        self.assertEqual(rep_upgraded.recommended_action, "hard_block")

        # 3) Смена URL <link rel="icon"> в живом DOM Stage 2 вызывает дельта-перепроверку новой иконки
        clear_favicon_cache()
        fav_calls.clear()
        blank_png = _encode_rgba_png(16, 16, [[(245, 245, 245, 255) for _ in range(16)] for _ in range(16)])

        async def _fav_delta_fetch(url: str):
            fav_calls.append(url)
            if url.endswith("/initial-blank.png"):
                return blank_png
            return self.msft_ico

        async def _page_dynamic_icon(**_kwargs):
            return FetchResult(
                final_url="https://dyn-icon-phish.org/app",
                status_code=200,
                content_type="text/html; charset=utf-8",
                redirect_chain=["https://dyn-icon-phish.org/app"],
                ssl_valid=True,
                html_text=(
                    "<html><head><link rel='icon' href='https://dyn-icon-phish.org/initial-blank.png'></head>"
                    "<body><div id='root'></div><script src='/bundle.js'></script></body></html>"
                ),
                external_script_urls=["https://dyn-icon-phish.org/bundle.js"],
            )

        async def _hl_swaps_icon_and_form(_url: str):
            return HeadlessInspectResult(
                executed=True,
                rendered_html=(
                    "<html><head><link rel='icon' href='https://dyn-icon-phish.org/real-msft.ico'></head>"
                    "<body><form><input type='password' name='pw'></form></body></html>"
                ),
            )

        rep_dyn = asyncio.run(
            execute_scan(
                ScanRequest(url="https://dyn-icon-phish.org/app", force_rescan=True),
                storage=self.storage,
                page_fetcher=_page_dynamic_icon,
                headless_inspector=_hl_swaps_icon_and_form,
                favicon_fetcher=_fav_delta_fetch,
            )
        )
        self.assertEqual(
            fav_calls,
            [
                "https://dyn-icon-phish.org/initial-blank.png",
                "https://dyn-icon-phish.org/real-msft.ico",
            ],
        )
        self.assertEqual(rep_dyn.verdict, "CRITICAL")
        self.assertIn("DOM_FAVICON_BRAND_SPOOF_LOGIN", {f.id for f in rep_dyn.findings})

    def test_official_domains_tls_san_allowlist_and_skip_network_fetch_privacy(self) -> None:
        net_calls: list[str] = []

        async def _should_not_be_called(url: str):
            net_calls.append(url)
            return self.msft_ico

        # 1) Официальный доверенный домен (login.microsoftonline.com) -> SAFE, 0 запросов фавиконки
        async def _official_msft(**_kwargs):
            return FetchResult(
                final_url="https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                status_code=200,
                content_type="text/html; charset=utf-8",
                redirect_chain=["https://login.microsoftonline.com/common/oauth2/v2.0/authorize"],
                ssl_valid=True,
                html_text="<html><head><link rel='icon' href='/favicon.ico'></head><body><form><input type='password'></form></body></html>",
            )

        rep_off = asyncio.run(
            execute_scan(
                ScanRequest(url="https://login.microsoftonline.com/common/oauth2/v2.0/authorize", force_rescan=True),
                storage=self.storage,
                page_fetcher=_official_msft,
                favicon_fetcher=_should_not_be_called,
            )
        )
        self.assertEqual(rep_off.verdict, "SAFE")
        self.assertEqual(net_calls, [])

        # 2) Валидный TLS SAN сертификат, связывающий дочерний домен с microsoft.com -> SAFE (0 ложных!)
        async def _san_subsidiary(**_kwargs):
            return FetchResult(
                final_url="https://sso.msft-regional-auth.net/login",
                status_code=200,
                content_type="text/html; charset=utf-8",
                redirect_chain=["https://sso.msft-regional-auth.net/login"],
                ssl_valid=True,
                ssl_cert_san_domains=["*.msft-regional-auth.net", "microsoft.com"],
                html_text=(
                    f'<html><head><link rel="icon" href="{self.msft_data_uri}"></head>'
                    "<body><h1>Welcome</h1></body></html>"
                ),
            )

        rep_san = asyncio.run(
            execute_scan(
                ScanRequest(url="https://sso.msft-regional-auth.net/login", force_rescan=True),
                storage=self.storage,
                page_fetcher=_san_subsidiary,
            )
        )
        self.assertEqual(rep_san.verdict, "SAFE")
        self.assertEqual(rep_san.findings, [])

        # 3) skip_network_fetch=True и rendered_html при scan_external_scripts=False -> 0 сетевых запросов!
        async def _skip_page(**_kwargs):
            return FetchResult(
                final_url="https://one-time-magic.org/verify?token=secret123",
                status_code=200,
                html_text="<html><head><link rel='icon' href='https://one-time-magic.org/fav.ico'></head><body>ok</body></html>",
            )

        rep_skip = asyncio.run(
            execute_scan(
                ScanRequest(
                    url="https://one-time-magic.org/verify?token=secret123",
                    skip_network_fetch=True,
                    force_rescan=True,
                ),
                storage=self.storage,
                page_fetcher=_skip_page,
                favicon_fetcher=_should_not_be_called,
            )
        )
        self.assertEqual(net_calls, [])
        self.assertEqual(rep_skip.verdict, "SAFE")

        rep_live_dom_no_ext = asyncio.run(
            execute_scan(
                ScanRequest(
                    url="https://tab-snapshot.org/page",
                    rendered_html="<html><head><link rel='icon' href='https://tab-snapshot.org/fav.ico'></head><body>ok</body></html>",
                    scan_external_scripts=False,
                    force_rescan=True,
                ),
                storage=self.storage,
                favicon_fetcher=_should_not_be_called,
            )
        )
        self.assertEqual(net_calls, [])
        self.assertEqual(rep_live_dom_no_ext.verdict, "SAFE")

        # 4) Пользовательский Allowlist -> 0 сетевых запросов за фавиконкой
        async def _allow_page(**_kwargs):
            return FetchResult(
                final_url="https://partner-sso.example/login",
                status_code=200,
                redirect_chain=["https://partner-sso.example/login"],
                html_text="<html><head><link rel='icon' href='https://partner-sso.example/fav.ico'></head><body>ok</body></html>",
            )

        rules = UserRulesStore(file_path=Path(self._tmp.name) / "rules.json")
        rules.save_rules({"allowlist_domains": ["partner-sso.example"]})
        with patch("backend.scanner.engine.user_rules", rules):
            rep_allow = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://partner-sso.example/login", force_rescan=True),
                    storage=self.storage,
                    page_fetcher=_allow_page,
                    favicon_fetcher=_should_not_be_called,
                )
            )
        self.assertEqual(net_calls, [])
        self.assertEqual(rep_allow.verdict, "SAFE")


if __name__ == "__main__":
    unittest.main()
