from __future__ import annotations

import base64
import struct
import unittest
import zlib

from backend.analyzers.qr_analyzer import (
    _ALIGNMENT_CENTERS,
    _ALPHANUMERIC_CHARS,
    _EC_BITS_TO_LEVEL,
    _QR_BLOCK_TABLE,
    _build_function_mask,
    _encode_format_bits,
    _mask_bit,
    decode_qr_from_svg_text,
    decode_qr_image_bytes,
    decode_qr_matrix,
    extract_qr_api_payload,
    extract_qr_from_page,
    is_qr_one_time_or_sensitive_url,
    redact_sensitive_url_for_evidence,
)

# ECC codewords per block for V1..V10 × L/M/Q/H (ISO/IEC 18004 Table 9)
_ECC_CW_PER_BLOCK: dict[tuple[int, str], int] = {
    (1, "L"): 7, (1, "M"): 10, (1, "Q"): 13, (1, "H"): 17,
    (2, "L"): 10, (2, "M"): 16, (2, "Q"): 22, (2, "H"): 28,
    (3, "L"): 15, (3, "M"): 26, (3, "Q"): 18, (3, "H"): 22,
    (4, "L"): 20, (4, "M"): 18, (4, "Q"): 26, (4, "H"): 16,
    (5, "L"): 26, (5, "M"): 24, (5, "Q"): 18, (5, "H"): 22,
    (6, "L"): 18, (6, "M"): 16, (6, "Q"): 24, (6, "H"): 28,
    (7, "L"): 20, (7, "M"): 18, (7, "Q"): 18, (7, "H"): 26,
    (8, "L"): 24, (8, "M"): 22, (8, "Q"): 22, (8, "H"): 26,
    (9, "L"): 30, (9, "M"): 22, (9, "Q"): 20, (9, "H"): 24,
    (10, "L"): 18, (10, "M"): 26, (10, "Q"): 24, (10, "H"): 28,
}

_LEVEL_TO_EC_BITS = {v: k for k, v in _EC_BITS_TO_LEVEL.items()}


def _gf256_mul(x: int, y: int) -> int:
    res = 0
    for i in range(7, -1, -1):
        res = (res << 1) ^ ((res >> 7) * 0x11D)
        res ^= ((y >> i) & 1) * x
    return res


def _rs_compute_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf256_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf256_mul(root, 0x02)
    return result


def _rs_compute_remainder(data: bytes, divisor: list[int]) -> bytes:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for idx, coef in enumerate(divisor):
            result[idx] ^= _gf256_mul(coef, factor)
    return bytes(result)


class _BitBuffer:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def append(self, val: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            self.bits.append((val >> i) & 1)

    def append_eci(self, assignment: int) -> None:
        self.append(0b0111, 4)
        if assignment < 128:
            self.append(assignment, 8)
        elif assignment < 16384:
            self.append(0x8000 | assignment, 16)
        else:
            self.append(0xC00000 | assignment, 24)

    def append_numeric(self, digits: str, version: int) -> None:
        self.append(0b0001, 4)
        self.append(len(digits), 10 if version <= 9 else 12)
        i = 0
        while i + 3 <= len(digits):
            self.append(int(digits[i : i + 3]), 10)
            i += 3
        rem = len(digits) - i
        if rem == 2:
            self.append(int(digits[i : i + 2]), 7)
        elif rem == 1:
            self.append(int(digits[i : i + 1]), 4)

    def append_alphanumeric(self, text: str, version: int) -> None:
        self.append(0b0010, 4)
        self.append(len(text), 9 if version <= 9 else 11)
        i = 0
        while i + 2 <= len(text):
            v = _ALPHANUMERIC_CHARS.index(text[i]) * 45 + _ALPHANUMERIC_CHARS.index(text[i + 1])
            self.append(v, 11)
            i += 2
        if i < len(text):
            self.append(_ALPHANUMERIC_CHARS.index(text[i]), 6)

    def append_bytes(self, raw: bytes, version: int) -> None:
        self.append(0b0100, 4)
        self.append(len(raw), 8 if version <= 9 else 16)
        for b in raw:
            self.append(b, 8)

    def to_codewords(self, total_data_cw: int) -> bytes:
        cap_bits = total_data_cw * 8
        if len(self.bits) > cap_bits:
            raise ValueError(f"QR payload ({len(self.bits)} bits) exceeds capacity ({cap_bits} bits)")
        term = min(4, cap_bits - len(self.bits))
        if term > 0:
            self.append(0, term)
        while len(self.bits) % 8 != 0:
            self.bits.append(0)
        out = bytearray()
        for idx in range(0, len(self.bits), 8):
            val = 0
            for b in self.bits[idx : idx + 8]:
                val = (val << 1) | b
            out.append(val)
        pad_bytes = (0xEC, 0x11)
        p_idx = 0
        while len(out) < total_data_cw:
            out.append(pad_bytes[p_idx & 1])
            p_idx += 1
        return bytes(out[:total_data_cw])


def build_reference_qr_matrix(
    payload_or_buf: str | _BitBuffer,
    *,
    version: int | None = None,
    ec_level: str = "M",
    mask_id: int = 2,
) -> list[list[bool]]:
    """Эталонный генератор матрицы ISO/IEC 18004 (GF(256) RS + чередование блоков + маскирование)."""
    if version is None:
        raw_len = len(payload_or_buf.encode("utf-8")) if isinstance(payload_or_buf, str) else ((len(payload_or_buf.bits) + 7) // 8)
        for cand_v in range(1, 11):
            ng1, dg1, ng2, dg2 = _QR_BLOCK_TABLE[(cand_v, ec_level)]
            if (ng1 * dg1 + ng2 * dg2) >= raw_len + 3:
                version = cand_v
                break
        if version is None:
            version = 10

    num_g1, data_g1, num_g2, data_g2 = _QR_BLOCK_TABLE[(version, ec_level)]
    ecc_len = _ECC_CW_PER_BLOCK[(version, ec_level)]
    total_data_cw = num_g1 * data_g1 + num_g2 * data_g2

    if isinstance(payload_or_buf, _BitBuffer):
        buf = payload_or_buf
    else:
        buf = _BitBuffer()
        buf.append_bytes(payload_or_buf.encode("utf-8"), version)

    data_cw = buf.to_codewords(total_data_cw)
    divisor = _rs_compute_divisor(ecc_len)

    # Разбиение на блоки G1 и G2 + расчёт RS ECC + интерливинг (по столбцам!)
    block_lengths = [data_g1] * num_g1 + [data_g2] * num_g2
    data_blocks: list[bytes] = []
    ecc_blocks: list[bytes] = []
    pos = 0
    for blen in block_lengths:
        chunk = data_cw[pos : pos + blen]
        pos += blen
        data_blocks.append(chunk)
        ecc_blocks.append(_rs_compute_remainder(chunk, divisor))

    interleaved = bytearray()
    max_dlen = max(block_lengths)
    for col_i in range(max_dlen):
        for blk_i, dblk in enumerate(data_blocks):
            if col_i < len(dblk):
                interleaved.append(dblk[col_i])
    for col_i in range(ecc_len):
        for eblk in ecc_blocks:
            interleaved.append(eblk[col_i])

    n = 17 + 4 * version
    mat = [[False] * n for _ in range(n)]

    def _draw_finder(r0: int, c0: int) -> None:
        for dr in range(7):
            for dc in range(7):
                if max(abs(dr - 3), abs(dc - 3)) in (0, 1, 3):
                    mat[r0 + dr][c0 + dc] = True

    _draw_finder(0, 0)
    _draw_finder(0, n - 7)
    _draw_finder(n - 7, 0)

    for i in range(8, n - 8):
        mat[6][i] = (i % 2) == 0
        mat[i][6] = (i % 2) == 0

    centers = _ALIGNMENT_CENTERS[version]
    for ar in centers:
        for ac in centers:
            if (ar <= 8 and ac <= 8) or (ar <= 8 and ac >= n - 8) or (ar >= n - 8 and ac <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    mat[ar + dr][ac + dc] = max(abs(dr), abs(dc)) != 1

    # Dark module
    mat[4 * version + 9][8] = True

    # Version info for V7..V10
    if version >= 7:
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        vbits = (version << 12) | rem
        for idx in range(18):
            bit = bool((vbits >> idx) & 1)
            a = idx // 3
            b = (idx % 3) + (n - 11)
            mat[b][a] = bit
            mat[a][b] = bit

    func = _build_function_mask(version)
    stream_bits: list[int] = []
    for byte_val in interleaved:
        for b in range(7, -1, -1):
            stream_bits.append((byte_val >> b) & 1)

    bit_pos = 0
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if upward else range(n)
        for r in rows:
            for c in (col, col - 1):
                if not func[r][c]:
                    raw_bit = bool(stream_bits[bit_pos]) if bit_pos < len(stream_bits) else False
                    bit_pos += 1
                    mat[r][c] = raw_bit ^ _mask_bit(mask_id, r, c)
        upward = not upward
        col -= 2

    data5 = (_LEVEL_TO_EC_BITS[ec_level] << 3) | mask_id
    fbits = _encode_format_bits(data5)
    copy1_coords = [
        (0, 8), (1, 8), (2, 8), (3, 8), (4, 8), (5, 8),
        (7, 8), (8, 8), (8, 7), (8, 5), (8, 4), (8, 3), (8, 2), (8, 1), (8, 0),
    ]
    for idx, (r, c) in enumerate(copy1_coords):
        mat[r][c] = bool((fbits >> idx) & 1)
    for idx in range(8):
        mat[8][n - 1 - idx] = bool((fbits >> idx) & 1)
    for idx in range(8, 15):
        mat[n - 15 + idx][8] = bool((fbits >> idx) & 1)

    return mat


def render_matrix_to_png_bytes(
    matrix: list[list[bool]],
    *,
    scale: int = 6,
    quiet_zone: int = 4,
    invert: bool = False,
    target_canvas_px: int | None = None,
) -> bytes:
    """Рендерит булеву QR-матрицу в валидный grayscale PNG (включая дробный ресайз под <canvas>)."""
    n = len(matrix)
    total_modules = n + 2 * quiet_zone
    out_size = target_canvas_px if target_canvas_px is not None else (total_modules * scale)

    dark_val = 255 if invert else 0
    light_val = 0 if invert else 255

    raw_scanlines = bytearray()
    for py in range(out_size):
        raw_scanlines.append(0)  # Filter 0 (None)
        mod_r = int((py + 0.5) * total_modules / out_size) - quiet_zone
        for px in range(out_size):
            mod_c = int((px + 0.5) * total_modules / out_size) - quiet_zone
            is_dark = (0 <= mod_r < n and 0 <= mod_c < n and matrix[mod_r][mod_c])
            raw_scanlines.append(dark_val if is_dark else light_val)

    def _chunk(ctype: bytes, cdata: bytes) -> bytes:
        crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        return struct.pack(">I4s", len(cdata), ctype) + cdata + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", out_size, out_size, 8, 0, 0, 0, 0)
    idat = zlib.compress(bytes(raw_scanlines), level=6)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def render_matrix_to_bmp_bytes(matrix: list[list[bool]], *, scale: int = 4, quiet_zone: int = 2) -> bytes:
    n = len(matrix)
    total = (n + 2 * quiet_zone) * scale
    stride = ((total * 24 + 31) // 32) * 4
    pixels = bytearray(stride * total)
    for py in range(total):
        bmp_row = total - 1 - py
        mr = (py // scale) - quiet_zone
        row_off = bmp_row * stride
        for px in range(total):
            mc = (px // scale) - quiet_zone
            dark = 0 <= mr < n and 0 <= mc < n and matrix[mr][mc]
            c = 0 if dark else 255
            pixels[row_off + px * 3 : row_off + px * 3 + 3] = bytes((c, c, c))
    file_hdr = struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
    dib_hdr = struct.pack("<IiiHHIIiiII", 40, total, total, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    return file_hdr + dib_hdr + bytes(pixels)


def render_matrix_to_svg_path(matrix: list[list[bool]], *, quiet_zone: int = 4, segno_stroke: bool = False) -> str:
    n = len(matrix)
    vb = n + 2 * quiet_zone
    if segno_stroke:
        cmds: list[str] = []
        for r in range(n):
            c = 0
            while c < n:
                if matrix[r][c]:
                    start_c = c
                    while c < n and matrix[r][c]:
                        c += 1
                    cmds.append(f"M{start_c + quiet_zone} {r + quiet_zone + 0.5}h{c - start_c}")
                else:
                    c += 1
        d_str = "".join(cmds)
        return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb} {vb}"><path stroke="#000" d="{d_str}"/></svg>'

    cmds = [f"M0 0h{vb}v{vb}H0z"]  # Background canvas rect check
    fg_cmds: list[str] = []
    for r in range(n):
        c = 0
        while c < n:
            if matrix[r][c]:
                sc = c
                while c < n and matrix[r][c]:
                    c += 1
                x = sc + quiet_zone
                y = r + quiet_zone
                fg_cmds.append(f"M{x} {y}h{c - sc}v1H{x}z")
            else:
                c += 1
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb} {vb}">'
        f'<path fill="#ffffff" d="{cmds[0]}"/>'
        f'<path fill="#000000" d="{"".join(fg_cmds)}"/>'
        f"</svg>"
    )


def render_matrix_to_html_table(matrix: list[list[bool]], *, use_css_classes: bool = False) -> str:
    rows_html: list[str] = []
    for row in matrix:
        tds: list[str] = []
        for cell in row:
            if use_css_classes:
                cls = "qr-b" if cell else "qr-w"
                tds.append(f'<td class="{cls}"></td>')
            else:
                bg = "#000000" if cell else "#ffffff"
                tds.append(f'<td style="background-color:{bg};width:4px;height:4px"></td>')
        rows_html.append("<tr>" + "".join(tds) + "</tr>")
    style_block = "<style>.qr-b{background:#111}.qr-w{background:#fff}</style>" if use_css_classes else ""
    return f"{style_block}<table>{''.join(rows_html)}</table>"


class TestQrAnalyzerCore(unittest.TestCase):
    def test_iso18004_block_table_invariants_all_40_combinations(self) -> None:
        """Проверяет математический инвариант числа кодовых слов по всем 40 парам (V1..V10 × L/M/Q/H)."""
        for ver in range(1, 11):
            n = 17 + 4 * ver
            func = _build_function_mask(ver)
            raw_modules = sum(1 for r in range(n) for c in range(n) if not func[r][c])
            expected_total_cw = raw_modules // 8
            for ecl in ("L", "M", "Q", "H"):
                num_g1, data_g1, num_g2, data_g2 = _QR_BLOCK_TABLE[(ver, ecl)]
                ecc = _ECC_CW_PER_BLOCK[(ver, ecl)]
                computed_total = num_g1 * (data_g1 + ecc) + num_g2 * (data_g2 + ecc)
                self.assertEqual(
                    computed_total,
                    expected_total_cw,
                    f"Mismatch at V{ver}-{ecl}: {computed_total} != {expected_total_cw}",
                )

    def test_single_block_and_multiblock_deinterleaving_v1_v3h_v5m_v5q_v7q(self) -> None:
        # 1) Короткий URL (V1-L, 1 блок)
        short_url = "https://t.co/ab12"
        m_v1 = build_reference_qr_matrix(short_url, version=1, ec_level="L", mask_id=0)
        self.assertEqual(decode_qr_matrix(m_v1), short_url)

        # 2) V3-H (2 блока по 13 байт — чередование кодовых слов!)
        v3h_url = "https://auth-check.xyz/s"
        m_v3h = build_reference_qr_matrix(v3h_url, version=3, ec_level="H", mask_id=3)
        self.assertEqual(decode_qr_matrix(m_v3h), v3h_url)

        # 3) V5-M (2 блока по 43 байта — длинный фишинговый URL с параметрами)
        v5m_url = "https://microsoft-365-sso-verify.top/oauth2/authorize?client_id=9812&state=ab91f"
        m_v5m = build_reference_qr_matrix(v5m_url, version=5, ec_level="M", mask_id=5)
        self.assertEqual(decode_qr_matrix(m_v5m), v5m_url)

        # 4) V5-Q (неравные группы G1=2×15 + G2=2×16 = 4 блока с хвостом G2!)
        v5q_url = "https://secure-login-portal.icu/verify/session?uid=8841209"
        m_v5q = build_reference_qr_matrix(v5q_url, version=5, ec_level="Q", mask_id=4)
        self.assertEqual(decode_qr_matrix(m_v5q), v5q_url)

        # 5) V7-Q (Version Info 6x3/3x6 + 6 Alignment Patterns + 6 блоков G1=2×14, G2=4×15)
        v7q_url = "https://login-update-account-verification.xyz/sso/v2/confirm?req=9918273645"
        m_v7q = build_reference_qr_matrix(v7q_url, version=7, ec_level="Q", mask_id=6)
        self.assertEqual(decode_qr_matrix(m_v7q), v7q_url)

    def test_eci_header_and_mixed_alphanumeric_byte_numeric_segments(self) -> None:
        buf = _BitBuffer()
        buf.append_eci(26)  # UTF-8 ECI header (segno / zxing style)
        buf.append_alphanumeric("HTTPS://LOGIN-PORTAL.XYZ/ID/", version=4)
        buf.append_bytes("токен?u=".encode("utf-8"), version=4)
        buf.append_numeric("9081726354", version=4)

        m_mixed = build_reference_qr_matrix(buf, version=4, ec_level="M", mask_id=1)
        decoded = decode_qr_matrix(m_mixed)
        self.assertEqual(decoded, "HTTPS://LOGIN-PORTAL.XYZ/ID/токен?u=9081726354")

        # Проверяем также инвертированную, повёрнутую и зеркальную матрицу
        inv = [[not cell for cell in row] for row in m_mixed]
        self.assertEqual(decode_qr_matrix(inv), "HTTPS://LOGIN-PORTAL.XYZ/ID/токен?u=9081726354")
        mirrored = [[m_mixed[r][c] for r in range(len(m_mixed))] for c in range(len(m_mixed))]
        self.assertEqual(decode_qr_matrix(mirrored), "HTTPS://LOGIN-PORTAL.XYZ/ID/токен?u=9081726354")

    def test_raster_png_bmp_ico_and_fractional_canvas_scaling(self) -> None:
        url = "https://evil-mfa-sync.xyz/login?token=abc999"
        mat = build_reference_qr_matrix(url, version=4, ec_level="M", mask_id=2)

        # Обычный PNG, инвертированный PNG, дробный 256x256 <canvas> PNG (256 / 37 = 6.9189 px/mod) и 0 quiet zone
        png_std = render_matrix_to_png_bytes(mat, scale=5, quiet_zone=4)
        self.assertEqual(decode_qr_image_bytes(png_std), url)

        png_inv = render_matrix_to_png_bytes(mat, scale=5, quiet_zone=3, invert=True)
        self.assertEqual(decode_qr_image_bytes(png_inv), url)

        png_fractional = render_matrix_to_png_bytes(mat, quiet_zone=2, target_canvas_px=256)
        self.assertEqual(decode_qr_image_bytes(png_fractional), url)

        png_zero_qz = render_matrix_to_png_bytes(mat, scale=6, quiet_zone=0)
        self.assertEqual(decode_qr_image_bytes(png_zero_qz), url)

        bmp_bytes = render_matrix_to_bmp_bytes(mat, scale=4, quiet_zone=2)
        self.assertEqual(decode_qr_image_bytes(bmp_bytes), url)

        # Windows .ICO со встроенным PNG-кадром
        ico_hdr = struct.pack("<HHH", 0, 1, 1)
        ico_entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png_std), 22)
        ico_bytes = ico_hdr + ico_entry + png_std
        self.assertEqual(decode_qr_image_bytes(ico_bytes), url)

    def test_svg_path_fill_segno_stroke_rect_and_html_table_integrity(self) -> None:
        url = "https://sso-verify-office.top/qr"
        mat = build_reference_qr_matrix(url, version=3, ec_level="Q", mask_id=4)

        # 1) SvgPathImage (fill="#000" M..h..v..H..z + фоновый белый path + quiet zone)
        svg_fill_path = render_matrix_to_svg_path(mat, quiet_zone=4, segno_stroke=False)
        self.assertEqual(decode_qr_from_svg_text(svg_fill_path), url)

        # 2) Segno stroke="#000" (открытые горизонтальные линии M x y.5 h w)
        svg_segno = render_matrix_to_svg_path(mat, quiet_zone=4, segno_stroke=True)
        self.assertEqual(decode_qr_from_svg_text(svg_segno), url)

        # 3) Масштабированный SVG с <rect> и viewBox="0 0 370 370" (10 ед. на модуль)
        n = len(mat)
        rects = ['<rect width="370" height="370" fill="#ffffff"/>']
        for r in range(n):
            for c in range(n):
                if mat[r][c]:
                    rects.append(f'<rect x="{(c + 4) * 10}" y="{(r + 4) * 10}" width="10" height="10" fill="#000"/>')
        svg_rects = f'<svg viewBox="0 0 370 370">{"".join(rects)}</svg>'
        self.assertEqual(decode_qr_from_svg_text(svg_rects), url)

        # 4) HTML <table> (inline style и CSS-классы) + отклонение обрезанной неквадратной таблицы
        tbl_inline = render_matrix_to_html_table(mat, use_css_classes=False)
        res_tbl = extract_qr_from_page(final_url="https://page.example/", html_text=tbl_inline)
        self.assertEqual(res_tbl.http_urls, [url])

        tbl_css = render_matrix_to_html_table(mat, use_css_classes=True)
        res_css = extract_qr_from_page(final_url="https://page.example/", html_text=tbl_css)
        self.assertEqual(res_css.http_urls, [url])

        # Обрезанная таблица (потеряны последние 3 строки, как при MAX_DOM_NODES) -> отклоняется!
        truncated_rows = tbl_inline.rsplit("<tr>", 3)[0] + "</table>"
        res_trunc = extract_qr_from_page(final_url="https://page.example/", html_text=truncated_rows)
        self.assertEqual(res_trunc.http_urls, [])

    def test_level1_qr_api_js_constructors_canvas_attr_and_secret_redaction(self) -> None:
        self.assertEqual(
            extract_qr_api_payload(
                "https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=https%3A%2F%2Fphish.xyz%2Flogin"
            ),
            "https://phish.xyz/login",
        )
        self.assertEqual(
            extract_qr_api_payload(
                "https://chart.googleapis.com/chart?chs=250x250&cht=qr&chl=https%3A%2F%2Fevil.top%2Fmfa"
            ),
            "https://evil.top/mfa",
        )
        self.assertEqual(
            extract_qr_api_payload("https://quickchart.io/qr?text=https%3A%2F%2Fsteal.icu%2Fauth"),
            "https://steal.icu/auth",
        )

        # Canvas data-uc-qr-png + JS-конструкторы + дедупликация лимита <= 2 URL
        c_url = "https://canvas-quish.xyz/auth?token=super_secret_999&lang=ru"
        png_b64 = base64.b64encode(
            render_matrix_to_png_bytes(build_reference_qr_matrix(c_url, version=4, ec_level="L"), scale=4)
        ).decode("ascii")
        html = f"""
        <html><body>
          <canvas width="180" height="180" data-uc-qr-png="data:image/png;base64,{png_b64}"></canvas>
          <script>
            new QRious({{ element: document.getElementById('q'), value: "https://js-quish-2.top/pair?pair=tok777" }});
            kjua({{ text: "https://ignored-third-url.xyz/" }});
          </script>
        </body></html>
        """
        extracted = extract_qr_from_page(
            final_url="https://lure-host.org/",
            html_text=html,
            all_scripts_text=[
                'new QRious({ element: q, value: "https://js-quish-2.top/pair?pair=tok777" });',
                'kjua({ text: "https://ignored-third-url.xyz/" });',
            ],
        )
        self.assertEqual(len(extracted.http_urls), 2)
        self.assertEqual(extracted.http_urls[0], c_url)
        self.assertEqual(extracted.http_urls[1], "https://js-quish-2.top/pair?pair=tok777")
        self.assertTrue(is_qr_one_time_or_sensitive_url(c_url))
        self.assertTrue(is_qr_one_time_or_sensitive_url("otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP"))

        # Проверка маскирования токенов и удаления userinfo
        redacted = redact_sensitive_url_for_evidence(
            "https://admin:pass123@canvas-quish.xyz/auth?token=super_secret_999&lang=ru"
        )
        self.assertEqual(redacted, "https://canvas-quish.xyz/auth?token=[REDACTED]&lang=ru")
        self.assertNotIn("super_secret_999", redacted)
        self.assertNotIn("pass123", redacted)

    def test_health_capabilities_qr_zxing_and_safe_qr_image_fetcher(self) -> None:
        import asyncio
        import gzip
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from backend.app_service import ScannerService
        from backend.fetcher import fetch_qr_image_bytes
        from backend.storage import ScanStorage

        with tempfile.TemporaryDirectory() as tmpdir:
            with ScanStorage(db_path=Path(tmpdir) / "qr_health.db") as store:
                svc = ScannerService(storage=store)
                health = svc.get_health()
                caps = health.get("capabilities", {})
                self.assertIn("qr_zxing", caps)
                self.assertIsInstance(caps["qr_zxing"], bool)

        url = "https://remote-qr-test.xyz/auth"
        png_bytes = render_matrix_to_png_bytes(build_reference_qr_matrix(url, ec_level="M"), scale=5)
        gz_png = gzip.compress(png_bytes)

        def fake_hop(_u: str, _max_b: int, _t: float):
            return 200, {"content-type": "image/png", "content-encoding": "gzip"}, gz_png

        async def _run_fetch() -> bytes | None:
            with patch("backend.fetcher.async_validate_and_resolve_url", return_value=(None, "93.184.216.34")):
                return await fetch_qr_image_bytes("https://cdn.example.org/qr.png", hop_fn=fake_hop)

        fetched = asyncio.run(_run_fetch())
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(decode_qr_image_bytes(fetched), url)


class TestQrEngineAndScoringIntegration(unittest.TestCase):
    def test_extension_canvas_snapshot_decodes_offline_and_deduplicates_generic_lure(self) -> None:
        import asyncio
        import tempfile
        from pathlib import Path

        from backend.fetcher import FetchResult
        from backend.models import ScanRequest
        from backend.scanner.engine import execute_scan
        from backend.storage import ScanStorage

        qr_target = "https://microsoft-sso-verify.xyz/auth"
        png_b64 = base64.b64encode(
            render_matrix_to_png_bytes(build_reference_qr_matrix(qr_target, ec_level="M"), scale=5)
        ).decode("ascii")
        snapshot_html = f"""
        <html><head><title>Microsoft 365 Verification</title></head>
        <body>
          <h1>Scan QR code to verify your account</h1>
          <canvas width="200" height="200" data-uc-qr-png="data:image/png;base64,{png_b64}"></canvas>
        </body></html>
        """

        fetch_calls: list[tuple[str, bool]] = []
        headless_called = False

        async def mock_page_fetcher(*, target_url: str, rendered_html=None, skip_network_fetch: bool = False, **_kw):
            fetch_calls.append((target_url, skip_network_fetch))
            if rendered_html:
                return FetchResult(final_url=target_url, status_code=200, html_text=rendered_html, ssl_valid=True)
            return FetchResult(
                final_url=target_url,
                status_code=200,
                html_text="<html><body><form><input type='password'></form></body></html>",
                ssl_valid=True,
            )

        async def mock_headless(_url: str):
            nonlocal headless_called
            headless_called = True
            raise AssertionError("Playwright must not run when rendered_html is supplied")

        with tempfile.TemporaryDirectory() as tmpdir:
            with ScanStorage(db_path=Path(tmpdir) / "ext_canvas.db") as store:
                report = asyncio.run(
                    execute_scan(
                        ScanRequest(
                            url="https://corp-notice-board.org/update",
                            rendered_html=snapshot_html,
                            scan_external_scripts=False,
                        ),
                        storage=store,
                        page_fetcher=mock_page_fetcher,
                        headless_inspector=mock_headless,
                    )
                )

        self.assertFalse(headless_called)
        finding_ids = {f.id for f in report.findings}
        self.assertIn("DOM_QUISHING_MALICIOUS_QR_URL", finding_ids)
        self.assertNotIn("DOM_QUISHING_OR_IMAGE_LURE", finding_ids)
        self.assertIn(report.verdict, {"DANGEROUS", "CRITICAL"})
        self.assertEqual(report.recommended_action, "hard_block")

    def test_stage1_qr_mention_with_empty_canvas_auto_escalates_to_playwright(self) -> None:
        import asyncio
        import tempfile
        from pathlib import Path

        from backend.fetcher import FetchResult
        from backend.headless import HeadlessInspectResult
        from backend.models import ScanRequest
        from backend.scanner.engine import execute_scan
        from backend.storage import ScanStorage

        qr_target = "https://evil-mfa-capture.top/login"
        png_b64 = base64.b64encode(
            render_matrix_to_png_bytes(build_reference_qr_matrix(qr_target, ec_level="M"), scale=5)
        ).decode("ascii")
        stage1_html = """
        <html><head><title>Corporate Security Check</title></head>
        <body>
          <p>Please scan the QR code below using your corporate mobile authenticator app to verify your account session.</p>
          <canvas id="qr-box" width="220" height="220"></canvas>
          <script>window.renderCustomCanvasQr && window.renderCustomCanvasQr();</script>
        </body></html>
        """

        headless_runs: list[str] = []

        async def mock_page_fetcher(*, target_url: str, skip_network_fetch: bool = False, **_kw):
            if target_url == "https://portal-doc-viewer.org/check":
                return FetchResult(final_url=target_url, status_code=200, html_text=stage1_html, ssl_valid=True)
            return FetchResult(
                final_url=target_url,
                status_code=200,
                html_text="<html><title>Sign in</title><body><form><input type='password'></form></body></html>",
                ssl_valid=True,
            )

        async def mock_headless(url: str) -> HeadlessInspectResult:
            headless_runs.append(url)
            return HeadlessInspectResult(
                executed=True,
                rendered_html=stage1_html,
                canvas_data_urls=[f"data:image/png;base64,{png_b64}"],
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            with ScanStorage(db_path=Path(tmpdir) / "escalate.db") as store:
                report = asyncio.run(
                    execute_scan(
                        ScanRequest(url="https://portal-doc-viewer.org/check"),
                        storage=store,
                        page_fetcher=mock_page_fetcher,
                        headless_inspector=mock_headless,
                    )
                )

        # Stage 2 auto-escalated despite >= 40 chars of visible text and zero JS obfuscation!
        self.assertEqual(headless_runs, ["https://portal-doc-viewer.org/check"])
        finding_ids = {f.id for f in report.findings}
        self.assertIn("DOM_QUISHING_MALICIOUS_QR_URL", finding_ids)
        self.assertNotIn("DOM_QUISHING_OR_IMAGE_LURE", finding_ids)
        self.assertEqual(report.recommended_action, "hard_block")

    def test_depth_1_ceiling_db_metrics_isolation_and_token_redaction(self) -> None:
        import asyncio
        import tempfile
        from pathlib import Path

        from backend.fetcher import FetchResult
        from backend.metrics import metrics_registry
        from backend.models import ScanRequest
        from backend.scanner.engine import execute_scan
        from backend.storage import ScanStorage

        # Дочерний URL содержит секретный токен (?token=secret123), а также вложенный QR глубины 2
        depth1_sensitive_url = "https://auth-stealer.xyz/session?token=secret123&lang=en"
        depth1_normal_url = "https://nested-quish-parent.xyz/landing"
        depth2_forbidden_url = "https://depth2-must-never-be-scanned.top/pwn"

        svg_sensitive = render_matrix_to_svg_path(
            build_reference_qr_matrix(depth1_sensitive_url, ec_level="L"),
            segno_stroke=True,
        )
        svg_depth2 = render_matrix_to_svg_path(
            build_reference_qr_matrix(depth2_forbidden_url, ec_level="L"),
            segno_stroke=True,
        )
        parent_html = f"""
        <html><body>
          <h2>Verify your account via QR code</h2>
          {svg_sensitive}
          <img src="https://api.qrserver.com/v1/create-qr-code/?data={depth1_normal_url}" />
          <img src="https://api.qrserver.com/v1/create-qr-code/?data=otpauth%3A%2F%2Ftotp%2FAcme%3Fsecret%3DTOPSECRETOTP" />
        </body></html>
        """

        observed_fetches: dict[str, bool] = {}

        async def mock_page_fetcher(*, target_url: str, skip_network_fetch: bool = False, **_kw):
            observed_fetches[target_url] = skip_network_fetch
            if target_url == "https://parent-lure.org/login":
                return FetchResult(final_url=target_url, status_code=200, html_text=parent_html, ssl_valid=True)
            if target_url == depth1_normal_url:
                # Эта страница сама содержит QR-код глубины 2 — рекурсия должна остановиться на depth=1!
                return FetchResult(
                    final_url=target_url,
                    status_code=200,
                    html_text=f"<html><body>Scan QR {svg_depth2}</body></html>",
                    ssl_valid=True,
                )
            return FetchResult(final_url=target_url, status_code=200, html_text="", ssl_valid=True)

        before_total = metrics_registry.snapshot()["total_scans"]
        with tempfile.TemporaryDirectory() as tmpdir:
            with ScanStorage(db_path=Path(tmpdir) / "isolation.db") as store:
                report = asyncio.run(
                    execute_scan(
                        ScanRequest(url="https://parent-lure.org/login"),
                        storage=store,
                        page_fetcher=mock_page_fetcher,
                    )
                )
                history = store.list_history(limit=20)
                raw_json_dump = report.model_dump_json()

        after_total = metrics_registry.snapshot()["total_scans"]

        # 1) В истории БД ровно 1 запись (родительский скан), метрики увеличились ровно на 1!
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0].target_url, "https://parent-lure.org/login")
        self.assertEqual(after_total - before_total, 1)

        # 2) Одноразовый ?token=secret123 проверен с skip_network_fetch=True; otpauth:// и depth=2 не запрашивались!
        self.assertIs(observed_fetches.get(depth1_sensitive_url), True)
        self.assertIs(observed_fetches.get(depth1_normal_url), False)
        self.assertNotIn(depth2_forbidden_url, observed_fetches)
        self.assertFalse(any(u.startswith("otpauth:") for u in observed_fetches))

        # 3) Токен замаскирован как ?token=[REDACTED] и нигде не утёк в отчёт/БД
        qr_findings = [f for f in report.findings if f.id == "DOM_QUISHING_MALICIOUS_QR_URL"]
        self.assertEqual(len(qr_findings), 1)
        self.assertIn("?token=[REDACTED]&lang=en", qr_findings[0].evidence)
        self.assertNotIn("secret123", raw_json_dump)
        self.assertNotIn("TOPSECRETOTP", raw_json_dump)

    def test_suspicious_shortener_qr_and_zero_fp_on_appstore_and_same_safe_domain(self) -> None:
        import asyncio
        import tempfile
        from pathlib import Path

        from backend.fetcher import FetchResult
        from backend.models import ScanRequest
        from backend.scanner.engine import execute_scan
        from backend.storage import ScanStorage

        # 1) Нераскрытый сокращатель в контексте входа -> DOM_QUISHING_SUSPICIOUS_QR_URL (+45), без двойного штрафа
        shortener_html = """
        <html><body>
          <h2>Verify your account: scan QR code</h2>
          <img src="https://quickchart.io/qr?text=https%3A%2F%2Fbit.ly%2F3unexpanded%3Fqr%3D998877" />
        </body></html>
        """
        # 2) Официальный App Store (apps.apple.com) -> 0 FP (SAFE, подавление DOM_QUISHING_OR_IMAGE_LURE)
        appstore_html = """
        <html><body>
          <h2>Сканируйте QR-код для входа в мобильное приложение</h2>
          <img src="https://api.qrserver.com/v1/create-qr-code/?data=https%3A%2F%2Fapps.apple.com%2Fru%2Fapp%2Fid123456789" />
        </body></html>
        """
        # 3) Тот же регистрационный домен (m.acme-safe.org на acme-safe.org, даже при возрасте 45 дн.) -> SAFE (0 FP)
        same_dom_svg = render_matrix_to_svg_path(
            build_reference_qr_matrix("https://m.acme-safe.org/welcome", ec_level="L"),
            segno_stroke=True,
        )
        same_dom_html = f"""
        <html><body>
          <p>Отсканируйте QR-код для перехода на мобильную версию</p>
          {same_dom_svg}
        </body></html>
        """

        async def mock_page_fetcher(*, target_url: str, skip_network_fetch: bool = False, **_kw):
            if target_url == "https://notice-portal.org/verify":
                return FetchResult(final_url=target_url, status_code=200, html_text=shortener_html, ssl_valid=True)
            if target_url == "https://my-fintech-app.ru/download":
                return FetchResult(final_url=target_url, status_code=200, html_text=appstore_html, ssl_valid=True)
            if target_url == "https://acme-safe.org/mobile":
                return FetchResult(final_url=target_url, status_code=200, html_text=same_dom_html, ssl_valid=True)
            if target_url == "https://m.acme-safe.org/welcome":
                return FetchResult(
                    final_url=target_url,
                    status_code=200,
                    html_text="<html><body><h1>Welcome to Acme Mobile</h1></body></html>",
                    ssl_valid=True,
                )
            return FetchResult(final_url=target_url, status_code=200, html_text="", ssl_valid=True)

        with tempfile.TemporaryDirectory() as tmpdir:
            with ScanStorage(db_path=Path(tmpdir) / "fp_dedup.db") as store:
                rep_short = asyncio.run(
                    execute_scan(
                        ScanRequest(url="https://notice-portal.org/verify"),
                        storage=store,
                        page_fetcher=mock_page_fetcher,
                    )
                )
                rep_store = asyncio.run(
                    execute_scan(
                        ScanRequest(url="https://my-fintech-app.ru/download"),
                        storage=store,
                        page_fetcher=mock_page_fetcher,
                    )
                )
                rep_same = asyncio.run(
                    execute_scan(
                        ScanRequest(url="https://acme-safe.org/mobile", simulated_domain_age_days=45),
                        storage=store,
                        page_fetcher=mock_page_fetcher,
                    )
                )

        short_ids = {f.id for f in rep_short.findings}
        self.assertIn("DOM_QUISHING_SUSPICIOUS_QR_URL", short_ids)
        self.assertNotIn("DOM_QUISHING_OR_IMAGE_LURE", short_ids)
        self.assertEqual(rep_short.risk_score, 45)
        self.assertIn("?qr=[REDACTED]", rep_short.findings[0].evidence)

        self.assertEqual(rep_store.verdict, "SAFE")
        self.assertEqual(rep_store.risk_score, 0)
        self.assertEqual(rep_store.findings, [])
        dom_check_store = next(c for c in rep_store.checks if c.id == "dom_phishing")
        self.assertEqual(dom_check_store.status, "pass")

        self.assertEqual(rep_same.verdict, "SAFE")
        self.assertEqual(rep_same.risk_score, 0)
        self.assertEqual(rep_same.findings, [])


if __name__ == "__main__":
    unittest.main()
