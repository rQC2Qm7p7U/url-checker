from __future__ import annotations

import struct
import zlib
from typing import Optional

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
BMP_SIGNATURE = b"BM"

DEFAULT_MAX_RASTER_BYTES = 524_288  # 512 KB hard ceiling for raster decoding
DEFAULT_MAX_RASTER_DIMENSION = 512


def composite_luma_on_white(r: int, g: int, b: int, a: int) -> float:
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


def _unfilter_png_scanline(
    filter_type: int,
    scan: bytes | bytearray | memoryview,
    prev_row: bytearray,
    cur_row: bytearray,
    row_bytes: int,
    bpp: int,
) -> bool:
    if filter_type == 0:
        cur_row[:] = scan
        return True
    if filter_type == 1:
        for i in range(row_bytes):
            left = cur_row[i - bpp] if i >= bpp else 0
            cur_row[i] = (scan[i] + left) & 0xFF
        return True
    if filter_type == 2:
        for i in range(row_bytes):
            cur_row[i] = (scan[i] + prev_row[i]) & 0xFF
        return True
    if filter_type == 3:
        for i in range(row_bytes):
            left = cur_row[i - bpp] if i >= bpp else 0
            up = prev_row[i]
            cur_row[i] = (scan[i] + ((left + up) >> 1)) & 0xFF
        return True
    if filter_type == 4:
        for i in range(row_bytes):
            left = cur_row[i - bpp] if i >= bpp else 0
            up = prev_row[i]
            up_left = prev_row[i - bpp] if i >= bpp else 0
            cur_row[i] = (scan[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        return True
    return False


def _png_gray_scanline_to_luma(
    cur_row: bytearray,
    width: int,
    bit_depth: int,
    trans_gray: Optional[int],
) -> list[float]:
    row_luma: list[float] = []
    if bit_depth < 8:
        max_val = (1 << bit_depth) - 1
        for s in _unpack_subbyte_samples(cur_row, width, bit_depth):
            g8 = (s * 255) // max_val
            a = 0 if (trans_gray is not None and s == trans_gray) else 255
            row_luma.append(composite_luma_on_white(g8, g8, g8, a))
    else:
        stride = 1 if bit_depth == 8 else 2
        for x in range(width):
            g8 = cur_row[x * stride]
            a = 0 if (trans_gray is not None and g8 == trans_gray) else 255
            row_luma.append(composite_luma_on_white(g8, g8, g8, a))
    return row_luma


def _png_scanline_to_luma(
    cur_row: bytearray,
    *,
    width: int,
    color_type: int,
    bit_depth: int,
    palette: list[tuple[int, int, int]],
    trns_bytes: bytes,
    trans_gray: Optional[int],
    trans_rgb: Optional[tuple[int, int, int]],
) -> list[float]:
    if color_type == 0:
        return _png_gray_scanline_to_luma(cur_row, width, bit_depth, trans_gray)

    row_luma: list[float] = []
    if color_type == 2:
        step = 3 if bit_depth == 8 else 6
        ch_stride = 1 if bit_depth == 8 else 2
        for x in range(width):
            base = x * step
            r = cur_row[base]
            g = cur_row[base + ch_stride]
            b = cur_row[base + 2 * ch_stride]
            a = 0 if (trans_rgb is not None and (r, g, b) == trans_rgb) else 255
            row_luma.append(composite_luma_on_white(r, g, b, a))
        return row_luma

    if color_type == 3:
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
            row_luma.append(composite_luma_on_white(r, g, b, a))
        return row_luma

    if color_type == 4:
        step = 2 if bit_depth == 8 else 4
        a_off = 1 if bit_depth == 8 else 2
        for x in range(width):
            base = x * step
            row_luma.append(composite_luma_on_white(cur_row[base], cur_row[base], cur_row[base], cur_row[base + a_off]))
        return row_luma

    step = 4 if bit_depth == 8 else 8
    ch_stride = 1 if bit_depth == 8 else 2
    for x in range(width):
        base = x * step
        row_luma.append(
            composite_luma_on_white(
                cur_row[base],
                cur_row[base + ch_stride],
                cur_row[base + 2 * ch_stride],
                cur_row[base + 3 * ch_stride],
            )
        )
    return row_luma


def _parse_png_trns_keys(
    color_type: int,
    bit_depth: int,
    trns_bytes: bytes,
) -> tuple[Optional[int], Optional[tuple[int, int, int]]]:
    if color_type == 0 and len(trns_bytes) >= 2:
        raw_tg = struct.unpack_from(">H", trns_bytes, 0)[0]
        return ((raw_tg >> 8) if bit_depth == 16 else raw_tg), None
    if color_type == 2 and len(trns_bytes) >= 6:
        tr, tg, tb = struct.unpack_from(">HHH", trns_bytes, 0)
        shift = 8 if bit_depth == 16 else 0
        return None, ((tr >> shift) & 0xFF, (tg >> shift) & 0xFF, (tb >> shift) & 0xFF)
    return None, None


def _parse_png_ihdr(
    chunk_data: bytes,
    max_dimension: int,
) -> Optional[tuple[int, int, int, int, int, int, int]]:
    if len(chunk_data) != 13:
        return None
    width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", chunk_data)
    if (
        width < 1
        or height < 1
        or width > max_dimension
        or height > max_dimension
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
    return width, height, bit_depth, color_type, bpp, row_bytes, expected_raw


def decode_png_luminance(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_RASTER_BYTES,
    max_dimension: int = DEFAULT_MAX_RASTER_DIMENSION,
) -> Optional[tuple[int, int, list[list[float]]]]:
    """
    Безопасный декодер PNG на чистом Python с защитой от zlib-бомб и ограничением холста.
    Поддерживает IHDR, PLTE, tRNS, IDAT и все 5 scanline-фильтров (None, Sub, Up, Average, Paeth)
    для Grayscale (0), RGB (2), Palette (3), Grayscale+Alpha (4) и RGBA (6).
    """
    if not data or len(data) > max_bytes or not data.startswith(PNG_SIGNATURE):
        return None

    offset = 8
    data_len = len(data)
    ihdr_meta: Optional[tuple[int, int, int, int, int, int, int]] = None
    max_allow = 0
    palette: list[tuple[int, int, int]] = []
    trns_bytes = b""
    decomp = zlib.decompressobj()
    decompressed = bytearray()

    while offset + 8 <= data_len:
        chunk_len, chunk_type = struct.unpack_from(">I4s", data, offset)
        chunk_start = offset + 8
        chunk_end = chunk_start + chunk_len
        if chunk_end + 4 > data_len:
            return None
        chunk_data = data[chunk_start:chunk_end]
        offset = chunk_end + 4

        if ihdr_meta is None:
            if chunk_type != b"IHDR":
                return None
            ihdr_meta = _parse_png_ihdr(chunk_data, max_dimension)
            if ihdr_meta is None:
                return None
            max_allow = ihdr_meta[6] + 16
        elif chunk_type == b"PLTE":
            if chunk_len == 0 or chunk_len % 3 != 0 or chunk_len > 768:
                return None
            palette = [(chunk_data[i], chunk_data[i + 1], chunk_data[i + 2]) for i in range(0, chunk_len, 3)]
        elif chunk_type == b"tRNS":
            trns_bytes = chunk_data
        elif chunk_type == b"IDAT":
            remaining = max_allow + 1 - len(decompressed)
            if remaining <= 0:
                return None
            try:
                decompressed.extend(decomp.decompress(chunk_data, remaining))
            except zlib.error:
                return None
            if len(decompressed) > max_allow or decomp.unconsumed_tail:
                return None
        elif chunk_type == b"IEND":
            break

    if ihdr_meta is None:
        return None
    width, height, bit_depth, color_type, bpp, row_bytes, expected_raw = ihdr_meta
    if color_type == 3 and not palette:
        return None

    try:
        rem = max(0, max_allow + 1 - len(decompressed))
        decompressed.extend(decomp.flush(rem))
    except zlib.error:
        return None

    if len(decompressed) < expected_raw or len(decompressed) > max_allow:
        return None

    trans_gray, trans_rgb = _parse_png_trns_keys(color_type, bit_depth, trns_bytes)

    prev_row = bytearray(row_bytes)
    cur_row = bytearray(row_bytes)
    luma_rows: list[list[float]] = []
    pos = 0
    stride = 1 + row_bytes

    for _y in range(height):
        filter_type = decompressed[pos]
        scan = decompressed[pos + 1 : pos + stride]
        pos += stride
        if not _unfilter_png_scanline(filter_type, scan, prev_row, cur_row, row_bytes, bpp):
            return None
        luma_rows.append(
            _png_scanline_to_luma(
                cur_row,
                width=width,
                color_type=color_type,
                bit_depth=bit_depth,
                palette=palette,
                trns_bytes=trns_bytes,
                trans_gray=trans_gray,
                trans_rgb=trans_rgb,
            )
        )
        prev_row, cur_row = cur_row, prev_row

    return width, height, luma_rows


def resolve_dib_dimensions(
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


def _dib_row_to_luma(
    xor_row: bytes,
    and_row: bytes,
    *,
    width: int,
    bi_bit_count: int,
    palette: list[tuple[int, int, int]],
    use_alpha_channel: bool,
) -> list[float]:
    row_luma: list[float] = []
    pal_len = len(palette)
    for x in range(width):
        and_transparent = bool(and_row and ((and_row[x >> 3] >> (7 - (x & 7))) & 1))
        if bi_bit_count == 32:
            px_off = x * 4
            b, g, r, a = (
                xor_row[px_off],
                xor_row[px_off + 1],
                xor_row[px_off + 2],
                xor_row[px_off + 3],
            )
            if not use_alpha_channel:
                a = 0 if and_transparent else 255
            elif a == 0 and and_transparent:
                a = 0
        elif bi_bit_count == 24:
            px_off = x * 3
            b, g, r = xor_row[px_off], xor_row[px_off + 1], xor_row[px_off + 2]
            a = 0 if and_transparent else 255
        elif bi_bit_count == 16:
            val16 = struct.unpack_from("<H", xor_row, x * 2)[0]
            r = (((val16 >> 10) & 0x1F) * 255) // 31
            g = (((val16 >> 5) & 0x1F) * 255) // 31
            b = ((val16 & 0x1F) * 255) // 31
            a = 0 if and_transparent else 255
        elif bi_bit_count == 8:
            idx = xor_row[x]
            r, g, b = palette[idx] if idx < pal_len else (255, 255, 255)
            a = 0 if and_transparent else 255
        elif bi_bit_count == 4:
            byte_val = xor_row[x >> 1]
            idx = ((byte_val >> 4) & 0x0F) if (x & 1) == 0 else (byte_val & 0x0F)
            r, g, b = palette[idx] if idx < pal_len else (255, 255, 255)
            a = 0 if and_transparent else 255
        else:  # 1-bit
            idx = (xor_row[x >> 3] >> (7 - (x & 7))) & 1
            r, g, b = palette[idx] if idx < pal_len else (255, 255, 255)
            a = 0 if and_transparent else 255
        row_luma.append(composite_luma_on_white(r, g, b, a))
    return row_luma


def decode_ico_dib_entry(
    entry_bytes: bytes,
    b_width: int,
    b_height: int,
    *,
    max_dimension: int = DEFAULT_MAX_RASTER_DIMENSION,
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
    if bi_bit_count not in {1, 4, 8, 16, 24, 32}:
        return None

    width, height = resolve_dib_dimensions(b_width, b_height, bi_width, bi_height)
    if width < 1 or height < 1 or width > max_dimension or height > max_dimension:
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
        luma_rows[vis_y] = _dib_row_to_luma(
            xor_row,
            and_row,
            width=width,
            bi_bit_count=bi_bit_count,
            palette=palette,
            use_alpha_channel=use_alpha_channel,
        )

    return width, height, luma_rows


def _ico_favicon_size_priority(width: int, height: int, max_dimension: int) -> int:
    if (width, height) == (32, 32):
        return 5
    if (width, height) == (16, 16):
        return 4
    if (width, height) == (48, 48):
        return 3
    if 1 <= width == height <= min(128, max_dimension):
        return 2
    if 1 <= width <= max_dimension and 1 <= height <= max_dimension:
        return 1
    return 0


def _ico_qr_size_priority(width: int, height: int, max_dimension: int) -> int:
    if width < 1 or height < 1 or width > max_dimension or height > max_dimension:
        return 0
    square_bonus = 10_000 if width == height else 0
    return square_bonus + min(width, height)


def decode_ico_luminance(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_RASTER_BYTES,
    max_dimension: int = DEFAULT_MAX_RASTER_DIMENSION,
    prefer_largest: bool = False,
) -> Optional[tuple[int, int, list[list[float]]]]:
    """
    Декодер Windows .ICO/.CUR с поддержкой встроенного PNG и 1/4/8/16/24/32-bit DIB.
    - prefer_largest=False: приоритет для dHash64 фавиконок (32x32 -> 16x16 -> 48x48);
    - prefer_largest=True: приоритет максимального квадратного кадра (для декодирования QR).
    """
    if not data or len(data) > max_bytes or len(data) < 22:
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

        if entry_bytes.startswith(PNG_SIGNATURE):
            if len(entry_bytes) < 24 or entry_bytes[12:16] != b"IHDR":
                continue
            pw, ph, _pdepth, pcol = struct.unpack_from(">IIBB", entry_bytes, 16)
            eff_w, eff_h = pw, ph
            eff_bpp = 32 if pcol in (4, 6) else 24
        elif len(entry_bytes) >= 40:
            _bi_sz, bi_w, bi_h, _bi_pl, bi_bpp = struct.unpack_from("<IiiHH", entry_bytes, 0)
            eff_w, eff_h = resolve_dib_dimensions(b_width, b_height, bi_w, bi_h)
            eff_bpp = bi_bpp or w_bit_count
        else:
            continue

        prio = (
            _ico_qr_size_priority(eff_w, eff_h, max_dimension)
            if prefer_largest
            else _ico_favicon_size_priority(eff_w, eff_h, max_dimension)
        )
        if prio == 0:
            continue
        candidates.append(((prio, eff_bpp, dw_bytes), b_width, b_height, entry_bytes))

    candidates.sort(key=lambda item: item[0], reverse=True)
    for _rank, b_width, b_height, entry_bytes in candidates:
        if entry_bytes.startswith(PNG_SIGNATURE):
            decoded = decode_png_luminance(
                entry_bytes,
                max_bytes=max_bytes,
                max_dimension=max_dimension,
            )
        else:
            decoded = decode_ico_dib_entry(
                entry_bytes,
                b_width,
                b_height,
                max_dimension=max_dimension,
            )
        if decoded is not None:
            return decoded

    return None


def decode_bmp_luminance(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_RASTER_BYTES,
    max_dimension: int = DEFAULT_MAX_RASTER_DIMENSION,
) -> Optional[tuple[int, int, list[list[float]]]]:
    """
    Чистый Python-декодер несжатых Windows BMP (BI_RGB, 1/4/8/16/24/32-bit, bottom-up и top-down).
    """
    if not data or len(data) > max_bytes or len(data) < 54 or not data.startswith(BMP_SIGNATURE):
        return None

    _bf_size, _bf_res1, _bf_res2, bf_off_bits = struct.unpack_from("<IHHI", data, 2)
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
    ) = struct.unpack_from("<IiiHHIIiiII", data, 14)

    if bi_size < 40 or 14 + bi_size > len(data) or bi_compression != 0:
        return None
    if bi_bit_count not in {1, 4, 8, 16, 24, 32}:
        return None

    width = bi_width
    height = abs(bi_height)
    if width < 1 or height < 1 or width > max_dimension or height > max_dimension:
        return None

    palette: list[tuple[int, int, int]] = []
    pal_offset = 14 + bi_size
    if bi_bit_count in {1, 4, 8}:
        max_colors = 1 << bi_bit_count
        num_colors = bi_clr_used if (0 < bi_clr_used <= max_colors) else max_colors
        if pal_offset + num_colors * 4 > len(data):
            return None
        for c_idx in range(num_colors):
            b, g, r, _res = struct.unpack_from("<BBBB", data, pal_offset + c_idx * 4)
            palette.append((r, g, b))

    pixel_offset = bf_off_bits if bf_off_bits >= pal_offset else (pal_offset + len(palette) * 4)
    row_stride = ((width * bi_bit_count + 31) // 32) * 4
    if pixel_offset + row_stride * height > len(data):
        return None

    use_alpha_channel = False
    if bi_bit_count == 32:
        for row_idx in range(height):
            row_start = pixel_offset + row_idx * row_stride
            for x in range(width):
                if data[row_start + x * 4 + 3] != 0:
                    use_alpha_channel = True
                    break
            if use_alpha_channel:
                break

    top_down = bi_height < 0
    luma_rows: list[list[float]] = [[] for _ in range(height)]
    for bmp_row in range(height):
        vis_y = bmp_row if top_down else (height - 1 - bmp_row)
        row_bytes = data[pixel_offset + bmp_row * row_stride : pixel_offset + (bmp_row + 1) * row_stride]
        luma_rows[vis_y] = _dib_row_to_luma(
            row_bytes,
            b"",
            width=width,
            bi_bit_count=bi_bit_count,
            palette=palette,
            use_alpha_channel=use_alpha_channel,
        )

    return width, height, luma_rows


def decode_raster_luminance(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_RASTER_BYTES,
    max_dimension: int = DEFAULT_MAX_RASTER_DIMENSION,
    prefer_largest_ico: bool = True,
) -> Optional[tuple[int, int, list[list[float]]]]:
    """Универсальный декодер PNG / BMP / ICO в матрицу яркости (width, height, luma_rows)."""
    if not data or len(data) > max_bytes:
        return None
    if data.startswith(PNG_SIGNATURE):
        return decode_png_luminance(data, max_bytes=max_bytes, max_dimension=max_dimension)
    if data.startswith(BMP_SIGNATURE):
        return decode_bmp_luminance(data, max_bytes=max_bytes, max_dimension=max_dimension)
    if len(data) >= 6 and data[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"):
        return decode_ico_luminance(
            data,
            max_bytes=max_bytes,
            max_dimension=max_dimension,
            prefer_largest=prefer_largest_ico,
        )
    return None
