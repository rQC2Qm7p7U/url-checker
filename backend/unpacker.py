from __future__ import annotations

import base64
import html
import re
import urllib.parse
from dataclasses import dataclass, field

# Защита от алгоритмического DoS при нормализации больших/вредоносных JS-бандлов
MAX_NORMALIZE_CHARS = 512_000
MAX_VAR_MAP_ENTRIES = 80
MAX_ALIAS_ENTRIES = 20


@dataclass
class UnpackResult:
    unpacked_fragments: list[str] = field(default_factory=list)
    normalized_scripts: list[str] = field(default_factory=list)
    normalized_html: str = ""
    techniques_detected: list[str] = field(default_factory=list)


_ATOB_RE = re.compile(
    r"""(?:atob|window\.atob|globalThis\.atob|self\.atob)\s*\(\s*['"]([A-Za-z0-9+/=\s]{4,})['"]\s*\)""",
    re.IGNORECASE,
)

_DATA_URI_RE = re.compile(
    r"""data\s*:\s*(text/html|application/javascript|text/javascript|image/svg\+xml)[^,]*;base64,([A-Za-z0-9+/=%\s]{8,})""",
    re.IGNORECASE,
)

# Активные/опасные конструкции внутри SVG Data-URI (статические векторные иконки их не содержат)
_ACTIVE_SVG_CONTENT_RE = re.compile(
    r"""(?:<\s*(?:script|foreignObject|iframe|form|input|object|embed)\b|\bon[a-z]{2,20}\s*=|javascript\s*:|\beval\s*\(|\batob\s*\(|(?:window|document)\s*\.\s*location)""",
    re.IGNORECASE,
)

_UNESCAPE_RE = re.compile(
    r"""(?:unescape|decodeURIComponent)\s*\(\s*['"]((?:%[0-9A-Fa-f]{2}|\\x[0-9A-Fa-f]{2}|[^'"]){8,})['"]\s*\)""",
    re.IGNORECASE,
)

_FROM_CHAR_CODE_RE = re.compile(
    r"""String\.fromCharCode\s*\(\s*((?:\d+\s*,\s*){3,}\d+)\s*\)""",
    re.IGNORECASE,
)

_HEX_ESCAPE_SEQ_RE = re.compile(r"""(?:\\x[0-9A-Fa-f]{2}){6,}""")

_SINGLE_HEX_OR_UNICODE_ESCAPE_RE = re.compile(
    r"""\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]{1,6})\})"""
)

_STRING_REVERSE_CHAIN_RE = re.compile(
    r"""(['"])([^'"\\]{2,300})\1\s*\.\s*split\s*\(\s*(['"])\3\s*\)\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(\s*(['"])\4\s*\)"""
)

_SPREAD_REVERSE_CHAIN_RE = re.compile(
    r"""\[\s*\.\.\.\s*(['"])([^'"\\]{2,300})\1\s*\]\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(\s*(['"])\3\s*\)"""
)

_ARRAY_REVERSE_RE = re.compile(
    r"""\[\s*((?:['"][^'"\\]{0,200}['"]\s*,\s*)+['"][^'"\\]{0,200}['"])\s*\]\s*\.\s*reverse\s*\(\s*\)"""
)

_ARRAY_JOIN_ANY_SEP_RE = re.compile(
    r"""\[\s*((?:['"][^'"\\]{0,200}['"]\s*,\s*)+['"][^'"\\]{0,200}['"])\s*\]\s*\.\s*join\s*\(\s*(?:(['"])([^'"\\]{0,16})\2)?\s*\)"""
)

_SIMPLE_VAR_ASSIGN_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,32})\s*=\s*(['"])([^'"\\]{1,200})\2"""
)

_TEMPLATE_LITERAL_RE = re.compile(r"`([^`\\]{1,600})`")
_TEMPLATE_EXPR_IDENT_RE = re.compile(r"\$\{\s*([A-Za-z_$][A-Za-z0-9_$]{0,32})\s*\}")
_TEMPLATE_EXPR_STR_RE = re.compile(r"""\$\{\s*(['"])([^'"\\]{0,200})\1\s*\}""")

# Однопроходные (O(N)) шаблоны подстановки переменных в конкатенации и аргументы функций
_CONCAT_IDENT_RE = re.compile(
    r"""(?<=[+])\s*\b([A-Za-z_$][A-Za-z0-9_$]{0,32})\b|\b([A-Za-z_$][A-Za-z0-9_$]{0,32})\b\s*(?=[+])"""
)
_FUNC_ARG_IDENT_RE = re.compile(
    r"""(\b(?:atob|unescape|decodeURIComponent|eval|write)\s*\(\s*)([A-Za-z_$][A-Za-z0-9_$]{0,32})(\s*\))"""
)
_ALIAS_DECL_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,32})\s*=\s*(?:window\.|globalThis\.|self\.)?(atob|unescape|decodeURIComponent|eval)\b"""
)
_FUNC_CALL_IDENT_RE = re.compile(r"""(?<![.\w$])(?<!function\s)\b([A-Za-z_$][A-Za-z0-9_$]{0,32})(\s*\()""")

_STRING_CONCAT_DOUBLE_RE = re.compile(r'"([^"\\]{0,400})"\s*\+\s*"([^"\\]{0,400})"')
_STRING_CONCAT_SINGLE_RE = re.compile(r"'([^'\\]{0,400})'\s*\+\s*'([^'\\]{0,400})'")
_STRING_CONCAT_MIXED1_RE = re.compile(r'"([^"\\]{0,400})"\s*\+\s*\'([^\'\\]{0,400})\'')
_STRING_CONCAT_MIXED2_RE = re.compile(r'\'([^\'\\]{0,400})\'\s*\+\s*"([^"\\]{0,400})"')

_BRACKET_PROP_RE = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\[\s*['"]([A-Za-z_$][A-Za-z0-9_$]*)['"]\s*\]"""
)

_BANG_ZERO_RE = re.compile(r"(?<=[,(:=\[\s])!0\b")
_BANG_ONE_RE = re.compile(r"(?<=[,(:=\[\s])!1\b")


def _replace_escape_match(m: re.Match[str]) -> str:
    hex_code = m.group(1) or m.group(2) or m.group(3)
    try:
        cp = int(hex_code, 16)
        if 32 <= cp <= 0x10FFFF:
            return chr(cp)
    except Exception:
        pass
    return m.group(0)


def normalize_and_fold_js(code: str) -> tuple[str, list[str]]:
    """
    Статическая нормализация v3.2 (защищена от O(N*V) DoS):
    - Ограничивает размер буфера (MAX_NORMALIZE_CHARS) и число переменных (MAX_VAR_MAP_ENTRIES);
    - Все подстановки переменных и алиасов выполняются за один линейный O(N) проход без re.compile в цикле.
    """
    if not code:
        return "", []

    techniques: list[str] = []
    # Ограничиваем входной объем для предотвращения CPU DoS на гигантских минифицированных бандлах
    out = html.unescape(code[:MAX_NORMALIZE_CHARS])

    # 1. Декодируем \xHH и \uXXXX
    if _SINGLE_HEX_OR_UNICODE_ESCAPE_RE.search(out):
        decoded_escapes = _SINGLE_HEX_OR_UNICODE_ESCAPE_RE.sub(_replace_escape_match, out)
        if decoded_escapes != out:
            out = decoded_escapes
            techniques.append("Hex/Unicode Escape Folding")

    # 2. Разворот строк .split("").reverse().join("") и [..."str"].reverse().join("")
    if _STRING_REVERSE_CHAIN_RE.search(out) or _SPREAD_REVERSE_CHAIN_RE.search(out):
        out = _STRING_REVERSE_CHAIN_RE.sub(lambda m: f'"{m.group(2)[::-1]}"', out)
        out = _SPREAD_REVERSE_CHAIN_RE.sub(lambda m: f'"{m.group(2)[::-1]}"', out)
        techniques.append("String.reverse() Folding")

    # 2b. Разворот массива литералов ["org", "telegram", "api"].reverse()
    if _ARRAY_REVERSE_RE.search(out):
        def _rev_arr(m: re.Match[str]) -> str:
            items = re.findall(r"""['"]([^'"\\]*)['"]""", m.group(1))
            rev_items = ", ".join(f'"{x}"' for x in reversed(items))
            return f"[{rev_items}]"

        out = _ARRAY_REVERSE_RE.sub(_rev_arr, out)
        if "String.reverse() Folding" not in techniques:
            techniques.append("String.reverse() Folding")

    # 3. Сворачиваем ['a', 'b'].join(sep) с любым разделителем
    if _ARRAY_JOIN_ANY_SEP_RE.search(out):
        def _fold_join(m: re.Match[str]) -> str:
            items = re.findall(r"""['"]([^'"\\]*)['"]""", m.group(1))
            sep = m.group(3) if m.group(2) is not None else ","
            return f'"{sep.join(items)}"'

        out = _ARRAY_JOIN_ANY_SEP_RE.sub(_fold_join, out)
        techniques.append("Array.join() Folding")

    # 4. Первичный проход склейки конкатенаций
    concat_folded = False
    for _ in range(5):
        prev = out
        out = _STRING_CONCAT_DOUBLE_RE.sub(r'"\1\2"', out)
        out = _STRING_CONCAT_SINGLE_RE.sub(r"'\1\2'", out)
        out = _STRING_CONCAT_MIXED1_RE.sub(r'"\1\2"', out)
        out = _STRING_CONCAT_MIXED2_RE.sub(r'"\1\2"', out)
        if out == prev:
            break
        concat_folded = True

    # 5. Собираем до MAX_VAR_MAP_ENTRIES строковых констант
    var_map: dict[str, str] = {}
    for vm in _SIMPLE_VAR_ASSIGN_RE.finditer(out):
        if len(var_map) >= MAX_VAR_MAP_ENTRIES:
            break
        var_map[vm.group(1)] = vm.group(3)

    if "`" in out:
        def _resolve_template(m: re.Match[str]) -> str:
            body = m.group(1)
            body = _TEMPLATE_EXPR_STR_RE.sub(r"\2", body)
            if var_map:
                body = _TEMPLATE_EXPR_IDENT_RE.sub(
                    lambda im: var_map.get(im.group(1), im.group(0)),
                    body,
                )
            if "${" not in body:
                return f'"{body}"'
            return f"`{body}`"

        new_out = _TEMPLATE_LITERAL_RE.sub(_resolve_template, out)
        if new_out != out:
            out = new_out
            techniques.append("Template Literal Folding")

    # Однопроходная O(N) подстановка переменных в конкатенации и аргументы функций
    if var_map:
        replaced_any_var = False

        def _sub_concat_ident(m: re.Match[str]) -> str:
            nonlocal replaced_any_var
            ident = m.group(1) or m.group(2)
            if ident in var_map:
                replaced_any_var = True
                return f'"{var_map[ident]}"'
            return m.group(0)

        def _sub_func_arg(m: re.Match[str]) -> str:
            nonlocal replaced_any_var
            ident = m.group(2)
            if ident in var_map:
                replaced_any_var = True
                return f'{m.group(1)}"{var_map[ident]}"{m.group(3)}'
            return m.group(0)

        out = _CONCAT_IDENT_RE.sub(_sub_concat_ident, out)
        out = _FUNC_ARG_IDENT_RE.sub(_sub_func_arg, out)
        if replaced_any_var:
            techniques.append("Variable Constant Propagation")

    # 6. Повторный проход склейки конкатенаций
    for _ in range(5):
        prev = out
        out = _STRING_CONCAT_DOUBLE_RE.sub(r'"\1\2"', out)
        out = _STRING_CONCAT_SINGLE_RE.sub(r"'\1\2'", out)
        out = _STRING_CONCAT_MIXED1_RE.sub(r'"\1\2"', out)
        out = _STRING_CONCAT_MIXED2_RE.sub(r'"\1\2"', out)
        if out == prev:
            break
        concat_folded = True

    if concat_folded and "String Concatenation Folding" not in techniques:
        techniques.append("String Concatenation Folding")

    # 7. Преобразование скобочной нотации obj["prop"] -> obj.prop
    bracket_folded = False
    for _ in range(3):
        prev = out
        out = _BRACKET_PROP_RE.sub(r"\1.\2", out)
        if out == prev:
            break
        bracket_folded = True

    if bracket_folded:
        techniques.append("Bracket Property Normalization")

    # 7b. Однопроходное O(N) разрешение алиасов функций декодирования (const fn = window.atob)
    alias_map: dict[str, str] = {}
    for am in _ALIAS_DECL_RE.finditer(out):
        if len(alias_map) >= MAX_ALIAS_ENTRIES:
            break
        alias_name = am.group(1)
        # В крупных минифицированных бандлах однобуквенные имена (e, r, t, n) переиспользуются
        # в десятках областей видимости — не подменяем их глобально, если имя переопределяется.
        if len(alias_name) == 1 and len(out) > 4096:
            redecl_pat = re.compile(
                rf"(?:\b(?:var|let|const|function)\s+{re.escape(alias_name)}\b|,\s*{re.escape(alias_name)}\s*=)"
            )
            if len(redecl_pat.findall(out)) > 1:
                continue
        alias_map[alias_name] = am.group(2)

    if alias_map:
        alias_resolved = False

        def _sub_alias_call(m: re.Match[str]) -> str:
            nonlocal alias_resolved
            name = m.group(1)
            if name in alias_map:
                alias_resolved = True
                return f"{alias_map[name]}{m.group(2)}"
            return m.group(0)

        out = _FUNC_CALL_IDENT_RE.sub(_sub_alias_call, out)
        if alias_resolved:
            techniques.append("Function Alias Resolution")

    if var_map:
        out = _FUNC_ARG_IDENT_RE.sub(
            lambda m: f'{m.group(1)}"{var_map[m.group(2)]}"{m.group(3)}' if m.group(2) in var_map else m.group(0),
            out,
        )

    # 8. Нормализация булевых идиом !0 -> true, !1 -> false
    if _BANG_ZERO_RE.search(out) or _BANG_ONE_RE.search(out):
        out = _BANG_ZERO_RE.sub("true", out)
        out = _BANG_ONE_RE.sub("false", out)

    return out, techniques


def _try_decode_b64(encoded: str) -> str:
    cleaned = re.sub(r"\s+", "", urllib.parse.unquote(encoded))
    pad = len(cleaned) % 4
    if pad:
        cleaned += "=" * (4 - pad)
    try:
        raw = base64.b64decode(cleaned, validate=False)
        text = raw.decode("utf-8", errors="ignore").strip()
        printable_ratio = sum(1 for c in text if c.isprintable() or c in "\r\n\t") / max(len(text), 1)
        if len(text) >= 3 and printable_ratio > 0.75:
            return text
    except Exception:
        pass
    return ""


def _is_meaningful_unpacked_text(text: str, min_non_ws: int = 4) -> bool:
    """
    Отсекает декодированные служебные последовательности пробелов/управляющих символов
    (например, регулярку /[\\x09\\x0a\\x0b\\x0c\\x0d\\x20]/ в Lodash/Webpack/React),
    которые не содержат осмысленного текста, HTML или JS-кода.
    """
    stripped = (text or "").strip()
    if len(stripped) < min_non_ws:
        return False
    visible_printable = [c for c in stripped if c.isprintable() and not c.isspace()]
    if len(visible_printable) < min_non_ws:
        return False
    return any(c.isalnum() for c in visible_printable)


def _extract_encoded_blocks_from_text(source: str, result: UnpackResult) -> None:
    for match in _DATA_URI_RE.finditer(source):
        mime_type = match.group(1).lower()
        decoded = _try_decode_b64(match.group(2))
        if not decoded:
            continue
        # Обычные статические SVG-иконки (data:image/svg+xml;base64,...) без скриптов, событий и форм
        # не являются скрытым вредоносным пейлоадом.
        if mime_type == "image/svg+xml" and not _ACTIVE_SVG_CONTENT_RE.search(decoded):
            continue
        if decoded not in result.unpacked_fragments:
            result.unpacked_fragments.append(decoded[:8000])
            if "Data-URI Base64 Payload" not in result.techniques_detected:
                result.techniques_detected.append("Data-URI Base64 Payload")

    for match in _ATOB_RE.finditer(source):
        decoded = _try_decode_b64(match.group(1))
        if decoded and decoded not in result.unpacked_fragments:
            result.unpacked_fragments.append(decoded[:8000])
            if "atob() Base64 Encoded Block" not in result.techniques_detected:
                result.techniques_detected.append("atob() Base64 Encoded Block")

    for match in _UNESCAPE_RE.finditer(source):
        raw_escaped = match.group(1)
        normalized = re.sub(r"\\x([0-9A-Fa-f]{2})", r"%\1", raw_escaped)
        decoded = urllib.parse.unquote(normalized)
        if _is_meaningful_unpacked_text(decoded, min_non_ws=4) and decoded != raw_escaped and decoded not in result.unpacked_fragments:
            result.unpacked_fragments.append(decoded[:8000])
            if "unescape() / URL-Encoded Payload" not in result.techniques_detected:
                result.techniques_detected.append("unescape() / URL-Encoded Payload")

    for match in _FROM_CHAR_CODE_RE.finditer(source):
        nums_str = match.group(1)
        try:
            codes = [int(x.strip()) for x in nums_str.split(",") if x.strip().isdigit()]
            decoded = "".join(chr(c) for c in codes if 0 < c < 0x110000)
            if _is_meaningful_unpacked_text(decoded, min_non_ws=4) and decoded not in result.unpacked_fragments:
                result.unpacked_fragments.append(decoded[:8000])
                if "String.fromCharCode() Sequence" not in result.techniques_detected:
                    result.techniques_detected.append("String.fromCharCode() Sequence")
        except Exception:
            pass

    for match in _HEX_ESCAPE_SEQ_RE.finditer(source):
        seq = match.group(0)
        try:
            hex_bytes = bytes.fromhex(seq.replace("\\x", ""))
            decoded = hex_bytes.decode("utf-8", errors="ignore")
            if _is_meaningful_unpacked_text(decoded, min_non_ws=6) and decoded not in result.unpacked_fragments:
                result.unpacked_fragments.append(decoded[:4000])
                if "Hex-Escaped String Literal" not in result.techniques_detected:
                    result.techniques_detected.append("Hex-Escaped String Literal")
        except Exception:
            pass


def normalize_scripts_isolated(scripts: list[str]) -> tuple[list[str], list[str]]:
    """
    Нормализует каждый скрипт в собственной изолированной области видимости,
    чтобы локальные переменные и алиасы минификатора из одного файла (например, gtag.js)
    не протекали в другие скрипты и не обрезали их по лимиту MAX_NORMALIZE_CHARS.
    """
    normalized_list: list[str] = []
    all_techniques: list[str] = []
    for script in scripts:
        if not script:
            continue
        norm_s, s_techs = normalize_and_fold_js(script)
        normalized_list.append(norm_s)
        for tech in s_techs:
            if tech not in all_techniques:
                all_techniques.append(tech)
    return normalized_list, all_techniques


def unpack_content(raw_url: str, html_text: str, scripts_text: list[str]) -> UnpackResult:
    result = UnpackResult()

    norm_html, html_techs = normalize_and_fold_js(html_text)
    result.normalized_html = norm_html
    for t in html_techs:
        if t not in result.techniques_detected:
            result.techniques_detected.append(t)

    norm_scripts, script_techs = normalize_scripts_isolated(scripts_text)
    result.normalized_scripts.extend(norm_scripts)
    for t in script_techs:
        if t not in result.techniques_detected:
            result.techniques_detected.append(t)

    combined_sources = [raw_url, html_text, norm_html, *scripts_text, *result.normalized_scripts]
    for source in combined_sources:
        if source:
            _extract_encoded_blocks_from_text(source, result)

    extra_normalized: list[str] = []
    for frag in list(result.unpacked_fragments):
        norm_frag, _ = normalize_and_fold_js(frag)
        if norm_frag != frag and norm_frag not in result.unpacked_fragments:
            extra_normalized.append(norm_frag)
    result.unpacked_fragments.extend(extra_normalized)

    return result
