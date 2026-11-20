from __future__ import annotations

import re
from dataclasses import dataclass, field

from backend.models import Finding
from backend.unpacker import normalize_scripts_isolated

# 1. ClickFix / Fake Captcha / Pastejacking (копирование команд терминала в буфер обмена)
_CLIPBOARD_WRITE_RE = re.compile(
    r"""(?:navigator\.clipboard\.writeText|document\.execCommand\s*\(\s*['"]copy['"]\s*\))""",
    re.IGNORECASE,
)

_SHELL_PAYLOAD_RE = re.compile(
    r"""\b(?:powershell(?:\.exe)?[\s\S]{0,80}(?:-w\s+hidden|-windowstyle\s+hidden|-nop|-enc|-EncodedCommand|DownloadString|iex\b|Invoke-Expression)|mshta(?:\.exe)?\s+https?://|cmd\.exe\s*/c\s+(?:powershell|mshta|curl|certutil)|Invoke-WebRequest[\s\S]{0,80}\|\s*iex|\biex\s*\(\s*\(\s*New-Object|curl\s+-[sSfL]+\s+https?://[^\s'"]+\s*\|\s*(?:ba)?sh|wget\s+-qO-\s+https?://[^\s'"]+\s*\|\s*(?:ba)?sh|certutil\s+-urlcache)""",
    re.IGNORECASE,
)

# 2. Drive-by Download (автозагрузка опасных исполняемых файлов и архивов)
# Строгая привязка имени опасного файла к самому триггеру загрузки (без сквозного .* по минифицированному бандлу
# и без ложных срабатываний на свойства/ключи локализации вроде "resource.img" в другом файле).
_DRIVE_BY_DOWNLOAD_ASSIGN_RE = re.compile(
    r"""(?:\.download\s*=|setAttribute\s*\(\s*['"]download['"]\s*,)\s*['"`]([^'"`\s]{1,160}\.(?:exe|msi|scr|bat|cmd|ps1|vbs|hta|jar|dmg|pkg|apk|iso|img|lnk|dll))(?:\?[^'"`\s]*)?['"`]""",
    re.IGNORECASE,
)

_DRIVE_BY_LOCATION_RE = re.compile(
    r"""(?:location\.(?:href|replace|assign)\s*(?:=|\()|window\.open\s*\()\s*['"`]([^'"`\s;]{1,180}\.(?:exe|msi|scr|bat|cmd|ps1|vbs|hta|jar|dmg|pkg|apk|iso|lnk|dll))(?:\?[^'"`\s]*)?['"`]""",
    re.IGNORECASE,
)

# 2.5. HTML Smuggling: сборка бинарного файла/архива в памяти из Base64 (atob + Uint8Array + Blob + createObjectURL)
_SMUGGLING_DECODE_RE = re.compile(
    r"""(?:atob\s*\([\s\S]{0,400}(?:Uint8Array|charCodeAt|ArrayBuffer)|(?:Uint8Array|charCodeAt|ArrayBuffer)[\s\S]{0,400}atob\s*\()""",
    re.IGNORECASE,
)
_SMUGGLING_BLOB_URL_RE = re.compile(
    r"""new\s+Blob\s*\([\s\S]{0,300}(?:createObjectURL\s*\(|msSaveOrOpenBlob)""",
    re.IGNORECASE,
)
_SMUGGLING_DANGEROUS_MIME_RE = re.compile(
    r"""['"](?:application/(?:octet-stream|zip|x-zip-compressed|x-msdownload|x-iso9660-image|x-rar-compressed|x-7z-compressed|hta|x-sh|vnd\.microsoft\.portable-executable))['"]""",
    re.IGNORECASE,
)
_SMUGGLING_ARCHIVE_DOWNLOAD_RE = re.compile(
    r"""\.download\s*=\s*['"`][^'"`\s]{1,120}\.(?:iso|img|zip|rar|7z|exe|msi|dmg|pkg|lnk|hta|vbs|js|svg|html|htm)['"`]""",
    re.IGNORECASE,
)
_SMUGGLING_AUTO_CLICK_RE = re.compile(
    r"""(?:\.click\s*\(\s*\)|msSaveOrOpenBlob\s*\()""",
    re.IGNORECASE,
)

# 3. Сигнатуры обфускаторов: различаем простой массив _0x (12 баллов low) и ротатор/декодер javascript-obfuscator (32 балла high)
_OBFUSCATOR_HEX_ARRAY_RE = re.compile(
    r"""(?:var|let|const|function)\s+_0x[a-f0-9]{2,8}\s*=\s*\[(?:\s*['"][^'"]+['"]\s*,?){3,}""",
    re.IGNORECASE,
)

_OBFUSCATOR_ROTATION_RE = re.compile(
    r"""(?:function\s*\(\s*_0x[a-f0-9]{2,8}\s*,\s*_0x[a-f0-9]{2,8}\s*\)|_0x[a-f0-9]{2,8}\s*\[\s*['"]push['"]\s*\]\s*\(\s*_0x[a-f0-9]{2,8}\s*\[\s*['"]shift['"]\s*\]|_0x[a-f0-9]{2,8}\s*\(\s*['"]?0x[0-9a-f]+['"]?\s*\))""",
    re.IGNORECASE,
)

_DEAN_EDWARDS_PACKER_RE = re.compile(
    r"""(?<![.\w$])eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)""",
    re.IGNORECASE,
)

_JSFUCK_AAENCODE_RE = re.compile(
    r"""(?:\[\]\[\(!\[\]\+\[\]\)|ﾟωﾟﾉ\s*=)""",
)

# 4. Динамическое исполнение декодированного пейлоада (eval(atob(...)), document.write(window.atob(...)))
# В JS встроенные функции регистрозависимы; запрещаем совпадения с методами вроде this.queueAndEval(...)
_DYNAMIC_EXEC_RE = re.compile(
    r"""(?:(?<![.\w$])(?:eval|Function|setTimeout|setInterval)|(?<![.\w$])(?:window|globalThis|self)\.(?:eval|Function|setTimeout|setInterval)|(?<![.\w$])document\.write(?:ln)?)\s*\(\s*(?:(?:window\.|globalThis\.|self\.)?atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\("""
)

_DYNAMIC_IMPORT_OR_WORKER_RE = re.compile(
    r"""(?:\bimport\s*\(\s*(?:['"`]https?://|atob\()|new\s+Worker\s*\(\s*URL\.createObjectURL\s*\(\s*new\s+Blob)""",
    re.IGNORECASE,
)

# 5. Кейлоггеры и чтение буфера обмена
_KEYLOGGER_RE = re.compile(
    r"""addEventListener\s*\(\s*['"](?:keydown|keypress|keyup)['"][\s\S]{1,350}(?:fetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket|new\s+Image)""",
    re.IGNORECASE,
)

_CLIPBOARD_READ_RE = re.compile(
    r"""navigator\.clipboard\.readText\s*\(""",
    re.IGNORECASE,
)

# 6. Агрессивные браузерные API
_FULLSCREEN_RE = re.compile(
    r"""(?:requestFullscreen|webkitRequestFullscreen)\s*\(""",
    re.IGNORECASE,
)

_SERVICE_WORKER_RE = re.compile(
    r"""navigator\.serviceWorker\.register\s*\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)


@dataclass
class JsAnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    has_obfuscation: bool = False


def analyze_js(
    html_text: str,
    scripts_list: list[str],
    unpacked_fragments: list[str],
    is_trusted_domain: bool,
    normalized_scripts: list[str] | None = None,
    norm_techniques: list[str] | None = None,
) -> JsAnalysisResult:
    res = JsAnalysisResult()

    raw_js = "\n".join([*scripts_list, *unpacked_fragments])
    if not raw_js.strip():
        return res

    if normalized_scripts is not None:
        norm_frags, frag_techs = normalize_scripts_isolated(unpacked_fragments) if unpacked_fragments else ([], [])
        normalized_js = "\n".join([*normalized_scripts, *norm_frags])
        detected_techs = list(norm_techniques or []) + frag_techs
    else:
        norm_list, detected_techs = normalize_scripts_isolated([*scripts_list, *unpacked_fragments])
        normalized_js = "\n".join(norm_list)

    combined_js = raw_js + "\n" + normalized_js

    if detected_techs and not is_trusted_domain:
        res.has_obfuscation = True

    # 1. ClickFix / Pastejacking в JS — проверяется ВСЕГДА (включая доверенные домены с UGC!)
    shell_match = _SHELL_PAYLOAD_RE.search(combined_js)
    clip_match = _CLIPBOARD_WRITE_RE.search(combined_js)
    if shell_match and clip_match:
        res.findings.append(
            Finding(
                id="JS_CLICKFIX_PASTEJACKING",
                category="exploit_js",
                severity="critical",
                score_impact=75,
                title="Атака ClickFix / Fake Captcha (Pastejacking вредоносной команды)",
                description=(
                    "Страница тайно записывает в буфер обмена команду терминала (PowerShell / mshta / cURL) "
                    "и провоцирует пользователя выполнить ее в системе (например, под видом прохождения капчи через Win+R)."
                ),
                evidence=f"Clipboard API + Shell Payload: {shell_match.group(0)[:180]}",
            )
        )
    elif shell_match and not is_trusted_domain:
        res.findings.append(
            Finding(
                id="JS_SUSPICIOUS_SHELL_COMMAND",
                category="exploit_js",
                severity="high",
                score_impact=45,
                title="Обнаружена вредоносная команда оболочки в скрипте (PowerShell -enc / mshta / cURL)",
                description="В коде скрипта присутствует скрытая строка запуска системного интерпретатора команд.",
                evidence=shell_match.group(0)[:200],
            )
        )

    # 2. Drive-by Download — проверяется ВСЕГДА (включая доверенные домены!)
    drive_by_match = _DRIVE_BY_DOWNLOAD_ASSIGN_RE.search(combined_js) or _DRIVE_BY_LOCATION_RE.search(combined_js)
    if drive_by_match:
        filename_evidence = drive_by_match.group(1)
        res.findings.append(
            Finding(
                id="JS_DRIVE_BY_DOWNLOAD",
                category="exploit_js",
                severity="critical",
                score_impact=65,
                title="Drive-by Download: автоматическая загрузка исполняемого файла",
                description=(
                    f"Скрипт автоматически инициирует скачивание потенциально вредоносного файла ('{filename_evidence}') "
                    "при открытии страницы или клике."
                ),
                evidence=f"Файл: {filename_evidence} | Триггер: {drive_by_match.group(0)[:120]}",
            )
        )

    # Остальные эвристики (обфускация, eval, serviceWorker, HTML Smuggling) пропускаются для доверенных доменов,
    # чтобы не шуметь на сложных бандлах github.com / google.com
    if is_trusted_domain:
        return res

    # 2.5. HTML Smuggling (сборка бинарника/архива в памяти через atob + Uint8Array + Blob + createObjectURL)
    if _SMUGGLING_DECODE_RE.search(combined_js) and _SMUGGLING_BLOB_URL_RE.search(combined_js):
        smug_mime = _SMUGGLING_DANGEROUS_MIME_RE.search(combined_js)
        smug_dl = _SMUGGLING_ARCHIVE_DOWNLOAD_RE.search(combined_js)
        smug_click = _SMUGGLING_AUTO_CLICK_RE.search(combined_js)
        if (smug_mime and smug_click) or (smug_dl and smug_click):
            evidence_part = (smug_dl or smug_mime).group(0)[:160]  # type: ignore[union-attr]
            res.findings.append(
                Finding(
                    id="JS_HTML_SMUGGLING",
                    category="exploit_js",
                    severity="high",
                    score_impact=55,
                    title="Атака HTML Smuggling (скрытая сборка и выгрузка файла из памяти браузера)",
                    description=(
                        "Скрипт декодирует встроенный бинарный буфер (Base64 -> Uint8Array -> Blob) и программно "
                        "инициирует скачивание архива или исполняемого файла в обход сетевых фильтров."
                    ),
                    evidence=f"atob+Uint8Array+Blob+createObjectURL | {evidence_part}",
                )
            )

    # 3. Сигнатуры обфускаторов (_0x, Packer, JSFuck)
    hex_arr = _OBFUSCATOR_HEX_ARRAY_RE.search(combined_js)
    hex_rot = _OBFUSCATOR_ROTATION_RE.search(combined_js)
    packer = _DEAN_EDWARDS_PACKER_RE.search(combined_js)
    jsfuck = _JSFUCK_AAENCODE_RE.search(combined_js)

    if packer or jsfuck or (hex_arr and hex_rot):
        res.has_obfuscation = True
        matched_sig = (packer or jsfuck or hex_rot or hex_arr).group(0)  # type: ignore[union-attr]
        res.findings.append(
            Finding(
                id="JS_OBFUSCATION_PACKER",
                category="exploit_js",
                severity="high",
                score_impact=32,
                title="Обнаружена сигнатура вредоносного JS-обфускатора / упаковщика",
                description=(
                    "JavaScript-код обфусцирован с использованием ротации строковых таблиц (_0x), "
                    "упаковщика p,a,c,k,e,d или JSFuck."
                ),
                evidence=matched_sig[:200],
            )
        )
    elif hex_arr:
        # Одиночный массив _0x без ротатора получает 12 баллов (low), чтобы не давать ложного SUSPICIOUS
        # на обычных минифицированных библиотеках, но учитывается в комбинациях (has_obfuscation=True).
        res.has_obfuscation = True
        res.findings.append(
            Finding(
                id="JS_OBFUSCATION_HEX_ARRAY",
                category="exploit_js",
                severity="low",
                score_impact=12,
                title="Массив шестнадцатеричных идентификаторов (_0x) в коде скрипта",
                description="Обнаружен массив строк с префиксом _0x (может встречаться в минификаторах или обфускаторах).",
                evidence=hex_arr.group(0)[:180],
            )
        )

    # 4. Динамическое исполнение декодированного кода (eval(atob(...)) и аналоги)
    dyn_match = _DYNAMIC_EXEC_RE.search(combined_js)
    if dyn_match:
        res.has_obfuscation = True
        res.findings.append(
            Finding(
                id="JS_DYNAMIC_EXEC_DECODE",
                category="exploit_js",
                severity="high",
                score_impact=40,
                title="Динамическое выполнение закодированного пейлоада (eval/write + decode)",
                description=(
                    "Скрипт декодирует скрытую строку (Base64 / URL-encoding / CharCode) и немедленно передает "
                    "ее в eval(), Function() или document.write()."
                ),
                evidence=dyn_match.group(0)[:180],
            )
        )

    worker_match = _DYNAMIC_IMPORT_OR_WORKER_RE.search(combined_js)
    if worker_match:
        res.has_obfuscation = True
        res.findings.append(
            Finding(
                id="JS_DYNAMIC_WORKER_OR_IMPORT",
                category="exploit_js",
                severity="low",
                score_impact=12,
                title="Динамическая подгрузка модуля import() или выполнение в Blob WebWorker",
                description="Скрипт создает изолированный Blob Worker или динамически импортирует код с внешнего URL (встречается в SPA, но усиливает риск в связке с атаками).",
                evidence=worker_match.group(0)[:180],
            )
        )

    # 5. Кейлоггер / Перехват буфера обмена
    kl_match = _KEYLOGGER_RE.search(combined_js)
    if kl_match:
        res.findings.append(
            Finding(
                id="JS_KEYLOGGER_EXFIL",
                category="exploit_js",
                severity="high",
                score_impact=38,
                title="Перехват нажатий клавиш (JS Keylogger)",
                description="Глобальный слушатель клавиатуры перехватывает вводимые символы рядом с сетевой отправкой данных.",
                evidence=kl_match.group(0)[:200],
            )
        )

    clip_read = _CLIPBOARD_READ_RE.search(combined_js)
    if clip_read:
        res.findings.append(
            Finding(
                id="JS_CLIPBOARD_READ",
                category="exploit_js",
                severity="medium",
                score_impact=25,
                title="Чтение содержимого буфера обмена (clipboard.readText)",
                description="Страница запрашивает прямое чтение буфера обмена пользователя.",
                evidence=clip_read.group(0)[:150],
            )
        )

    # 6. Принудительный полноэкранный режим или подозрительный ServiceWorker
    fs_match = _FULLSCREEN_RE.search(combined_js)
    if fs_match:
        res.findings.append(
            Finding(
                id="JS_FULLSCREEN_SPOOFING",
                category="exploit_js",
                severity="low",
                score_impact=10,
                title="Запрос полноэкранного режима (requestFullscreen)",
                description="Может использоваться видеоплеерами, но в сочетании с BitB применяется для скрытия адресной строки.",
                evidence=fs_match.group(0)[:140],
            )
        )

    sw_match = _SERVICE_WORKER_RE.search(combined_js)
    if sw_match:
        res.findings.append(
            Finding(
                id="JS_SERVICE_WORKER_REGISTER",
                category="exploit_js",
                severity="low",
                score_impact=12,
                title="Регистрация фонового Service Worker на неверифицированном сайте",
                description="Service Worker позволяет странице выполнять фоновые задачи и перехватывать запросы внутри своего origin.",
                evidence=sw_match.group(0)[:160],
            )
        )

    return res
