from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field

from backend.analyzers.url_analyzer import (
    BRAND_OFFICIAL_DOMAINS,
    HOMOGLYPH_MAP,
    analyze_url,
    get_registrable_domain,
)
from backend.html_dom import parse_html_document
from backend.models import DomStats, Finding
from backend.unpacker import normalize_and_fold_js, normalize_scripts_isolated

# Ищет как полный URL api.telegram.org/bot..., так и путь /bot<id>:<token>/sendMessage (если хост собран динамически)
_TELEGRAM_EXFIL_RE = re.compile(
    r"""(?:https?://api\.telegram\.org)?/bot[0-9]{5,14}:[A-Za-z0-9_-]{15,}/(?:sendMessage|sendDocument|sendPhoto)""",
    re.IGNORECASE,
)

_DISCORD_WEBHOOK_RE = re.compile(
    r"""(?:https?://)?(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,22}/[A-Za-z0-9_-]{25,}""",
    re.IGNORECASE,
)

_SLACK_WEBHOOK_RE = re.compile(
    r"""(?:https?://)?hooks\.slack\.com/services/T[A-Z0-9]{7,}/B[A-Z0-9]{7,}/[A-Za-z0-9]{18,}""",
    re.IGNORECASE,
)

# Сторонние конструкторы форм и webhook-приёмники — легитимны для контактных форм,
# но в паре с полем пароля или seed-фразой являются гарантированной эксфильтрацией.
_THIRD_PARTY_EXFIL_WEBHOOK_RE = re.compile(
    r"""(?:https?://(?:docs\.google\.com/forms/(?:u/\d+/)?d/e/[^'"`\s]+/formResponse|webhook\.site/[A-Za-z0-9-]+|[a-z0-9-]+\.m\.pipedream\.net|api\.emailjs\.com/api/v1\.0/email/send|api\.web3forms\.com/submit|getform\.io/f/[A-Za-z0-9_-]+|usebasin\.com/f/[A-Za-z0-9_-]+|submit-form\.com/[A-Za-z0-9_-]+|formsubmit\.co/[^'"`\s]+|formspree\.io/f/[A-Za-z0-9_-]+))""",
    re.IGNORECASE,
)

_LOGIN_INTENT_RE = re.compile(
    r"""\b(?:sign\s*in|log\s*in|login|signin|verify\s+(?:your\s+)?(?:account|identity)|account\s+verification|two[\s-]*factor|2fa|one[\s-]*time\s*code|\botp\b|sms\s*code|войти|вход\s+в\s+(?:аккаунт|личный\s+кабинет|систему)|авторизац|код\s+подтверждения|подтвердите\s+(?:вход|аккаунт))\b""",
    re.IGNORECASE,
)

_NEWSLETTER_INTENT_RE = re.compile(
    r"""\b(?:newsletter|subscribe|subscription|mailing\s*list|подписаться\s+на|рассылк|новости\s+на\s+почту)\b""",
    re.IGNORECASE,
)

_FIRST_STEP_INPUT_HINT_RE = re.compile(
    r"""(?:email|e-mail|login|user(?:name)?|account|phone|tel|mobile|otp|code|verification|sms|passcode|token)""",
    re.IGNORECASE,
)

# Эксклюзивные CDN/ассеты страниц входа крупных брендов (используются AiTM / Evilginx и клонами)
_EXCLUSIVE_BRAND_LOGIN_ASSET_DOMAINS: dict[str, str] = {
    "aadcdn.msftauth.net": "microsoft",
    "logincdn.msauth.net": "microsoft",
    "aadcdn.msauth.net": "microsoft",
    "paypalobjects.com": "paypal",
    "esia.gosuslugi.ru": "gosuslugi",
}

_SEED_KEYWORDS_RE = re.compile(
    r"""\b(?:seed\s*phrase|recovery\s*phrase|secret\s*recovery|mnemonic|12[\s-]*words|24[\s-]*words|private\s*key|сид[\s-]*фраз|мнемоническ|секретн[а-я]+\s*фраз)\b""",
    re.IGNORECASE,
)

_BITB_FAKE_URLS_RE = re.compile(
    r"""https?://(?:accounts\.google\.com|login\.microsoftonline\.com|appleid\.apple\.com|steamcommunity\.com/openid|id\.vk\.com|esia\.gosuslugi\.ru)[^\s"'<>]*""",
    re.IGNORECASE,
)

_HIDDEN_STYLE_RE = re.compile(
    r"""(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$|\b)|(?:left|top)\s*:\s*-\d{3,}px|width\s*:\s*0(?:px)?(?:\s*;|\s*$|\b)|height\s*:\s*0(?:px)?(?:\s*;|\s*$|\b)|transform\s*:\s*scale\s*\(\s*0\s*\))""",
    re.IGNORECASE,
)

_NON_CLICKABLE_HIDDEN_STYLE_RE = re.compile(
    r"""(?:display\s*:\s*none|visibility\s*:\s*hidden|(?:left|top)\s*:\s*-\d{3,}px|width\s*:\s*0(?:px)?(?:\s*;|\s*$|\b)|height\s*:\s*0(?:px)?(?:\s*;|\s*$|\b)|transform\s*:\s*scale\s*\(\s*0\s*\))""",
    re.IGNORECASE,
)

_OPACITY_ZERO_STYLE_RE = re.compile(
    r"""opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$|\b)""",
    re.IGNORECASE,
)

# Маскировка текстового поля под поле пароля через CSS (-webkit-text-security: disc/circle/square)
_TEXT_SECURITY_STYLE_RE = re.compile(
    r"""(?:-webkit-)?text-security\s*:\s*(?:disc|circle|square)""",
    re.IGNORECASE,
)

_CSS_RULE_RE = re.compile(r"([^{}@]+)\{([^{}]+)\}")

_META_REFRESH_URL_RE = re.compile(
    r"""^\s*\d+\s*;\s*url\s*=\s*['"]?([^'">\s]+)['"]?""",
    re.IGNORECASE,
)

_TEXT_SHELL_COMMAND_RE = re.compile(
    r"""\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|mshta(?:\.exe)?|cmd(?:\.exe)?\s+/c|Invoke-WebRequest|Invoke-Expression|\biex\s*\(|\biwr\s+https?://|-EncodedCommand|\s-enc\s+[A-Za-z0-9+/=]{6,}|\s-e\s+[A-Za-z0-9+/=]{12,}|curl\s+-[A-Za-z]+\s+https?://[^\s'"]+\s*\|\s*(?:ba)?sh|wget\s+[^\n|]+\|\s*(?:ba)?sh|certutil(?:\.exe)?\s+-urlcache)""",
    re.IGNORECASE,
)

_CLICKFIX_INSTRUCTION_RE = re.compile(
    r"""(?:(?:win(?:dows)?\s*\+\s*r|command\s*\+\s*space|клавиш[иу]\s+win|нажмите\s+win)[\s\S]{0,180}(?:ctrl\s*\+\s*v|cmd\s*\+\s*v|вставь|paste|enter)|verify\s+you\s+are\s+human[\s\S]{0,200}(?:powershell|mshta|cmd|win\s*\+\s*r))""",
    re.IGNORECASE,
)

_QR_CODE_INDICATOR_RE = re.compile(
    r"""(?:\bqr[-_\s]?code\b|\bscan\s+qr\b|\bquish|qr[-_]?login|отсканируйте\s+qr|сканируйте\s+qr)""",
    re.IGNORECASE,
)

_QR_LOGIN_STRICT_RE = re.compile(
    r"""(?:\bquish|qr[-_]?login|login[-_]?qr|auth[-_]?qr|verify[-_]?qr)""",
    re.IGNORECASE,
)

_QUISHING_LURE_CONTEXT_RE = re.compile(
    r"""\b(?:sign\s*in|log\s*in|verify\s+(?:your\s+)?(?:account|identity|email|access)|account\s+(?:suspended|locked|disabled|expired)|session\s+expired|two[\s-]*factor|multi[\s-]*factor|\b2fa\b|\bmfa\b|security\s+(?:alert|check|verification)|confirm\s+(?:your\s+)?(?:identity|login|account)|войти\s+в\s+аккаунт|подтвердите\s+(?:вход|аккаунт|личность)|аккаунт\s+заблокирован|сессия\s+истекла|двухфакторн)\b""",
    re.IGNORECASE,
)

_DYNAMIC_PASSWORD_JS_RE = re.compile(
    r"""(?:\.type\s*=\s*['"]password['"]|setAttribute\s*\(\s*['"]type['"]\s*,\s*['"]password['"]\s*\)|<input[^>]*type\s*=\s*['"]?password['"]?)""",
    re.IGNORECASE,
)

_JS_NETWORK_EXFIL_RE = re.compile(
    r"""(?:\bfetch\s*\(\s*['"`](https?://[^'"`\s]+|/[^'"`\s]*)|new\s+XMLHttpRequest|navigator\.sendBeacon\s*\(|axios\.(?:post|put|request)\s*\(|new\s+WebSocket\s*\(\s*['"`]wss?://)""",
    re.IGNORECASE,
)

# Доверенные сторонние сервисы аналитики, тег-менеджмента, капчи и согласия (CMP),
# которые штатно используют скрытые/нулевые <iframe> (например, Google Tag Manager <noscript>)
_TRUSTED_IFRAME_EMBED_REG_DOMAINS = frozenset(
    {
        "googletagmanager.com",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "recaptcha.net",
        "hcaptcha.com",
        "cookiebot.com",
        "cookielaw.org",
        "onetrust.com",
        "trustarc.com",
        "hsforms.net",
        "youtube-nocookie.com",
    }
)

_TRUSTED_IFRAME_EMBED_HOSTS = frozenset(
    {
        "challenges.cloudflare.com",
        "js.stripe.com",
        "connect.facebook.net",
        "mc.yandex.ru",
    }
)

# Официальные облачные IAM / Auth-провайдеры (строго по HTTPS), на которые легитимные SPA
# штатно отправляют учетные данные через fetch/XHR или форму входа.
_TRUSTED_AUTH_PROVIDER_REG_DOMAINS = frozenset(
    {
        "auth0.com",
        "okta.com",
        "oktapreview.com",
        "amazoncognito.com",
        "onelogin.com",
        "pingidentity.com",
        "pingone.com",
        "b2clogin.com",
        "microsoftonline.com",
        "clerk.accounts.dev",
        "clerk.com",
    }
)

_TRUSTED_AUTH_API_HOSTS = frozenset(
    {
        "identitytoolkit.googleapis.com",
        "securetoken.googleapis.com",
        "accounts.google.com",
        "appleid.apple.com",
        "api.clerk.com",
        "api.clerk.dev",
        "api.stripe.com",
    }
)

_AWS_COGNITO_HOST_RE = re.compile(r"^cognito-idp\.[a-z0-9-]+\.amazonaws\.com$", re.IGNORECASE)

_SEED_GRID_VALID_COUNTS = frozenset({12, 15, 18, 21, 24})

_NON_SEED_FORM_FIELD_RE = re.compile(
    r"""(?:first[\s_-]?name|last[\s_-]?name|full[\s_-]?name|middle[\s_-]?name|surname|patronymic|address|street|apartment|city|state|region|province|zip|postal|postcode|country|phone|mobile|company|organization|employer|job[\s_-]?title|department|search|query|filter|price|amount|quantity|coupon|promo|discount|birthday|birth[\s_-]?date|gender|website|subject|comment|message|notes|inn|kpp|ogrn|passport)""",
    re.IGNORECASE,
)

_SEED_SLOT_ATTR_RE = re.compile(
    r"""^(?:(?:w|word|seed|phrase|mnemonic|key|input|field|item|slot|txt|box|part|recovery)[_-]?\d{1,2}|\d{1,2}|word\[\]|seed\[\]|phrase\[\])$""",
    re.IGNORECASE,
)


def _is_trusted_auth_endpoint(raw_url: str) -> bool:
    """Возвращает True для официальных HTTPS IAM/Auth-эндпоинтов (Auth0, Okta, Cognito, Firebase Auth, Supabase Auth)."""
    parsed = urllib.parse.urlsplit((raw_url or "").strip())
    if parsed.scheme.lower() != "https":
        return False
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return False
    if host in _TRUSTED_AUTH_API_HOSTS:
        return True
    if _AWS_COGNITO_HOST_RE.match(host):
        return True
    reg = get_registrable_domain(host)
    if reg in _TRUSTED_AUTH_PROVIDER_REG_DOMAINS:
        return True
    # Для Supabase разрешаем только официальный GoTrue Auth API (/auth/v1/*), а не произвольные таблицы/функции
    if reg == "supabase.co" and parsed.path.startswith("/auth/v1/"):
        return True
    return False


def _is_uniform_seed_grid(inputs_list: list) -> bool:
    """
    Отличает реальную BIP-39 сетку из 12/15/18/21/24 однотипных полей под seed-фразу
    от обычных длинных анкет, форм доставки или фильтров интернет-магазинов.
    """
    n = len(inputs_list)
    if n not in _SEED_GRID_VALID_COUNTS:
        return False

    non_seed_hits = 0
    uniform_slot_hits = 0
    names_seen: list[str] = []

    for inp in inputs_list:
        name = inp.get("name", "").strip()
        inp_id = inp.get("id", "").strip()
        placeholder = inp.get("placeholder", "").strip()
        aria_label = inp.get("aria-label", "").strip()
        attrs_blob = f"{name} {inp_id} {placeholder} {aria_label}"

        if _NON_SEED_FORM_FIELD_RE.search(attrs_blob):
            non_seed_hits += 1

        if name:
            names_seen.append(name.lower())

        is_slot = (
            (not name and not inp_id)
            or bool(_SEED_SLOT_ATTR_RE.match(name))
            or bool(_SEED_SLOT_ATTR_RE.match(inp_id))
            or bool(_SEED_SLOT_ATTR_RE.match(placeholder))
            or bool(re.match(r"^(?:word\s*#?\s*)?\d{1,2}\.?$", placeholder, re.IGNORECASE))
        )
        if is_slot:
            uniform_slot_hits += 1

    # Если в форме >= 3 разнородных анкетных/бизнес-полей — это обычная форма, а не seed-сетка
    if non_seed_hits >= 3:
        return False

    # Либо большинство полей пронумерованы / пустые, либо все имеют одинаковое имя (например name="word")
    all_same_name = bool(names_seen) and len(set(names_seen)) == 1 and len(names_seen) == n
    return all_same_name or (uniform_slot_hits >= int(n * 0.6))


def _match_official_brand_for_url(raw_url: str, page_reg_domain: str, include_exclusive_cdn: bool = False) -> tuple[str, str]:
    """
    Возвращает (brand, host), если URL указывает на официальный домен защищаемого бренда
    (или эксклюзивный login-CDN бренда), не совпадающий с текущим page_reg_domain.
    """
    s = (raw_url or "").strip()
    if not s or not s.lower().startswith(("http://", "https://", "//")):
        return "", ""
    if s.startswith("//"):
        s = "https:" + s
    parsed = urllib.parse.urlsplit(s)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return "", ""
    reg = get_registrable_domain(host)
    if not reg or (page_reg_domain and reg == page_reg_domain):
        return "", ""
    if include_exclusive_cdn:
        for cdn_host, cdn_brand in _EXCLUSIVE_BRAND_LOGIN_ASSET_DOMAINS.items():
            if host == cdn_host or host.endswith("." + cdn_host):
                official_set = BRAND_OFFICIAL_DOMAINS.get(cdn_brand, set())
                if page_reg_domain not in official_set:
                    return cdn_brand, host
    for brand, official_set in BRAND_OFFICIAL_DOMAINS.items():
        if reg in official_set and page_reg_domain not in official_set:
            return brand, host
    return "", ""


def _is_benign_hidden_iframe_src(
    raw_src: str,
    final_url: str,
    page_reg_domain: str,
    is_opacity_only_clickjack: bool = False,
) -> bool:
    """Возвращает True для пустых/служебных, same-site, доверенных инфраструктурных и CDN-фреймов."""
    s = (raw_src or "").strip()
    if not s:
        return True
    low = s.lower()
    if low.startswith("about:blank") or low in {"javascript:false", "javascript:void(0)", "javascript:''", 'javascript:""'}:
        return True

    resolved = urllib.parse.urljoin(final_url, s)
    parsed = urllib.parse.urlsplit(resolved)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False

    iframe_host = (parsed.hostname or "").lower().strip(".")
    if not iframe_host:
        return True

    iframe_reg = get_registrable_domain(iframe_host)
    if page_reg_domain and iframe_reg == page_reg_domain:
        return True
    if iframe_reg in _TRUSTED_IFRAME_EMBED_REG_DOMAINS or iframe_host in _TRUSTED_IFRAME_EMBED_HOSTS:
        return True
    if iframe_host in {"www.google.com", "google.com"} and parsed.path.startswith("/recaptcha"):
        return True
    # Технические некликабельные (0x0 / display:none / hidden) HTTPS-фреймы на крупнейших не-UGC
    # доменах/CDN из Tranco Top-10k (например, s.alicdn.com localstorage-proxy, gstatic, fbcdn)
    # не являются эксплойт-китами или Clickjacking (Clickjacking использует полноразмерный opacity:0).
    if parsed.scheme.lower() == "https" and not is_opacity_only_clickjack:
        from backend.intel_feeds import intel_feeds

        if intel_feeds.is_tranco_top10k_domain(iframe_host, iframe_reg):
            return True
    return False


@dataclass
class DomAnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    stats: DomStats = field(default_factory=DomStats)
    claimed_brand_in_title: str = ""
    has_suspicious_password_mechanic: bool = False
    has_first_step_login_form: bool = False
    has_aitm_indicator: bool = False
    has_qr_code_mention: bool = False
    qr_code_evidence: str = ""


def _extract_css_rules_metadata(doc) -> tuple[set[str], set[str], bool, set[str], set[str], bool]:
    """
    Разбирает теги <style> и находит:
    1. Селекторы скрытия (display:none, width:0 и т.д.) для <iframe>.
    2. Селекторы маскировки пароля (-webkit-text-security: disc) для <input>.
    """
    hidden_classes: set[str] = set()
    hidden_ids: set[str] = set()
    all_iframes_hidden = False

    masked_pwd_classes: set[str] = set()
    masked_pwd_ids: set[str] = set()
    all_inputs_masked = False

    for style_node in doc.find_all("style"):
        css_text = style_node.get_text(" ", strip=True)
        if not css_text:
            continue
        for rule_match in _CSS_RULE_RE.finditer(css_text):
            selectors_part = rule_match.group(1).strip()
            declarations_part = rule_match.group(2).strip()
            is_hidden = bool(_HIDDEN_STYLE_RE.search(declarations_part))
            is_masked_pwd = bool(_TEXT_SECURITY_STYLE_RE.search(declarations_part))

            if not is_hidden and not is_masked_pwd:
                continue

            for sel in selectors_part.split(","):
                s = sel.strip().lower()
                if not s:
                    continue
                if is_hidden:
                    if s == "iframe":
                        all_iframes_hidden = True
                    for cls_m in re.finditer(r"\.([a-z0-9_-]+)", s):
                        hidden_classes.add(cls_m.group(1))
                    for id_m in re.finditer(r"#([a-z0-9_-]+)", s):
                        hidden_ids.add(id_m.group(1))
                if is_masked_pwd:
                    if s in {"input", "input[type=text]", "input[type='text']", "input[type=\"text\"]"}:
                        all_inputs_masked = True
                    for cls_m in re.finditer(r"\.([a-z0-9_-]+)", s):
                        masked_pwd_classes.add(cls_m.group(1))
                    for id_m in re.finditer(r"#([a-z0-9_-]+)", s):
                        masked_pwd_ids.add(id_m.group(1))

    return (
        hidden_classes,
        hidden_ids,
        all_iframes_hidden,
        masked_pwd_classes,
        masked_pwd_ids,
        all_inputs_masked,
    )


def _find_brand_with_homoglyphs(text: str, page_reg_domain: str) -> tuple[str, bool, str]:
    """
    Ищет упоминание защищаемого бренда в тексте, включая смешанные кириллические/греческие
    гомоглифы (например, 'Gооgle' с кириллическими 'о' или 'Mіcrosoft' с кириллической 'і').
    Возвращает (brand, has_homoglyph_spoof, matched_word).
    """
    words = re.findall(r"[A-Za-zА-Яа-яЁёІіЇїЄєҐґΑ-Ωα-ω0-9]{4,24}", text)
    for w in words:
        w_low = w.lower()
        skeleton = w_low.replace("rn", "m").replace("vv", "w").translate(HOMOGLYPH_MAP)
        for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
            if len(brand) < 4 or page_reg_domain in official_domains:
                continue
            if w_low == brand:
                return brand, False, w
            if skeleton == brand and w_low != brand:
                return brand, True, w
    return "", False, ""


def analyze_dom(
    final_url: str,
    html_text: str,
    unpacked_fragments: list[str],
    all_scripts_text: list[str],
    is_trusted_domain: bool,
    normalized_scripts: list[str] | None = None,
    normalized_html: str | None = None,
) -> DomAnalysisResult:
    res = DomAnalysisResult()
    res.stats.unpacked_blocks = len(unpacked_fragments)

    combined_html = html_text or ""
    if unpacked_fragments:
        combined_html = combined_html + "\n" + "\n".join(unpacked_fragments)

    if not combined_html.strip() and not all_scripts_text:
        return res

    doc = parse_html_document(combined_html)
    page_host = (urllib.parse.urlsplit(final_url).hostname or "").lower()
    page_reg_domain = get_registrable_domain(page_host)

    norm_html_part = normalized_html if normalized_html is not None else normalize_and_fold_js(html_text or "")[0]
    if normalized_scripts is not None:
        norm_scripts_parts = list(normalized_scripts)
    else:
        norm_scripts_parts, _ = normalize_scripts_isolated(all_scripts_text)
    norm_frags_parts, _ = normalize_scripts_isolated(unpacked_fragments) if unpacked_fragments else ([], [])

    normalized_scripts_blob = "\n".join([*norm_scripts_parts, *norm_frags_parts])
    normalized_full_source = "\n".join(p for p in [norm_html_part, normalized_scripts_blob] if p)

    (
        hidden_classes,
        hidden_ids,
        all_iframes_hidden,
        masked_pwd_classes,
        masked_pwd_ids,
        all_inputs_masked,
    ) = _extract_css_rules_metadata(doc)

    # 1. Проверка прямой эксфильтрации в Telegram Bot API или Discord Webhook (после нормализации!)
    tg_match = _TELEGRAM_EXFIL_RE.search(normalized_full_source)
    if tg_match:
        res.findings.append(
            Finding(
                id="DOM_EXFIL_TELEGRAM_BOT",
                category="phishing",
                severity="critical",
                score_impact=65,
                title="Прямая отправка украденных данных в Telegram Bot API",
                description=(
                    "В коде страницы (включая склейку массивов join, шаблонные строки и .reverse()) обнаружен "
                    "токен Telegram-бота и вызов sendMessage для эксфильтрации данных."
                ),
                evidence=tg_match.group(0)[:200],
            )
        )

    discord_match = _DISCORD_WEBHOOK_RE.search(normalized_full_source)
    if discord_match:
        res.findings.append(
            Finding(
                id="DOM_EXFIL_DISCORD_WEBHOOK",
                category="phishing",
                severity="critical",
                score_impact=60,
                title="Эксфильтрация данных через Discord Webhook",
                description="Страница отправляет собранные данные напрямую во внешний Discord-канал через вебхук.",
                evidence=discord_match.group(0)[:200],
            )
        )

    slack_match = _SLACK_WEBHOOK_RE.search(normalized_full_source)
    if slack_match:
        res.findings.append(
            Finding(
                id="DOM_EXFIL_SLACK_WEBHOOK",
                category="phishing",
                severity="critical",
                score_impact=60,
                title="Эксфильтрация данных через Slack Incoming Webhook",
                description="В клиентском коде страницы обнаружен секретный URL входящего Slack Webhook для отправки данных.",
                evidence=slack_match.group(0)[:200],
            )
        )

    # 2. Анализ форм, полей паролей (обычных, замаскированных через -webkit-text-security и созданных в JS)
    forms = doc.find_all("form")
    res.stats.forms_count = len(forms)

    all_inputs = doc.find_all(["input", "textarea"])
    password_inputs = [
        inp for inp in all_inputs if inp.tag == "input" and inp.get("type").lower() == "password"
    ]
    res.stats.password_inputs = len(password_inputs)

    # Проверяем поля <input type="text">, замаскированные под пароль через -webkit-text-security
    for inp in all_inputs:
        if inp.tag != "input" or inp.get("type").lower() == "password":
            continue
        inp_style = inp.get("style")
        inp_classes = {c.strip().lower() for c in inp.get("class").split() if c.strip()}
        inp_id = inp.get("id").strip().lower()
        is_css_masked = (
            bool(_TEXT_SECURITY_STYLE_RE.search(inp_style))
            or all_inputs_masked
            or bool(inp_classes & masked_pwd_classes)
            or (bool(inp_id) and inp_id in masked_pwd_ids)
        )
        if is_css_masked and not is_trusted_domain:
            res.stats.password_inputs += 1
            res.has_suspicious_password_mechanic = True
            res.findings.append(
                Finding(
                    id="DOM_DISGUISED_PASSWORD_INPUT",
                    category="phishing",
                    severity="high",
                    score_impact=40,
                    title="Замаскированное поле пароля (type='text' со стилем -webkit-text-security)",
                    description=(
                        "Поле ввода пароля намеренно объявлено как текстовое (<input type='text'>), но скрывает "
                        "вводимые символы точками через CSS-свойство -webkit-text-security для обхода браузерных защит."
                    ),
                    evidence=inp.to_html_snippet()[:200],
                )
            )
            break

    # Проверяем динамическое создание поля пароля через JS (например, input.type = "pass"+"word")
    dyn_pwd_match = _DYNAMIC_PASSWORD_JS_RE.search(normalized_scripts_blob)
    if dyn_pwd_match and not is_trusted_domain:
        if res.stats.password_inputs == 0:
            res.stats.password_inputs = 1
        res.has_suspicious_password_mechanic = True
        res.findings.append(
            Finding(
                id="JS_DYNAMIC_PASSWORD_INPUT",
                category="phishing",
                severity="high",
                score_impact=40,
                title="Динамическое создание поля пароля через JavaScript",
                description=(
                    "Поле для ввода пароля создается или модифицируется скриптом во время выполнения "
                    "(техника уклонения от простых HTML-сканеров)."
                ),
                evidence=dyn_pwd_match.group(0)[:180],
            )
        )

    seed_related_inputs = 0
    for inp in all_inputs:
        attrs_blob = " ".join(
            inp.get(attr, "") for attr in ("name", "id", "placeholder", "aria-label", "class")
        )
        if _SEED_KEYWORDS_RE.search(attrs_blob):
            seed_related_inputs += 1

    visible_text = doc.get_text(" ", strip=True, exclude_tags={"script", "style", "noscript"})
    word_grid_inputs = [
        i
        for i in all_inputs
        if i.tag == "input" and i.get("type", "text").lower() in {"text", "password", ""}
    ]

    has_seed_grid_without_keywords = _is_uniform_seed_grid(word_grid_inputs)
    if not has_seed_grid_without_keywords:
        for form in forms:
            form_word_inputs = [
                i
                for i in form.find_all("input")
                if i.get("type", "text").lower() in {"text", "password", ""}
            ]
            if _is_uniform_seed_grid(form_word_inputs):
                has_seed_grid_without_keywords = True
                word_grid_inputs = form_word_inputs
                break

    if seed_related_inputs > 0 or has_seed_grid_without_keywords:
        res.stats.seed_phrase_inputs = max(seed_related_inputs, len(word_grid_inputs) if has_seed_grid_without_keywords else 0)
        if not is_trusted_domain:
            evidence_snippet = _SEED_KEYWORDS_RE.search(combined_html)
            res.findings.append(
                Finding(
                    id="DOM_SEED_PHRASE_HARVEST",
                    category="phishing",
                    severity="critical",
                    score_impact=65,
                    title="Кража криптографической Seed-фразы (сетка из 12/24 полей или мнемоника)",
                    description=(
                        "Обнаружена характерная сетка из 12–24 полей ввода или запрос секретной фразы восстановления кошелька. "
                        "Легитимные Web3-сервисы никогда не запрашивают мнемоническую фразу на сайте."
                    ),
                    evidence=(
                        f"Полей ввода в сетке: {res.stats.seed_phrase_inputs}; "
                        f"маркер: '{evidence_snippet.group(0) if evidence_snippet else '12/24 input grid'}'"
                    ),
                )
            )

    # Анализ форм с паролями, их action и JS-отправки через fetch/XHR
    if res.stats.password_inputs > 0 and not is_trusted_domain:
        cross_origin_found = False
        for form in forms:
            action = form.get("action").strip()
            if not action:
                continue

            if action.lower().startswith("mailto:") or "formsubmit.co" in action.lower() or "formspree.io" in action.lower():
                cross_origin_found = True
                res.has_suspicious_password_mechanic = True
                res.findings.append(
                    Finding(
                        id="DOM_SUSPICIOUS_FORM_ACTION",
                        category="phishing",
                        severity="critical",
                        score_impact=55,
                        title="Отправка пароля через почтовый шлюз или внешний конструктор форм",
                        description=f"Форма входа с полем пароля отправляет данные на подозрительный обработчик: '{action}'.",
                        evidence=form.to_html_snippet()[:220],
                    )
                )
                break

            if action.startswith(("http://", "https://", "//")):
                full_action = urllib.parse.urljoin(final_url, action)
                action_parsed = urllib.parse.urlsplit(full_action)
                action_host = (action_parsed.hostname or "").lower()
                action_reg = get_registrable_domain(action_host)

                if (
                    (action_reg and page_reg_domain and action_reg != page_reg_domain and not _is_trusted_auth_endpoint(full_action))
                    or action_parsed.scheme == "http"
                ):
                    cross_origin_found = True
                    res.has_suspicious_password_mechanic = True
                    res.findings.append(
                        Finding(
                            id="DOM_CROSS_ORIGIN_PASSWORD",
                            category="phishing",
                            severity="high",
                            score_impact=45,
                            title="Отправка пароля на сторонний или незащищенный хост",
                            description=(
                                f"Форма ввода пароля на '{page_host}' передает учетные данные на другой домен "
                                f"или по незащищенному протоколу ('{full_action}')."
                            ),
                            evidence=f'<form action="{action}">',
                        )
                    )
                    break

        js_net_match = _JS_NETWORK_EXFIL_RE.search(normalized_scripts_blob)
        if js_net_match:
            target_ep = js_net_match.group(1) or js_net_match.group(0)
            is_foreign_fetch = False
            if target_ep.startswith(("http://", "https://")):
                ep_host = (urllib.parse.urlsplit(target_ep).hostname or "").lower()
                ep_reg = get_registrable_domain(ep_host)
                if (
                    (not page_reg_domain or (ep_reg and ep_reg != page_reg_domain))
                    and not _is_trusted_auth_endpoint(target_ep)
                ):
                    is_foreign_fetch = True

            if is_foreign_fetch:
                res.has_suspicious_password_mechanic = True
                res.findings.append(
                    Finding(
                        id="DOM_JS_CREDENTIAL_EXFIL",
                        category="phishing",
                        severity="high",
                        score_impact=45,
                        title="Асинхронная отправка учетных данных на сторонний сервер (fetch/XHR)",
                        description=(
                            "На странице с полем пароля скрипт перехватывает данные и отправляет их "
                            f"на внешний домен ({js_net_match.group(0)[:80]})."
                        ),
                        evidence=js_net_match.group(0)[:200],
                    )
                )

        # Обычная форма входа на собственном домене без признаков подделки получает 12 баллов (не шумит как SUSPICIOUS),
        # но при любом сопутствующем признаке подделки сработает COMPOUND_CREDENTIAL_PHISHING (+35).
        if not cross_origin_found:
            res.findings.append(
                Finding(
                    id="DOM_PASSWORD_ON_UNTRUSTED",
                    category="phishing",
                    severity="low",
                    score_impact=12,
                    title="Форма ввода пароля на собственном неверифицированном домене",
                    description="Страница содержит стандартное поле ввода пароля.",
                    evidence=f"Найдено полей пароля: {res.stats.password_inputs}",
                )
            )

    # 2.5. Сторонние webhook-приёмники / конструкторы форм (Google Forms, Webhook.site, Pipedream, EmailJS, Web3Forms)
    # строго в паре с полем пароля или seed-фразой (обычные контактные формы дают 0 баллов!)
    if not is_trusted_domain and (res.stats.password_inputs > 0 or res.stats.seed_phrase_inputs > 0):
        tp_exfil = _THIRD_PARTY_EXFIL_WEBHOOK_RE.search(normalized_full_source)
        if tp_exfil:
            res.has_suspicious_password_mechanic = True
            res.findings.append(
                Finding(
                    id="DOM_EXFIL_THIRD_PARTY_WEBHOOK",
                    category="phishing",
                    severity="critical",
                    score_impact=55,
                    title="Отправка учетных данных через внешний webhook / конструктор форм",
                    description=(
                        "На странице с полем пароля или seed-фразой обнаружена отправка данных в сторонний "
                        "сервис сбора форм или вебхуков (Google Forms, Webhook.site, Pipedream, EmailJS и др.)."
                    ),
                    evidence=tp_exfil.group(0)[:200],
                )
            )

    # 2.6. Контекстная детекция 1-го шага входа (email / tel / OTP без поля пароля):
    # сама по себе даёт 0 баллов, но активирует проверки бренда и AiTM (отсекает рассылки newsletter/subscribe)
    if res.stats.password_inputs == 0 and not is_trusted_domain:
        has_first_step_input = False
        for inp in all_inputs:
            if inp.tag != "input":
                continue
            itype = inp.get("type", "text").lower()
            ac = inp.get("autocomplete", "").lower()
            hints = " ".join(inp.get(a, "") for a in ("name", "id", "placeholder", "aria-label"))
            if (
                itype in {"email", "tel"}
                or ac in {"username", "email", "tel", "one-time-code"}
                or (itype in {"text", ""} and _FIRST_STEP_INPUT_HINT_RE.search(hints))
            ):
                has_first_step_input = True
                break
        if has_first_step_input:
            title_el = doc.find("title")
            t_txt = title_el.get_text(" ", strip=True) if title_el else ""
            ctl_txt = " ".join(
                el.get_text(" ", strip=True) for el in doc.find_all(["h1", "h2", "h3", "button", "label"])
            )
            intent_blob = f"{t_txt} {ctl_txt}"
            if _LOGIN_INTENT_RE.search(intent_blob) and not _NEWSLETTER_INTENT_RE.search(intent_blob):
                res.has_first_step_login_form = True

    # 2.7. Детекция AiTM / Evilginx (прокси-фишинг): несоответствие canonical / og:url / base href
    # или эксклюзивных login-CDN брендов текущему домену при наличии формы входа
    has_any_login_form = (
        res.stats.password_inputs > 0
        or res.stats.seed_phrase_inputs > 0
        or res.has_first_step_login_form
    )
    if not is_trusted_domain and has_any_login_form:
        aitm_brand = ""
        aitm_evidence = ""

        for link in doc.find_all("link"):
            rel_val = link.get("rel", "").lower()
            href_val = link.get("href", "").strip()
            if not href_val:
                continue
            if "canonical" in rel_val:
                b, h = _match_official_brand_for_url(href_val, page_reg_domain, include_exclusive_cdn=False)
                if b:
                    aitm_brand, aitm_evidence = b, f'<link rel="canonical" href="{href_val[:140]}">'
                    break
            elif "icon" in rel_val or "stylesheet" in rel_val:
                b, h = _match_official_brand_for_url(href_val, page_reg_domain, include_exclusive_cdn=True)
                if b and h and any(h == c or h.endswith("." + c) for c in _EXCLUSIVE_BRAND_LOGIN_ASSET_DOMAINS):
                    aitm_brand, aitm_evidence = b, f'<link rel="{rel_val}" href="{href_val[:140]}">'
                    break

        if not aitm_brand:
            for base_node in doc.find_all("base"):
                b_href = base_node.get("href", "").strip()
                b, _h = _match_official_brand_for_url(b_href, page_reg_domain, include_exclusive_cdn=False)
                if b:
                    aitm_brand, aitm_evidence = b, f'<base href="{b_href[:140]}">'
                    break

        if not aitm_brand:
            for meta in doc.find_all("meta"):
                if meta.get("property", "").strip().lower() == "og:url":
                    og_val = meta.get("content", "").strip()
                    b, _h = _match_official_brand_for_url(og_val, page_reg_domain, include_exclusive_cdn=False)
                    if b:
                        aitm_brand, aitm_evidence = b, f'<meta property="og:url" content="{og_val[:140]}">'
                        break

        if not aitm_brand:
            for asset_node in doc.find_all(["img", "script"]):
                src_val = asset_node.get("src", "").strip()
                if not src_val:
                    continue
                b, h = _match_official_brand_for_url(src_val, page_reg_domain, include_exclusive_cdn=True)
                if b and h and any(h == c or h.endswith("." + c) for c in _EXCLUSIVE_BRAND_LOGIN_ASSET_DOMAINS):
                    aitm_brand, aitm_evidence = b, f'<{asset_node.tag} src="{src_val[:140]}">'
                    break

        if aitm_brand:
            res.has_aitm_indicator = True
            res.has_suspicious_password_mechanic = True
            if not res.claimed_brand_in_title:
                res.claimed_brand_in_title = aitm_brand
            res.findings.append(
                Finding(
                    id="DOM_AITM_BRAND_CANONICAL_MISMATCH",
                    category="phishing",
                    severity="critical",
                    score_impact=55,
                    title=f"Признак AiTM / прокси-фишинга бренда '{aitm_brand.upper()}' (несоответствие canonical/ассетов)",
                    description=(
                        f"Страница входа открыта на чужом домене '{page_host}', но её метаданные "
                        f"(canonical / og:url / base href или login-CDN) указывают на официальный сервис '{aitm_brand.upper()}'."
                    ),
                    evidence=aitm_evidence,
                )
            )

    # 3. Детекция Browser-in-the-Browser (BitB) атак
    has_bitb = False
    if not is_trusted_domain:
        for text_match in _BITB_FAKE_URLS_RE.finditer(visible_text):
            fake_url_text = text_match.group(0)
            if "/logout" in fake_url_text.lower():
                continue
            fake_host = (urllib.parse.urlsplit(fake_url_text).hostname or "").lower()
            fake_reg = get_registrable_domain(fake_host)
            if fake_host and fake_host != page_host and (not fake_reg or fake_reg != page_reg_domain):
                has_bitb = True
                res.findings.append(
                    Finding(
                        id="DOM_BITB_FAKE_WINDOW",
                        category="phishing",
                        severity="critical",
                        score_impact=60,
                        title="Атака Browser-in-the-Browser (BitB) — поддельное окно OAuth",
                        description=(
                            f"Внутри HTML-разметки страницы отрисована фальшивая адресная строка '{fake_url_text}', "
                            f"имитирующая системное всплывающее окно авторизации на чужом домене '{page_host}'."
                        ),
                        evidence=f"DOM-текст адресной строки: {fake_url_text}",
                    )
                )
                break

    # 4. Проверка скрытых <iframe> (inline или через <style> CSS-класс/ID)
    for iframe in doc.find_all("iframe"):
        src = iframe.get("src").strip()
        style = iframe.get("style")
        width = iframe.get("width").strip()
        height = iframe.get("height").strip()
        cls_tokens = {c.strip().lower() for c in iframe.get("class").split() if c.strip()}
        iframe_id = iframe.get("id").strip().lower()

        has_hidden_attr = iframe.has_attr("hidden") or iframe.get("aria-hidden") == "true"
        zero_dims = width in {"0", "0px", "1", "1px"} or height in {"0", "0px", "1", "1px"}
        hidden_by_css_rule = (
            all_iframes_hidden
            or bool(cls_tokens & hidden_classes)
            or (bool(iframe_id) and iframe_id in hidden_ids)
        )

        if zero_dims or has_hidden_attr or _HIDDEN_STYLE_RE.search(style) or hidden_by_css_rule:
            res.stats.hidden_iframes += 1
            is_non_clickable_hidden = bool(
                zero_dims or has_hidden_attr or _NON_CLICKABLE_HIDDEN_STYLE_RE.search(style) or hidden_by_css_rule
            )
            is_opacity_only_clickjack = bool(_OPACITY_ZERO_STYLE_RE.search(style)) and not is_non_clickable_hidden
            if not is_trusted_domain and not _is_benign_hidden_iframe_src(
                src, final_url, page_reg_domain, is_opacity_only_clickjack=is_opacity_only_clickjack
            ):
                res.findings.append(
                    Finding(
                        id="DOM_HIDDEN_IFRAME",
                        category="exploit_js",
                        severity="high",
                        score_impact=38,
                        title="Скрытый <iframe> с внешним ресурсом (inline или через CSS-класс)",
                        description=(
                            "Обнаружен невидимый фрейм нулевого размера или скрытый через CSS-таблицу стилей. "
                            "Часто используется для подгрузки эксплойт-китов или Clickjacking-атак."
                        ),
                        evidence=iframe.to_html_snippet()[:220],
                    )
                )

    # 5. Проверка <meta http-equiv="refresh" content="0; url=..."> редиректов
    for meta in doc.find_all("meta"):
        http_equiv = meta.get("http-equiv").strip().lower()
        content_val = meta.get("content").strip()
        if http_equiv == "refresh" and content_val:
            m_url = _META_REFRESH_URL_RE.search(content_val)
            if m_url:
                refresh_target = urllib.parse.urljoin(final_url, m_url.group(1).strip())
                refresh_host = (urllib.parse.urlsplit(refresh_target).hostname or "").lower()
                refresh_reg = get_registrable_domain(refresh_host)
                is_external_refresh = bool(refresh_reg and refresh_reg != page_reg_domain)

                target_url_analysis = analyze_url(refresh_target, refresh_target, [final_url, refresh_target])
                for tf in target_url_analysis.findings:
                    res.findings.append(tf)
                if target_url_analysis.impersonated_brand and not res.claimed_brand_in_title:
                    res.claimed_brand_in_title = target_url_analysis.impersonated_brand

                # На верифицированном доверенном домене (например, accounts.google.com)
                # внутренний same-site <meta refresh> (часто внутри <noscript>) не является атакой
                if is_trusted_domain and not is_external_refresh and not target_url_analysis.findings:
                    continue

                res.findings.append(
                    Finding(
                        id="DOM_META_REFRESH_REDIRECT",
                        category="phishing",
                        severity="high" if (is_external_refresh or target_url_analysis.findings) else "medium",
                        score_impact=38 if (is_external_refresh or target_url_analysis.findings) else 25,
                        title="Автоматическое перенаправление через <meta http-equiv='refresh'>",
                        description=(
                            f"Страница содержит клиентский мета-редирект на '{refresh_target}'. "
                            "Техника часто используется для обхода почтовых сканеров перед переброской на фишинг."
                        ),
                        evidence=meta.to_html_snippet()[:220],
                    )
                )

    # 6. Поиск подмены бренда (включая гомоглифы!) в заголовках ТОЛЬКО при наличии контекста входа/пароля
    # (чтобы обычная статья с упоминанием Google в <h1> не давала ложного срабатывания)
    has_credential_context = (
        res.stats.password_inputs > 0
        or res.stats.seed_phrase_inputs > 0
        or res.has_first_step_login_form
        or has_bitb
    )
    if not is_trusted_domain:
        title_node = doc.find("title")
        title_text = title_node.get_text(" ", strip=True) if title_node else ""
        headings_text = " ".join(
            h.get_text(" ", strip=True) for h in doc.find_all(["h1", "h2", "h3", "button"])
        )
        img_alts = " ".join(
            img.get("alt") for img in doc.find_all("img") if img.get("alt")
        )
        prominent_text = f"{title_text} {headings_text} {img_alts}".strip()

        matched_brand, is_homoglyph_brand, matched_word = _find_brand_with_homoglyphs(
            prominent_text, page_reg_domain
        )

        # Гомоглиф-подмена бренда (например, кириллическая 'о' в 'Gооgle') в заголовке — всегда атака!
        if is_homoglyph_brand and matched_brand:
            res.claimed_brand_in_title = matched_brand
            res.findings.append(
                Finding(
                    id="DOM_HOMOGLYPH_BRAND_SPOOF",
                    category="phishing",
                    severity="critical",
                    score_impact=50,
                    title=f"Визуальная подмена бренда '{matched_brand.upper()}' гомоглифами в тексте ('{matched_word}')",
                    description=(
                        f"В заголовке страницы слово '{matched_word}' написано со смешением алфавитов (кириллица/греческий + латиница) "
                        f"для имитации бренда '{matched_brand.upper()}' и обхода текстовых фильтров."
                    ),
                    evidence=f"Слово с гомоглифами: '{matched_word}' -> '{matched_brand}'",
                )
            )
        elif matched_brand and has_credential_context:
            res.claimed_brand_in_title = matched_brand
            res.findings.append(
                Finding(
                    id="DOM_TITLE_BRAND_MISMATCH",
                    category="phishing",
                    severity="high",
                    score_impact=40,
                    title=f"Имитация бренда '{matched_brand.upper()}' на странице сбора учетных данных",
                    description=(
                        f"Страница содержит форму входа и представляется сервисом '{matched_brand.upper()}', "
                        f"однако фактический домен '{page_host or final_url}' не принадлежит этому бренду."
                    ),
                    evidence=f"Бренд '{matched_brand}' в заголовке: '{prominent_text[:120]}'",
                )
            )

    # 7. Детекция ClickFix в видимом тексте страницы (работает ДАЖЕ на доверенных доменах с UGC!):
    # Команда в <code>/<pre> БЕЗ приманки (Win+R / Ctrl+V / Verify you are human) НЕ считается атакой (0 баллов).
    text_shell_match = _TEXT_SHELL_COMMAND_RE.search(visible_text) or _TEXT_SHELL_COMMAND_RE.search(combined_html)
    clickfix_instr_match = _CLICKFIX_INSTRUCTION_RE.search(visible_text)
    if text_shell_match and clickfix_instr_match:
        res.findings.append(
            Finding(
                id="DOM_CLICKFIX_TEXT_LURE",
                category="exploit_js",
                severity="critical",
                score_impact=80,
                title="Атака ClickFix в тексте страницы (инструкция Win+R + команда оболочки)",
                description=(
                    "В тексте страницы обнаружена команда системного терминала (PowerShell / mshta / cURL) "
                    "вместе с социальной инженерией (инструкция нажать Win+R и вставить код)."
                ),
                evidence=f"{text_shell_match.group(0)[:140]} | {clickfix_instr_match.group(0)[:80]}",
            )
        )
    elif clickfix_instr_match and not is_trusted_domain:
        res.findings.append(
            Finding(
                id="DOM_CLICKFIX_USER_INSTRUCTION",
                category="phishing",
                severity="high",
                score_impact=45,
                title="Подозрительная инструкция запуска команды через Win+R / Терминал (ClickFix)",
                description="Страница просит пользователя открыть окно «Выполнить» (Win+R) и вставить содержимое буфера обмена.",
                evidence=clickfix_instr_match.group(0)[:180],
            )
        )

    # 8. Контекстная детекция Quishing (QR-код фишинга) и полностью безтекстовых страниц-картинок:
    # Обычный лендинг/страница скачивания приложения с упоминанием "QR code" и нормальным текстом БЕЗ приманки
    # входа/верификации НЕ даёт ложного срабатывания (но сохраняет has_qr_code_mention для проверки на молодых/опасных доменах).
    if not is_trusted_domain:
        images = doc.find_all(["img", "canvas", "svg"])
        img_attrs_text = " ".join(
            f"{el.get('src')} {el.get('alt')} {el.get('id')} {el.get('class')}"
            for el in images
        )
        qr_match = _QR_CODE_INDICATOR_RE.search(visible_text) or _QR_CODE_INDICATOR_RE.search(img_attrs_text)
        visible_text_len = len(visible_text.strip())
        is_zero_text_image_page = len(images) >= 1 and visible_text_len == 0

        if qr_match:
            res.has_qr_code_mention = True
            res.qr_code_evidence = qr_match.group(0)[:140]

        has_quishing_context = bool(
            qr_match
            and (
                visible_text_len < 220
                or has_any_login_form
                or _QR_LOGIN_STRICT_RE.search(visible_text)
                or _QR_LOGIN_STRICT_RE.search(img_attrs_text)
                or _QUISHING_LURE_CONTEXT_RE.search(visible_text)
            )
        )

        if has_quishing_context or is_zero_text_image_page:
            res.findings.append(
                Finding(
                    id="DOM_QUISHING_OR_IMAGE_LURE",
                    category="phishing",
                    severity="medium",
                    score_impact=32,
                    title=(
                        "Подозрение на Quishing (фишинг через QR-код)"
                        if has_quishing_context
                        else "Страница состоит только из картинки без текста (Image-Only Lure)"
                    ),
                    description=(
                        "Злоумышленники используют QR-коды (Quishing) в контексте входа/верификации или рендерят "
                        "всю приманку одной картинкой с минимальным текстом для обхода текстовых сканеров."
                    ),
                    evidence=(
                        qr_match.group(0)[:140]
                        if (has_quishing_context and qr_match)
                        else f"Графических элементов: {len(images)}, текст отсутствует (0 симв.)"
                    ),
                )
            )

    # 9. Проверка встроенных скриптов внутри <svg>
    for svg in doc.find_all("svg"):
        svg_script = svg.find(["script", "foreignobject"])
        svg_onload = svg.get("onload") or svg.get("onerror")
        if svg_script or svg_onload:
            res.findings.append(
                Finding(
                    id="DOM_SVG_EMBEDDED_SCRIPT",
                    category="exploit_js",
                    severity="high",
                    score_impact=55,
                    title="Векторная графика <svg> со встроенным исполняемым скриптом",
                    description="Внутри SVG-изображения обнаружен тег <script>, <foreignObject> или обработчик событий (SVG XSS / Phishing).",
                    evidence=svg.to_html_snippet()[:200],
                )
            )
            break

    # 10. Блокировка контекстного меню и инструментов разработчика (Anti-Inspection)
    if not is_trusted_domain and re.search(
        r"""oncontextmenu\s*=\s*['"]\s*return\s+false|event\.keyCode\s*===\s*123|ctrlKey\s*&&\s*.*shiftKey\s*&&\s*.*['"]I['"]""",
        normalized_full_source,
        re.IGNORECASE,
    ):
        res.findings.append(
            Finding(
                id="DOM_ANTI_INSPECTION",
                category="phishing",
                severity="medium",
                score_impact=15,
                title="Принудительная блокировка инспекции страницы (ПКМ / DevTools)",
                description=(
                    "Страница блокирует правый клик мыши или горячие клавиши инструментов разработчика (F12 / Ctrl+Shift+I), "
                    "чтобы затруднить обнаружение фишинга."
                ),
                evidence="oncontextmenu='return false' / F12 keycode interceptor",
            )
        )

    return res
