from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from backend.analyzers.oauth_analyzer import analyze_oauth_urls, is_official_oauth_host
from backend.common.domain_utils import (
    DDNS_AND_CLOUD_BUCKET_HOSTS,
    MULTI_PART_PUBLIC_SUFFIXES,
    USER_CONTENT_AND_TUNNEL_HOSTS,
    get_public_suffix,
    get_registrable_domain,
    get_sld_label,
)
from backend.models import Finding

_BRANDS_JSON_PATH = Path(__file__).resolve().parent.parent / "brands.json"


def _load_brands_config() -> tuple[dict[str, set[str]], set[str], dict[str, dict[str, str]]]:
    if _BRANDS_JSON_PATH.is_file():
        try:
            raw = json.loads(_BRANDS_JSON_PATH.read_text(encoding="utf-8"))
            brands_map = {
                k.lower(): {d.lower() for d in v}
                for k, v in raw.get("brands", {}).items()
            }
            exact_hosts = {h.lower().strip() for h in raw.get("exact_trusted_hosts", [])}
            raw_revoked = raw.get("revoked_domains", {})
            revoked_map: dict[str, dict[str, str]] = {}
            if isinstance(raw_revoked, dict):
                for dom, meta in raw_revoked.items():
                    clean_dom = str(dom or "").strip().lower().rstrip(".")
                    if clean_dom and isinstance(meta, dict):
                        revoked_map[clean_dom] = {str(k): str(v) for k, v in meta.items()}
            if brands_map and exact_hosts:
                return brands_map, exact_hosts, revoked_map
        except Exception:
            pass

    default_brands: dict[str, set[str]] = {
        "google": {"google.com", "google.ru", "google.co.uk", "youtube.com"},
        "paypal": {"paypal.com", "paypal.me", "paypal.co.uk"},
        "apple": {"apple.com", "icloud.com"},
        "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com"},
        "github": {"github.com"},
        "binance": {"binance.com", "bnbchain.org"},
        "metamask": {"metamask.io"},
        "uniswap": {"uniswap.org"},
        "telegram": {"telegram.org", "t.me"},
        "steam": {"steampowered.com", "steamcommunity.com"},
        "sber": {"sberbank.ru", "sber.ru", "sberbank.com"},
        "gosuslugi": {"gosuslugi.ru"},
        "yandex": {"yandex.ru", "ya.ru", "yandex.com"},
        "cloudflare": {"cloudflare.com"},
        "discord": {"discord.com", "discordapp.com"},
    }
    default_trusted: set[str] = {
        "google.com", "www.google.com", "accounts.google.com",
        "paypal.com", "www.paypal.com", "apple.com", "www.apple.com",
        "github.com", "www.github.com", "microsoft.com", "login.microsoftonline.com",
        "python.org", "www.python.org", "wikipedia.org", "en.wikipedia.org",
    }
    return default_brands, default_trusted, {}


BRAND_OFFICIAL_DOMAINS, EXACT_TRUSTED_HOSTS, REVOKED_INSTITUTION_DOMAINS = _load_brands_config()


def get_effective_brands_map() -> dict[str, set[str]]:
    """
    Возвращает объединённый словарь защищаемых брендов: встроенный brands.json + пользовательские custom_brands.
    Пользовательские правила никогда не затирают встроенные официальные домены (объединение множеств).
    """
    merged: dict[str, set[str]] = {k: set(v) for k, v in BRAND_OFFICIAL_DOMAINS.items()}
    try:
        from backend.user_rules import user_rules

        custom = user_rules.get_custom_brands()
    except Exception:
        custom = {}
    for brand_key, domains in custom.items():
        if brand_key in merged:
            merged[brand_key] |= set(domains)
        else:
            merged[brand_key] = set(domains)
    return merged


def _get_custom_brand_keys() -> set[str]:
    try:
        from backend.user_rules import user_rules

        return set(user_rules.get_custom_brands().keys())
    except Exception:
        return set()

HIGH_RISK_TLDS: set[str] = {
    ".zip", ".mov", ".top", ".xyz", ".click", ".tk", ".ml", ".ga",
    ".cf", ".gq", ".icu", ".buzz", ".monster", ".rest", ".fit", ".loan",
    ".work", ".support", ".cam", ".cfd", ".sbs", ".quest", ".beauty",
}

REDIRECT_PARAM_NAMES = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "continue",
    "return",
    "returnurl",
    "return_to",
    "url",
    "dest",
    "destination",
    "goto",
    "target",
    "out",
}

HOMOGLYPH_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "@": "a",
        # Кириллица -> Латиница
        "а": "a",
        "в": "b",
        "е": "e",
        "з": "3",
        "и": "u",
        "і": "i",
        "ї": "i",
        "й": "u",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "ѕ": "s",
        "ј": "j",
        "ӏ": "l",
        "ԁ": "d",
        "ԛ": "q",
        "ԝ": "w",
        # Греческий -> Латиница
        "α": "a",
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
    }
)


@dataclass
class UrlAnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    is_trusted_domain: bool = False
    is_soft_reputable_domain: bool = False
    is_intrinsic_idp_host: bool = False
    impersonated_brand: str = ""
    has_suspicious_tld_or_host: bool = False
    has_cross_domain_redirect: bool = False


def _is_ugc_or_ddns_host(hostname: str) -> bool:
    host = (hostname or "").lower().strip(".")
    if not host:
        return False
    return any(
        host == ugc_host or host.endswith("." + ugc_host)
        for ugc_host in (*USER_CONTENT_AND_TUNNEL_HOSTS, *DDNS_AND_CLOUD_BUCKET_HOSTS)
    )


is_ugc_or_ddns_host = _is_ugc_or_ddns_host


def _cert_san_proves_brand_ownership(
    page_reg_domain: str,
    official_set: set[str],
    tls_san_domains: list[str] | None,
) -> bool:
    """
    Криптографическая проверка родства доменов через CA-валидированный TLS-сертификат (SAN):
    если один и тот же валидный сертификат одновременно выдан и на текущий домен, и на официальный
    домен бренда (например, *.whatsapp.com + whatsappbusiness.com), оба домена принадлежат одному владельцу.
    Ограничение <= 25 уникальных eTLD+1 защищает от гипотетических мультиарендных CDN-сертификатов.
    """
    if not page_reg_domain or not official_set or not tls_san_domains:
        return False
    if _is_ugc_or_ddns_host(page_reg_domain):
        return False

    san_reg_domains: set[str] = set()
    for raw_san in tls_san_domains:
        h = (raw_san or "").strip().lower().lstrip("*.").rstrip(".")
        if not h or "." not in h or _is_ugc_or_ddns_host(h):
            continue
        reg = get_registrable_domain(h)
        if reg:
            san_reg_domains.add(reg)
            if len(san_reg_domains) > 25:
                return False

    return page_reg_domain in san_reg_domains and bool(san_reg_domains & official_set)


cert_san_proves_brand_ownership = _cert_san_proves_brand_ownership


def get_revoked_institution_info(hostname: str) -> dict[str, str] | None:
    """Возвращает метаданные, если домен принадлежит банку/организации с отозванной лицензией."""
    host = (hostname or "").lower().strip(".")
    if not host or not REVOKED_INSTITUTION_DOMAINS:
        return None
    if host in REVOKED_INSTITUTION_DOMAINS:
        return REVOKED_INSTITUTION_DOMAINS[host]
    reg = get_registrable_domain(host)
    if reg and reg in REVOKED_INSTITUTION_DOMAINS:
        return REVOKED_INSTITUTION_DOMAINS[reg]
    return None


def is_trusted_hostname(hostname: str) -> bool:
    host = (hostname or "").lower().strip(".")
    if not host:
        return False
    if get_revoked_institution_info(host) is not None:
        return False
    if _is_ugc_or_ddns_host(host):
        return False
    if host in EXACT_TRUSTED_HOSTS:
        return True
    from backend.intel_feeds import intel_feeds

    return intel_feeds.is_tranco_reputable_host(host, get_registrable_domain(host))


def is_soft_reputable_hostname(hostname: str) -> bool:
    host = (hostname or "").lower().strip(".")
    if not host or _is_ugc_or_ddns_host(host):
        return False
    if get_revoked_institution_info(host) is not None:
        return False
    if host in EXACT_TRUSTED_HOSTS:
        return True
    from backend.intel_feeds import intel_feeds

    return intel_feeds.is_tranco_soft_reputable_domain(host, get_registrable_domain(host))


def _levenshtein(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return _levenshtein(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


# Короткие или словарные бренды, которые часто встречаются как подстрока в обычных словах
# (например: purchase -> chase, otherwise -> wise, pineapple -> apple, upstream -> steam, ozone -> ozon).
# Для них комбосквоттинг проверяется по границам токенов или в паре с фишинговыми префиксами/суффиксами.
_AMBIGUOUS_SUBSTRING_BRANDS: frozenset[str] = frozenset(
    {
        "apple",
        "zoom",
        "slack",
        "wise",
        "sber",
        "chase",
        "ebay",
        "ozon",
        "steam",
        "lido",
        "stripe",
        "ledger",
        "kraken",
        "proton",
        "phantom",
        "nalog",
        "pochta",
        "tbank",
        "cdek",
        "hsbc",
        "adobe",
        "avito",
    }
)

_COMBOSQUAT_AFFIXES: tuple[str, ...] = (
    "login",
    "signin",
    "sign",
    "auth",
    "verify",
    "verif",
    "secure",
    "security",
    "support",
    "account",
    "acc",
    "update",
    "wallet",
    "claim",
    "pay",
    "bank",
    "online",
    "official",
    "portal",
    "client",
    "app",
    "web",
    "mail",
    "help",
    "center",
    "restore",
    "recover",
    "recovery",
    "bonus",
    "promo",
    "gift",
    "airdrop",
    "connect",
    "sync",
    "id",
    "24",
    "365",
    "my",
    "go",
    "lk",
)

_HOMOGLYPH_NON_ASCII_CHARS: frozenset[str] = frozenset(
    chr(cp) for cp in HOMOGLYPH_MAP if cp > 127
)


def _char_script(ch: str) -> str:
    if "a" <= ch <= "z" or "A" <= ch <= "Z":
        return "LATIN"
    if ch.isdigit() or ch in {"-", "_"}:
        return "COMMON"
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    return "OTHER"


def _detect_suspicious_idn_reason(decoded_labels: list[str]) -> str:
    """
    Отличает реальные IDN-гомоглиф атаки от честных одноалфавитных национальных доменов (например, .рф, bücher.de):
    - Смешение разных алфавитов внутри одного лейбла (mixed-script, например 'gооgle') -> атака;
    - Whole-script confusable: не-ASCII лейбл состоит целиком из символов-двойников латиницы
      (из HOMOGLYPH_MAP) при ASCII/латинском TLD (например, 'аррӏе.com') -> атака;
    - Одноалфавитный национальный домен (например, 'почта.рф' или 'bücher.de') -> безопасно.
    """
    if not decoded_labels:
        return ""

    tld_label = decoded_labels[-1].lower()
    tld_is_ascii_latin = all(ord(c) < 128 for c in tld_label)

    for lbl in decoded_labels:
        low = lbl.lower()
        scripts = {_char_script(ch) for ch in low if _char_script(ch) != "COMMON"}
        if len(scripts) > 1:
            return f"mixed-script label '{lbl}' ({', '.join(sorted(scripts))})"

        non_ascii_letters = [ch for ch in low if ord(ch) > 127 and ch.isalpha()]
        if non_ascii_letters and tld_is_ascii_latin:
            # Все не-ASCII буквы в лейбле являются визуальными двойниками латиницы (кириллица/греческий)
            if all(ch in _HOMOGLYPH_NON_ASCII_CHARS for ch in non_ascii_letters):
                return f"whole-script confusable label '{lbl}' with ASCII TLD '.{tld_label}'"

    return ""


def _matches_brand_combosquat(
    brand: str,
    full_host_clean: str,
    tokens: list[str],
    *,
    strict_token_match: bool = False,
) -> bool:
    """
    Проверяет комбосквоттинг бренда с защитой от подстрочных коллизий в обычных словах.
    - Уникальные длинные встроенные бренды (>= 6 симв., не словарные) ищутся как подстрока.
    - Короткие/словарные бренды и ВСЕ пользовательские custom_brands (strict_token_match=True)
      срабатывают только как отдельный токен ('mycorp-login') либо вплотную с фишинговым аффиксом ('mycorplogin').
    """
    if brand in tokens:
        return True
    if not strict_token_match and len(brand) >= 6 and brand not in _AMBIGUOUS_SUBSTRING_BRANDS:
        return brand in full_host_clean
    for tok in tokens:
        if brand not in tok or tok == brand:
            continue
        for affix in _COMBOSQUAT_AFFIXES:
            if tok == f"{brand}{affix}" or tok == f"{affix}{brand}":
                return True
            if tok.startswith(f"{brand}{affix}") or tok.endswith(f"{affix}{brand}"):
                return True
    return False


def _normalize_skeleton(label: str) -> str:
    s = label.lower().replace("rn", "m").replace("vv", "w")
    return s.translate(HOMOGLYPH_MAP)


def _check_userinfo_spoofing(urls: set[str], res: UrlAnalysisResult) -> None:
    for checked_url in urls:
        sp = urllib.parse.urlsplit(checked_url)
        if "@" in sp.netloc:
            user_part, _, real_host = sp.netloc.rpartition("@")
            res.findings.append(
                Finding(
                    id="URL_USERINFO_SPOOF",
                    category="url_spoofing",
                    severity="critical",
                    score_impact=50,
                    title="Маскировка домена через символ '@' (Userinfo Spoofing)",
                    description=(
                        f"Часть '{user_part}' перед символом '@' используется для обмана зрения, "
                        f"тогда как фактический переход происходит на хост '{real_host}'."
                    ),
                    evidence=sp.netloc[:200],
                )
            )
            return


def _detect_open_redirect(urls: set[str], hostname: str) -> Finding | None:
    page_reg_for_redir = get_registrable_domain(hostname)
    for checked_url in urls:
        sp = urllib.parse.urlsplit(checked_url)
        query_params = urllib.parse.parse_qs(sp.query)
        for k, values in query_params.items():
            if k.lower() not in REDIRECT_PARAM_NAMES:
                continue
            for val in values:
                if not val.startswith(("http://", "https://", "//", "javascript:", "data:")):
                    continue
                target_redir_host = (urllib.parse.urlsplit(val).hostname or "").lower()
                target_redir_reg = get_registrable_domain(target_redir_host)
                is_redir_ugc = any(
                    target_redir_host == uh or target_redir_host.endswith("." + uh)
                    for uh in USER_CONTENT_AND_TUNNEL_HOSTS
                )
                is_same_site_safe_redir = (
                    bool(target_redir_reg)
                    and target_redir_reg == page_reg_for_redir
                    and not is_redir_ugc
                )
                if target_redir_host and target_redir_host != hostname and not is_same_site_safe_redir:
                    return Finding(
                        id="URL_OPEN_REDIRECT",
                        category="url_spoofing",
                        severity="medium",
                        score_impact=22,
                        title=f"Скрытый редирект в параметре запроса ('{k}')",
                        description=(
                            f"URL содержит параметр перенаправления '{k}', ведущий на внешний хост '{target_redir_host}'. "
                            "Атакующие используют это для обхода почтовых фильтров через доверенные домены."
                        ),
                        evidence=f"{k}={val[:140]}",
                    )
    return None


def _check_idn_and_punycode(hostname: str, res: UrlAnalysisResult) -> str:
    labels = hostname.split(".")
    decoded_labels: list[str] = []
    has_punycode = False
    for lbl in labels:
        if lbl.startswith("xn--"):
            has_punycode = True
            try:
                decoded_labels.append(lbl.encode("ascii").decode("idna"))
            except Exception:
                decoded_labels.append(lbl)
        else:
            decoded_labels.append(lbl)

    decoded_hostname = ".".join(decoded_labels)
    idn_suspicious_reason = (
        _detect_suspicious_idn_reason(decoded_labels)
        if (has_punycode or any(ord(c) > 127 for c in hostname))
        else ""
    )
    if idn_suspicious_reason:
        res.has_suspicious_tld_or_host = True
        res.findings.append(
            Finding(
                id="URL_PUNYCODE_HOMOGRAPH",
                category="url_spoofing",
                severity="high",
                score_impact=35,
                title="IDN Homograph / Punycode-маскировка домена",
                description=(
                    "Домен использует смешение алфавитов или визуальные символы-двойники (Punycode) "
                    "для подмены букв известных сайтов (например, кириллическая 'а' вместо латинской 'a')."
                ),
                evidence=f"{hostname} -> {decoded_hostname} ({idn_suspicious_reason})",
            )
        )
    return decoded_hostname


def _check_ephemeral_and_ddns_hosts(hostname: str, res: UrlAnalysisResult) -> None:
    for ugc_host in USER_CONTENT_AND_TUNNEL_HOSTS:
        if hostname == ugc_host or hostname.endswith("." + ugc_host):
            res.has_suspicious_tld_or_host = True
            res.findings.append(
                Finding(
                    id="URL_EPHEMERAL_TUNNEL",
                    category="network",
                    severity="medium",
                    score_impact=20,
                    title=f"Размещение на публичном хостинге контента / туннеле ({ugc_host})",
                    description=(
                        f"Хост '{hostname}' расположен на платформе пользовательского контента или туннеле ({ugc_host}), "
                        "где любой пользователь может опубликовать произвольную страницу."
                    ),
                    evidence=hostname,
                )
            )
            return

    for ddns_host in DDNS_AND_CLOUD_BUCKET_HOSTS:
        if hostname == ddns_host or hostname.endswith("." + ddns_host):
            res.has_suspicious_tld_or_host = True
            res.findings.append(
                Finding(
                    id="URL_DDNS_OR_CLOUD_BUCKET",
                    category="network",
                    severity="low",
                    score_impact=12,
                    title=f"Динамический DNS / облачный бакет или IPFS-шлюз ({ddns_host})",
                    description=(
                        f"Хост '{hostname}' использует бесплатный DDNS, облачное хранилище или IPFS-шлюз ({ddns_host}). "
                        "Сам по себе ресурс может быть легитимным, но в сочетании с формой входа или Web3 это высокий риск."
                    ),
                    evidence=hostname,
                )
            )
            return


def _check_brand_impersonation(
    decoded_hostname: str,
    tls_san_domains: list[str] | None,
    res: UrlAnalysisResult,
) -> None:
    reg_domain = get_registrable_domain(decoded_hostname)
    sld = get_sld_label(decoded_hostname)
    suffix = get_public_suffix(decoded_hostname)
    host_without_suffix = (
        decoded_hostname[: -(len(suffix) + 1)]
        if suffix and decoded_hostname.endswith("." + suffix)
        else decoded_hostname
    )
    full_host_clean = host_without_suffix.replace(".", "-")
    tokens = [t for t in re.split(r"[-_.]", full_host_clean) if t]

    effective_brands = get_effective_brands_map()
    custom_brand_keys = _get_custom_brand_keys()

    for brand, official_set in effective_brands.items():
        if reg_domain in official_set:
            continue
        if _cert_san_proves_brand_ownership(reg_domain, official_set, tls_san_domains):
            continue

        is_custom_brand = brand in custom_brand_keys
        brand_tag = f"{brand} [пользовательский]" if is_custom_brand else brand

        if (
            len(brand) >= 4
            and _matches_brand_combosquat(
                brand,
                full_host_clean,
                tokens,
                strict_token_match=is_custom_brand,
            )
        ):
            res.impersonated_brand = brand
            res.findings.append(
                Finding(
                    id="URL_BRAND_COMBOSQUATTING",
                    category="url_spoofing",
                    severity="high",
                    score_impact=40,
                    title=f"Подозрение на комбосквоттинг бренда '{brand.upper()}'",
                    description=(
                        f"Домен '{decoded_hostname}' (регистрационный домен '{reg_domain}') использует имя бренда '{brand}', "
                        f"но не принадлежит официальным доменам ({', '.join(sorted(official_set)[:2])})."
                    ),
                    evidence=f"Host: {decoded_hostname} (eTLD+1: {reg_domain}, бренд: {brand_tag})",
                )
            )
            return

        for token in (sld, *tokens):
            if len(token) < 4:
                continue
            skeleton = _normalize_skeleton(token)
            dist = _levenshtein(token.lower(), brand)
            skel_dist = _levenshtein(skeleton, brand)
            if (token.lower() != brand and skeleton == brand) or (
                len(brand) >= 5 and (dist == 1 or skel_dist == 1)
            ):
                res.impersonated_brand = brand
                res.findings.append(
                    Finding(
                        id="URL_BRAND_TYPOSQUATTING",
                        category="url_spoofing",
                        severity="high",
                        score_impact=42,
                        title=f"Тайпсквоттинг / омоглиф-подмена бренда '{brand.upper()}'",
                        description=(
                            f"Сегмент домена '{token}' визуально или структурно имитирует бренд '{brand}' "
                            f"(расстояние редактирования = {min(dist, skel_dist)})."
                        ),
                        evidence=f"{decoded_hostname} (сегмент '{token}' ~ '{brand_tag}')",
                    )
                )
                return


def _check_high_risk_tld_and_redirects(
    hostname: str,
    parsed_target: urllib.parse.SplitResult,
    redirect_chain: list[str],
    res: UrlAnalysisResult,
) -> None:
    for tld in HIGH_RISK_TLDS:
        if hostname.endswith(tld):
            res.has_suspicious_tld_or_host = True
            res.findings.append(
                Finding(
                    id="URL_HIGH_RISK_TLD",
                    category="url_spoofing",
                    severity="medium",
                    score_impact=18,
                    title=f"Доменная зона повышенного риска ({tld})",
                    description=(
                        f"Домен верхнего уровня '{tld}' часто используется в массовых фишинговых рассылках "
                        "или для маскировки архивов/исполняемых файлов (например, .zip / .top / .xyz)."
                    ),
                    evidence=hostname,
                )
            )
            break

    start_host = (parsed_target.hostname or "").lower()
    if start_host and hostname:
        start_reg = get_registrable_domain(start_host)
        final_reg = get_registrable_domain(hostname)
        if start_reg and final_reg and start_reg != final_reg:
            res.has_cross_domain_redirect = True

    if len(redirect_chain) >= 3:
        res.findings.append(
            Finding(
                id="URL_MULTI_HOP_REDIRECT",
                category="network",
                severity="low",
                score_impact=12,
                title=f"Многоступенчатая цепочка редиректов ({len(redirect_chain)} переходов)",
                description="Ссылка проходит через серию промежуточных перенаправлений перед открытием конечной страницы.",
                evidence=" -> ".join(u[:70] for u in redirect_chain[:4]),
            )
        )


def analyze_url(
    target_url: str,
    final_url: str,
    redirect_chain: list[str],
    tls_san_domains: list[str] | None = None,
) -> UrlAnalysisResult:
    res = UrlAnalysisResult()
    raw_stripped = target_url.strip()
    parsed_target = urllib.parse.urlsplit(raw_stripped)
    parsed_final = urllib.parse.urlsplit(final_url.strip())

    scheme = (parsed_target.scheme or "").lower()

    if scheme in {"javascript", "vbscript", "data"}:
        res.findings.append(
            Finding(
                id="URL_DANGEROUS_SCHEME",
                category="url_spoofing",
                severity="critical",
                score_impact=65,
                title=f"Исполняемая или встроенная URI-схема ({scheme}:)",
                description=(
                    "Ссылка не ведет на обычный веб-сервер, а содержит встроенный исполняемый код "
                    "или закодированную HTML-страницу внутри самого URL (Data/JS URI Phishing)."
                ),
                evidence=raw_stripped[:220],
            )
        )
        return res

    if scheme in {"tel", "sms"}:
        return res

    if scheme == "mailto":
        addr_part = urllib.parse.unquote(parsed_target.path or "").split(",")[0].strip()
        if "@" not in addr_part:
            return res
        email_host = addr_part.rpartition("@")[2].strip().lower().rstrip(".")
        if not email_host:
            return res
        parsed_target = urllib.parse.urlsplit(f"https://{email_host}")
        parsed_final = parsed_target
        raw_stripped = f"https://{email_host}"
        final_url = raw_stripped

    checked_urls = {raw_stripped, final_url}
    _check_userinfo_spoofing(checked_urls, res)

    hostname = (parsed_final.hostname or parsed_target.hostname or "").lower()
    if not hostname:
        return res

    is_ip_host = False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_ip_host = True
    except ValueError:
        pass

    oauth_res = analyze_oauth_urls(
        raw_stripped,
        final_url,
        redirect_chain,
        exact_trusted_hosts=EXACT_TRUSTED_HOSTS,
        effective_brands=get_effective_brands_map(),
        revoked_domains=REVOKED_INSTITUTION_DOMAINS,
        high_risk_tlds=HIGH_RISK_TLDS,
        detect_idn_fn=_detect_suspicious_idn_reason,
        is_soft_reputable_fn=is_soft_reputable_hostname,
    )
    open_redirect_finding = (
        None if oauth_res.is_oauth_flow else _detect_open_redirect(checked_urls, hostname)
    )

    revoked_info = get_revoked_institution_info(hostname)
    if revoked_info is not None:
        res.has_suspicious_tld_or_host = True
        reason_txt = revoked_info.get("reason") or "Организация закрыта или лицензия отозвана"
        source_txt = revoked_info.get("source") or "registry"
        res.findings.append(
            Finding(
                id="URL_REVOKED_FINANCIAL_INSTITUTION",
                category="network",
                severity="medium",
                score_impact=30,
                title="Домен закрытой финансовой организации / отозванной лицензии",
                description=(
                    f"По данным официального реестра ({source_txt}), организация для домена '{hostname}' "
                    f"неактивна ({reason_txt}). Доверие к домену снято из-за риска перехвата (drop-catching)."
                ),
                evidence=f"Host: {hostname} | Source: {source_txt} | {reason_txt}",
            )
        )

    is_official_idp = (
        oauth_res.is_oauth_flow
        and is_official_oauth_host(hostname)
        and revoked_info is None
        and not _is_ugc_or_ddns_host(hostname)
    )
    res.is_intrinsic_idp_host = is_official_idp
    host_trusted_base = is_trusted_hostname(hostname) or is_official_idp
    has_oauth_threat = oauth_res.finding is not None

    res.is_trusted_domain = (
        host_trusted_base
        and (open_redirect_finding is None)
        and not has_oauth_threat
    )
    res.is_soft_reputable_domain = (
        (res.is_trusted_domain or is_soft_reputable_hostname(hostname))
        and (open_redirect_finding is None)
        and not has_oauth_threat
        and not is_ip_host
    )

    if is_ip_host and hostname not in {"127.0.0.1"}:
        res.has_suspicious_tld_or_host = True
        res.findings.append(
            Finding(
                id="URL_RAW_IP_HOST",
                category="url_spoofing",
                severity="medium",
                score_impact=25,
                title="Использование прямого IP-адреса вместо домена",
                description="Легитимные сервисы крайне редко просят вводить данные на страницах, открытых напрямую по IP-адресу.",
                evidence=final_url[:200],
            )
        )

    decoded_hostname = _check_idn_and_punycode(hostname, res)
    _check_ephemeral_and_ddns_hosts(hostname, res)

    if not res.is_trusted_domain and not host_trusted_base and not is_ip_host:
        _check_brand_impersonation(decoded_hostname, tls_san_domains, res)

    _check_high_risk_tld_and_redirects(hostname, parsed_target, redirect_chain, res)

    if oauth_res.finding is not None:
        res.findings.append(oauth_res.finding)

    if open_redirect_finding is not None:
        res.findings.append(open_redirect_finding)

    return res
