from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from backend.analyzers.dom_analyzer import DomAnalysisResult
from backend.analyzers.js_analyzer import JsAnalysisResult
from backend.analyzers.url_analyzer import HIGH_RISK_TLDS, UrlAnalysisResult, get_registrable_domain
from backend.analyzers.web3_analyzer import Web3AnalysisResult
from backend.models import Finding, RecommendedAction, VerdictLevel
from backend.unpacker import UnpackResult

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Шумные SPA-сигналы, которые могут встречаться на легитимных старых сайтах (≥ 1 года с валидным SSL)
_ESTABLISHED_DOMAIN_NOISY_IDS = {
    "UNPACK_HIDDEN_PAYLOAD",
    "JS_OBFUSCATION_PACKER",
    "JS_OBFUSCATION_HEX_ARRAY",
    "JS_DYNAMIC_EXEC_DECODE",
    "JS_DYNAMIC_WORKER_OR_IMPORT",
    "JS_CLIPBOARD_READ",
    "DOM_PASSWORD_ON_UNTRUSTED",
    "JS_FULLSCREEN_SPOOFING",
    "JS_SERVICE_WORKER_REGISTER",
    "URL_MULTI_HOP_REDIRECT",
    "DOM_ANTI_INSPECTION",
}

# Признаки реально опасного/активного содержимого внутри распакованного фрагмента
# (чтобы обычный JSON/JWT/CSS из atob() не вызывал UNPACK_HIDDEN_PAYLOAD +35)
_SUSPICIOUS_UNPACKED_PAYLOAD_RE = re.compile(
    r"""(?:<\s*(?:script|iframe|form|input|object|embed|meta\s+http-equiv)\b|<\s*svg[^>]*\bon[a-z]+\s*=|\b(?:eval|Function|alert)\s*\(|document\.write|location\.(?:href|replace|assign)\s*=|window\.open\s*\(|\bfetch\s*\(|XMLHttpRequest|sendBeacon|api\.telegram\.org|discord(?:app)?\.com/api/webhooks|powershell|mshta|setApprovalForAll|eth_sign)""",
    re.IGNORECASE,
)

# Индикаторы, которые НЕ подлежат мягкому потолку (soft-cap) даже на зрелом домене
_MATURE_SOFT_CAP_BLOCKERS = frozenset(
    {
        "URL_PUNYCODE_HOMOGRAPH",
        "URL_BRAND_TYPOSQUATTING",
        "URL_OPEN_REDIRECT",
        "URL_OAUTH_ILLICIT_CONSENT",
        "URL_OAUTH_HIGH_PRIVILEGE_UNVERIFIED",
        "URL_OAUTH_UNTRUSTED_REDIRECT_URI",
        "DOM_DEVICE_CODE_PHISHING_LURE",
        "DOM_SVG_EMBEDDED_SCRIPT",
        "DOM_DISGUISED_PASSWORD_INPUT",
        "JS_DYNAMIC_PASSWORD_INPUT",
        "DOM_CROSS_ORIGIN_PASSWORD",
        "DOM_JS_CREDENTIAL_EXFIL",
        "DOM_SUSPICIOUS_FORM_ACTION",
        "DOM_CLICKFIX_USER_INSTRUCTION",
        "DOM_TITLE_BRAND_MISMATCH",
        "DOM_FAVICON_BRAND_SPOOF_LOGIN",
        "DOM_FAVICON_BRAND_MISMATCH",
        "DOM_QUISHING_MALICIOUS_QR_URL",
        "DOM_QUISHING_SUSPICIOUS_QR_URL",
        "NET_SUSPICIOUS_MULTI_SAN_CERT",
    }
)

# Высокоуверенные индикаторы подтверждённой атаки (фиды угроз, эксфильтрация, AiTM, ClickFix, Drainer, BitB, SSRF)
HIGH_CONFIDENCE_FINDING_IDS = frozenset(
    {
        "REP_OPENPHISH_MATCH",
        "REP_URLHAUS_MALWARE",
        "REP_THREATFOX_IOC",
        "REP_SCAMSNIFFER_WEB3",
        "REP_METAMASK_WEB3_PHISHING",
        "REP_GOOGLE_SAFE_BROWSING",
        "REP_VIRUSTOTAL_MALICIOUS",
        "REP_URLSCAN_MALICIOUS",
        "NET_SSRF_REDIRECT_BLOCKED",
        "HEADLESS_SSRF_SUBREQUEST_BLOCKED",
        "NET_DIRECT_MALWARE_DOWNLOAD",
        "DOM_EXFIL_TELEGRAM_BOT",
        "DOM_EXFIL_DISCORD_WEBHOOK",
        "DOM_EXFIL_SLACK_WEBHOOK",
        "DOM_EXFIL_THIRD_PARTY_WEBHOOK",
        "DOM_SEED_PHRASE_HARVEST",
        "DOM_BITB_FAKE_WINDOW",
        "DOM_AITM_BRAND_CANONICAL_MISMATCH",
        "DOM_FAVICON_BRAND_SPOOF_LOGIN",
        "DOM_QUISHING_MALICIOUS_QR_URL",
        "DOM_DEVICE_CODE_PHISHING_LURE",
        "DOM_HOMOGLYPH_BRAND_SPOOF",
        "DOM_CLICKFIX_TEXT_LURE",
        "JS_CLICKFIX_PASTEJACKING",
        "JS_DRIVE_BY_DOWNLOAD",
        "JS_HTML_SMUGGLING",
        "WEB3_DRAINER_APPROVAL",
        "WEB3_PERMIT_BLIND_SIGN",
        "HEADLESS_CLIPBOARD_HIJACK",
        "HEADLESS_RUNTIME_EXFIL",
        "HEADLESS_WEB3_DRAINER_CALL",
        "COMPOUND_CREDENTIAL_PHISHING",
        "COMPOUND_WEB3_DRAINER",
        "URL_OAUTH_ILLICIT_CONSENT",
        "URL_DANGEROUS_SCHEME",
        "URL_USERINFO_SPOOF",
        "USER_BLOCKLIST_MATCH",
    }
)

_VERDICT_PREFIXES: dict[VerdictLevel, str] = {
    "CRITICAL": "Критическая угроза! Переход крайне опасен",
    "DANGEROUS": "Опасно! Высокий риск фишинга или вредоносного кода",
    "SUSPICIOUS": "Подозрительная страница: требуется осторожность",
    "UNVERIFIED": "Неподтвержденный источник",
    "UNKNOWN": "Проверка не завершена",
    "SAFE": "Низкий уровень риска (признаков подделки не выявлено)",
}


_PHISHING_SAN_AFFIX_RE = re.compile(
    r"(?:^(?:login|signin|verify|auth|account|update|confirm|recover|unlock|webscr)-"
    r"|-(?:login|signin|verify|auth|secure|confirm|account|recovery|wallet)$)",
    re.IGNORECASE,
)


def _find_suspicious_san_neighbors(
    ssl_san_domains: Optional[list[str]],
    page_reg_domain: str,
) -> list[str]:
    """
    Находит сторонние соседние домены в SAN сертификата (san_reg != page_reg_domain),
    относящиеся к HIGH_RISK_TLDS или содержащие фишинговые аффиксы (login-, verify-, -auth, -secure).
    Дедуплицирует по eTLD+1, чтобы поддомены одного сайта не раздували счётчик.
    """
    if not ssl_san_domains:
        return []
    clean_page_reg = (page_reg_domain or "").strip().lower().rstrip(".")
    suspicious: list[str] = []
    seen_regs: set[str] = set()
    for raw_san in ssl_san_domains:
        dom = (raw_san or "").strip().lower().lstrip("*.").rstrip(".")
        if not dom or "." not in dom:
            continue
        san_reg = get_registrable_domain(dom)
        if not san_reg or san_reg == clean_page_reg or san_reg in seen_regs:
            continue
        has_high_risk_tld = any(dom.endswith(tld) for tld in HIGH_RISK_TLDS)
        non_tld_labels = dom.split(".")[:-1]
        has_phish_affix = any(_PHISHING_SAN_AFFIX_RE.search(lbl) for lbl in non_tld_labels if lbl)
        if has_high_risk_tld or has_phish_affix:
            seen_regs.add(san_reg)
            suspicious.append(dom)
    return suspicious


@dataclass(frozen=True)
class _RiskContext:
    has_password_or_seed: bool
    has_first_step_login: bool
    is_young_domain: bool
    is_fresh_tls_cert: bool
    is_fresh_dv_rdap_blind: bool
    has_suspicious_san_cluster: bool
    has_hard_attack_signal: bool
    is_reputable_mature_base: bool
    downgraded_combosquat: bool
    has_brand_spoof: bool
    is_established_domain: bool


def compute_recommended_action(
    verdict: VerdictLevel,
    risk_score: int,
    findings: list[Finding],
) -> RecommendedAction:
    """
    Определяет многоуровневую реакцию расширения:
    - hard_block: CRITICAL (>= 80) или DANGEROUS с высокоуверенным индикатором атаки/фида;
    - soft_warn: DANGEROUS (50–79), набранный только суммой эвристик (без жёсткого DNR-блока);
    - runtime_guard: SUSPICIOUS (20–49) — сайт открывается свободно, защита срабатывает только при опасном действии;
    - allow: SAFE / UNKNOWN / UNVERIFIED.
    """
    if verdict == "CRITICAL" or risk_score >= 80:
        return "hard_block"
    if verdict == "DANGEROUS":
        if any(f.id in HIGH_CONFIDENCE_FINDING_IDS for f in findings):
            return "hard_block"
        return "soft_warn"
    if verdict == "SUSPICIOUS":
        return "runtime_guard"
    return "allow"


def _collect_base_findings(
    *,
    url_res: UrlAnalysisResult,
    dom_res: DomAnalysisResult,
    js_res: JsAnalysisResult,
    web3_res: Web3AnalysisResult,
    unpack_res: UnpackResult,
    ssl_valid: Optional[bool],
    ssl_error: Optional[str],
    ssrf_redirect_blocked: Optional[str],
    direct_malware_download: Optional[str],
    extra_findings: Optional[list[Finding]],
) -> list[Finding]:
    all_findings: list[Finding] = [
        *url_res.findings,
        *dom_res.findings,
        *js_res.findings,
        *web3_res.findings,
        *(extra_findings or []),
    ]

    if ssrf_redirect_blocked:
        all_findings.append(
            Finding(
                id="NET_SSRF_REDIRECT_BLOCKED",
                category="network",
                severity="critical",
                score_impact=85,
                title="Атака SSRF через HTTP-редирект во внутреннюю сеть (заблокировано)",
                description=(
                    "Проверяемый сервер вернул HTTP 3xx перенаправление на внутренний, локальный "
                    "или облачный метадата-адрес. Переход принудительно заблокирован защитой сканера."
                ),
                evidence=f"Location: {ssrf_redirect_blocked}",
            )
        )

    if direct_malware_download:
        all_findings.append(
            Finding(
                id="NET_DIRECT_MALWARE_DOWNLOAD",
                category="exploit_js",
                severity="critical",
                score_impact=85,
                title="Прямая выдача исполняемого файла (Direct Malware Download)",
                description=(
                    "Ссылка напрямую инициирует загрузку исполняемого или установочного бинарного файла "
                    "(.exe, .msi, .dmg, .apk, .scr и др.). Загрузка тела прервана сканером до сохранения."
                ),
                evidence=direct_malware_download,
            )
        )

    if ssl_valid is False:
        all_findings.append(
            Finding(
                id="NET_INVALID_TLS_CERT",
                category="network",
                severity="medium",
                score_impact=22,
                title="Невалидный или самоподписанный TLS/SSL-сертификат",
                description=(
                    "HTTPS-соединение использует невалидный, просроченный или не соответствующий домену "
                    "сертификат. Фишинговые и временные серверы часто имеют ошибки проверки цепочки доверия TLS."
                ),
                evidence=ssl_error or "SSL Certificate Verification Failed",
            )
        )

    if unpack_res.unpacked_fragments and not url_res.is_trusted_domain:
        # Доказательный подход: сам факт вызова atob()/hex (например, JSON/JWT/CSS) не штрафуется без улик.
        has_suspicious_unpacked = any(
            _SUSPICIOUS_UNPACKED_PAYLOAD_RE.search(frag) for frag in unpack_res.unpacked_fragments
        )
        has_js_exec_or_obf = any(
            f.id in {"JS_DYNAMIC_EXEC_DECODE", "JS_OBFUSCATION_PACKER", "JS_HTML_SMUGGLING", "JS_CLICKFIX_PASTEJACKING"}
            for f in js_res.findings
        )
        has_dom_or_web3_target = (
            dom_res.stats.password_inputs > 0
            or dom_res.stats.seed_phrase_inputs > 0
            or dom_res.has_first_step_login_form
            or dom_res.has_aitm_indicator
            or web3_res.touches_wallet_provider
        )
        if has_suspicious_unpacked or has_js_exec_or_obf or has_dom_or_web3_target:
            techniques = ", ".join(sorted(set(unpack_res.techniques_detected)))
            all_findings.append(
                Finding(
                    id="UNPACK_HIDDEN_PAYLOAD",
                    category="exploit_js",
                    severity="high",
                    score_impact=35,
                    title=f"Распакован скрытый закодированный пейлоад ({len(unpack_res.unpacked_fragments)} шт.)",
                    description=(
                        f"Пре-декодер обнаружил и распаковал скрытый контент ({techniques}), "
                        "используемый для маскировки HTML-форм или вредоносных скриптов."
                    ),
                    evidence=unpack_res.unpacked_fragments[0][:180],
                )
            )

    return all_findings


def _apply_contextual_adjustments(
    all_findings: list[Finding],
    *,
    url_res: UrlAnalysisResult,
    dom_res: DomAnalysisResult,
    web3_res: Web3AnalysisResult,
    ssl_valid: Optional[bool],
    ssrf_redirect_blocked: Optional[str],
    direct_malware_download: Optional[str],
    domain_age_days: Optional[int],
    ssl_cert_age_hours: Optional[int],
    ssl_issuer: Optional[str] = None,
    ssl_is_dv: Optional[bool] = None,
    ssl_san_domains: Optional[list[str]] = None,
    page_reg_domain: str = "",
) -> _RiskContext:
    has_password_or_seed = dom_res.stats.password_inputs > 0 or dom_res.stats.seed_phrase_inputs > 0
    has_first_step_login = dom_res.has_first_step_login_form
    is_young_domain = domain_age_days is not None and domain_age_days <= 30
    is_mature_180d = domain_age_days is not None and domain_age_days >= 180
    is_fresh_tls_cert = ssl_cert_age_hours is not None and ssl_cert_age_hours <= 48

    has_favicon_brand_signal = any(
        f.id in {"DOM_FAVICON_BRAND_SPOOF_LOGIN", "DOM_FAVICON_BRAND_MISMATCH"} for f in all_findings
    )

    has_hard_attack_signal = (
        any(f.id in HIGH_CONFIDENCE_FINDING_IDS for f in all_findings)
        or has_favicon_brand_signal
        or has_password_or_seed
        or has_first_step_login
        or dom_res.has_suspicious_password_mechanic
        or dom_res.has_aitm_indicator
        or web3_res.touches_wallet_provider
        or bool(ssrf_redirect_blocked)
        or bool(direct_malware_download)
        or bool(dom_res.claimed_brand_in_title)
    )

    is_reputable_mature_base = (
        ((domain_age_days is not None and domain_age_days >= 365) or url_res.is_soft_reputable_domain)
        and ssl_valid is True
        and not url_res.has_suspicious_tld_or_host
    )

    # Контекстное смягчение комбосквоттинга на зрелом/репутационном чистом домене
    downgraded_combosquat = False
    if is_reputable_mature_base and not has_hard_attack_signal:
        has_typo_or_idn = any(f.id in {"URL_BRAND_TYPOSQUATTING", "URL_PUNYCODE_HOMOGRAPH"} for f in all_findings)
        if not has_typo_or_idn:
            for idx, finding in enumerate(all_findings):
                if finding.id == "URL_BRAND_COMBOSQUATTING":
                    all_findings[idx] = Finding(
                        id=finding.id,
                        category=finding.category,
                        severity="low",
                        score_impact=10,
                        title=finding.title,
                        description=(
                            f"{finding.description} Домен зрелый/репутационный с валидным TLS и без признаков "
                            "атаки на странице — риск снижен до информационного уровня."
                        ),
                        evidence=finding.evidence,
                    )
                    downgraded_combosquat = True

    # Дедупликация и подавление косвенного DOM_QUISHING_OR_IMAGE_LURE при декодированном QR-коде
    has_decoded_quishing_verdict = any(
        f.id in {"DOM_QUISHING_MALICIOUS_QR_URL", "DOM_QUISHING_SUSPICIOUS_QR_URL"} for f in all_findings
    )
    if has_decoded_quishing_verdict or dom_res.suppress_generic_quishing_lure:
        all_findings[:] = [f for f in all_findings if f.id != "DOM_QUISHING_OR_IMAGE_LURE"]

    # Контекстный Quishing на молодом (<= 90 дн.) или подозрительном домене
    if (
        dom_res.has_qr_code_mention
        and not url_res.is_trusted_domain
        and not dom_res.suppress_generic_quishing_lure
        and not has_decoded_quishing_verdict
        and not any(f.id == "DOM_QUISHING_OR_IMAGE_LURE" for f in all_findings)
        and ((domain_age_days is not None and domain_age_days <= 90) or url_res.has_suspicious_tld_or_host)
    ):
        all_findings.append(
            Finding(
                id="DOM_QUISHING_OR_IMAGE_LURE",
                category="phishing",
                severity="medium",
                score_impact=32,
                title="Подозрение на Quishing (QR-код на молодом или подозрительном домене)",
                description=(
                    "На молодом домене или подозрительном хостинге обнаружено упоминание QR-кода — "
                    "характерная техника Quishing для обхода почтовых и веб-фильтров."
                ),
                evidence=dom_res.qr_code_evidence or "QR code on young/suspicious host",
            )
        )

    has_brand_spoof = bool(
        (url_res.impersonated_brand and not downgraded_combosquat)
        or dom_res.claimed_brand_in_title
        or has_favicon_brand_signal
    )
    is_established_domain = is_reputable_mature_base and not has_brand_spoof and not dom_res.has_aitm_indicator

    # Правило 1: Свежий DV-сертификат при слепой зоне RDAP (domain_age_days is None, <= 72ч) -> medium (+18).
    # Автопродление Let's Encrypt/GTS на зрелых (>= 180 дн.), Tranco, OV/EV (ssl_is_dv is False) или
    # информационных сайтах без форм входа и имитации бренда даёт 0 баллов.
    has_phishing_page_lure = bool(has_password_or_seed or has_first_step_login or has_brand_spoof)
    is_fresh_dv_rdap_blind = False
    if (
        ssl_cert_age_hours is not None
        and ssl_is_dv is not False
        and not url_res.is_trusted_domain
        and not url_res.is_soft_reputable_domain
        and not is_established_domain
        and not is_mature_180d
        and has_phishing_page_lure
    ):
        dv_age_threshold = 72 if ssl_is_dv is True else 48
        if domain_age_days is None and ssl_cert_age_hours <= dv_age_threshold:
            is_fresh_dv_rdap_blind = True
            issuer_note = f", Issuer: {ssl_issuer}" if ssl_issuer else ""
            all_findings.append(
                Finding(
                    id="NET_FRESH_TLS_CERT",
                    category="network",
                    severity="medium",
                    score_impact=18,
                    title=f"Свежевыпущенный DV TLS-сертификат при скрытом возрасте домена ({ssl_cert_age_hours} ч)",
                    description=(
                        f"Домен использует только что выпущенный DV-сертификат ({ssl_cert_age_hours} ч назад) "
                        "в зоне без открытых данных RDAP на странице сбора учётных данных или имитации бренда."
                    ),
                    evidence=f"TLS DV age: {ssl_cert_age_hours}h, RDAP: None{issuer_note}",
                )
            )
        elif domain_age_days is not None and is_fresh_tls_cert:
            all_findings.append(
                Finding(
                    id="NET_FRESH_TLS_CERT",
                    category="network",
                    severity="low",
                    score_impact=10,
                    title=f"Свежевыпущенный TLS-сертификат (выдан {ssl_cert_age_hours} ч назад)",
                    description=(
                        "TLS-сертификат сайта был выпущен менее 48 часов назад. В сочетании с формой ввода пароля "
                        "или молодым доменом это характерный признак только что развернутого фишинга."
                    ),
                    evidence=f"TLS notBefore age: {ssl_cert_age_hours}h",
                )
            )

    # Правило 2: Фишинговый SAN-кластер соседей в DV-сертификате (NET_SUSPICIOUS_MULTI_SAN_CERT, medium +20)
    # Не срабатывает на конструкторах сайтов (Wix/Tilda/Bitrix24) с обычными .com/.ru соседями.
    has_credential_collection = bool(
        has_password_or_seed
        or has_first_step_login
        or dom_res.has_suspicious_password_mechanic
        or dom_res.has_aitm_indicator
        or web3_res.touches_wallet_provider
    )
    has_suspicious_san_cluster = False
    if (
        ssl_valid is True
        and ssl_is_dv is True
        and not url_res.is_trusted_domain
        and not url_res.is_soft_reputable_domain
        and not is_established_domain
        and has_credential_collection
    ):
        suspicious_neighbors = _find_suspicious_san_neighbors(ssl_san_domains, page_reg_domain)
        if len(suspicious_neighbors) >= 3:
            has_suspicious_san_cluster = True
            sample_str = ", ".join(suspicious_neighbors[:4])
            all_findings.append(
                Finding(
                    id="NET_SUSPICIOUS_MULTI_SAN_CERT",
                    category="network",
                    severity="medium",
                    score_impact=20,
                    title=f"Фишинговый кластер доменов в SAN TLS-сертификата ({len(suspicious_neighbors)} подозрительных)",
                    description=(
                        "DV-сертификат страницы разделяется сразу с несколькими сторонними доменами в зонах "
                        "повышенного риска (.xyz, .top, .icu и др.) или с фишинговыми префиксами/суффиксами — "
                        "характерный признак массовой фишинговой панели (cPanel / reverse-proxy кластера)."
                    ),
                    evidence=f"Suspicious SAN neighbors ({len(suspicious_neighbors)}): {sample_str}",
                )
            )

    return _RiskContext(
        has_password_or_seed=has_password_or_seed,
        has_first_step_login=has_first_step_login,
        is_young_domain=is_young_domain,
        is_fresh_tls_cert=is_fresh_tls_cert,
        is_fresh_dv_rdap_blind=is_fresh_dv_rdap_blind,
        has_suspicious_san_cluster=has_suspicious_san_cluster,
        has_hard_attack_signal=has_hard_attack_signal,
        is_reputable_mature_base=is_reputable_mature_base,
        downgraded_combosquat=downgraded_combosquat,
        has_brand_spoof=has_brand_spoof,
        is_established_domain=is_established_domain,
    )


def _apply_compound_synergies(
    all_findings: list[Finding],
    ctx: _RiskContext,
    *,
    url_res: UrlAnalysisResult,
    dom_res: DomAnalysisResult,
    js_res: JsAnalysisResult,
    web3_res: Web3AnalysisResult,
    unpack_res: UnpackResult,
    ssl_valid: Optional[bool],
    domain_age_days: Optional[int],
) -> None:
    # Комбинация 1: Форма ввода учетных данных (или 1-й шаг логина с признаком подделки/AiTM/свежим DV при RDAP=None)
    is_password_phish = ctx.has_password_or_seed and (
        ctx.has_brand_spoof
        or dom_res.has_suspicious_password_mechanic
        or dom_res.has_aitm_indicator
        or url_res.has_suspicious_tld_or_host
        or ssl_valid is False
        or ctx.is_young_domain
        or ctx.is_fresh_dv_rdap_blind
        or ctx.has_suspicious_san_cluster
        or (bool(unpack_res.unpacked_fragments) and not ctx.is_established_domain)
    )
    is_first_step_phish = ctx.has_first_step_login and (
        ctx.has_brand_spoof
        or dom_res.has_aitm_indicator
        or dom_res.has_suspicious_password_mechanic
        or ctx.is_fresh_dv_rdap_blind
        or ctx.has_suspicious_san_cluster
    )
    if not url_res.is_trusted_domain and (is_password_phish or is_first_step_phish):
        favicon_brand = ""
        for f in all_findings:
            if f.id in {"DOM_FAVICON_BRAND_SPOOF_LOGIN", "DOM_FAVICON_BRAND_MISMATCH"}:
                m_fav = re.match(r"Brand=([a-z0-9_-]+)", f.evidence or "", re.IGNORECASE)
                if m_fav:
                    favicon_brand = m_fav.group(1)
                    break
        brand_label = (
            url_res.impersonated_brand or dom_res.claimed_brand_in_title or favicon_brand or "целевого сервиса"
        ).upper()
        all_findings.append(
            Finding(
                id="COMPOUND_CREDENTIAL_PHISHING",
                category="compound",
                severity="critical",
                score_impact=40,
                title=f"Подтвержденная фишинговая атака (сбор учетных данных + признаки подделки {brand_label})",
                description=(
                    "Наличие формы входа (пароля / seed-фразы / 1-го шага авторизации) в сочетании с имитацией бренда, "
                    "признаками AiTM, маскировкой поля, отправкой на чужой хост или обфускацией указывает на фишинг."
                ),
                evidence=(
                    f"Полей пароля: {dom_res.stats.password_inputs}, Seed-полей: {dom_res.stats.seed_phrase_inputs}"
                    + (", 1-й шаг входа" if ctx.has_first_step_login else "")
                ),
            )
        )

    # Комбинация 1.5: Кросс-доменный редирект на молодой домен (<= 30 дн.) с формой входа
    if (
        url_res.has_cross_domain_redirect
        and ctx.is_young_domain
        and not url_res.is_trusted_domain
        and (ctx.has_password_or_seed or ctx.has_first_step_login)
    ):
        all_findings.append(
            Finding(
                id="COMPOUND_REDIRECT_TO_YOUNG_LOGIN",
                category="compound",
                severity="high",
                score_impact=30,
                title=f"Редирект со стороннего домена на молодой сайт ({domain_age_days} дн.) с формой входа",
                description=(
                    "Переход по ссылке перенаправил пользователя на другой свежезарегистрированный домен, "
                    "запрашивающий учетные данные — типичная схема обхода фильтров через сокращатели и прокладки."
                ),
                evidence=f"Cross-domain redirect -> domain age {domain_age_days}d + login form",
            )
        )

    # Комбинация 2: Обращение к Web3 кошельку + обфускация JS или подозрительный домен
    if web3_res.touches_wallet_provider and (
        js_res.has_obfuscation or ctx.has_brand_spoof or url_res.has_suspicious_tld_or_host or ctx.is_young_domain
    ):
        all_findings.append(
            Finding(
                id="COMPOUND_WEB3_DRAINER",
                category="compound",
                severity="critical",
                score_impact=25,
                title="Высокая вероятность криптодрейнера (Web3 API + обфускация/подозрительный хост)",
                description=(
                    "Страница обращается к криптокошельку и одновременно использует обфускацию скриптов "
                    "или подозрительный домен — характерный почерк Web3-дрейнеров."
                ),
                evidence="Wallet API + Obfuscation / Suspicious Host",
            )
        )


def _deduplicate_score_and_dampen(
    all_findings: list[Finding],
    ctx: _RiskContext,
) -> tuple[int, list[Finding]]:
    deduped_map: dict[str, Finding] = {}
    for f in all_findings:
        if f.id not in deduped_map or f.score_impact > deduped_map[f.id].score_impact:
            deduped_map[f.id] = f

    sorted_findings = sorted(
        deduped_map.values(),
        key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), -item.score_impact),
    )

    high_med_sum = sum(f.score_impact for f in sorted_findings if f.severity in {"critical", "high", "medium"})
    low_sum = min(25, sum(f.score_impact for f in sorted_findings if f.severity == "low"))
    total_score = min(100, high_med_sum + low_sum)

    # Динамическое доверие по возрасту/репутации домена (RDAP >= 365 дн. или Tranco Top-100k + валидный SSL)
    if ctx.is_established_domain and sorted_findings:
        only_noisy_or_downgraded = all(
            (f.id in _ESTABLISHED_DOMAIN_NOISY_IDS)
            or (f.id == "URL_BRAND_COMBOSQUATTING" and ctx.downgraded_combosquat)
            for f in sorted_findings
        )
        if only_noisy_or_downgraded:
            total_score = min(total_score, 15)
        elif not ctx.has_hard_attack_signal and not any(
            (f.id in HIGH_CONFIDENCE_FINDING_IDS or f.id in _MATURE_SOFT_CAP_BLOCKERS)
            for f in sorted_findings
        ):
            total_score = min(total_score, 35)

    return total_score, sorted_findings


def _resolve_verdict_and_summary(
    *,
    total_score: int,
    sorted_findings: list[Finding],
    is_trusted_domain: bool,
    fetch_error: Optional[str],
    html_was_inspected: bool,
) -> tuple[VerdictLevel, str]:
    if total_score >= 80:
        verdict: VerdictLevel = "CRITICAL"
    elif total_score >= 50:
        verdict = "DANGEROUS"
    elif total_score >= 20:
        verdict = "SUSPICIOUS"
    elif fetch_error and not is_trusted_domain:
        verdict = "UNKNOWN"
    elif not html_was_inspected and not is_trusted_domain:
        verdict = "UNKNOWN"
    else:
        verdict = "SAFE"

    if verdict == "UNKNOWN":
        summary = (
            f"Статус неизвестен (UNKNOWN): не удалось загрузить и проверить содержимое страницы "
            f"({fetch_error or 'нет HTML-ответа'}). Переход не рекомендуется."
        )
    elif not sorted_findings:
        if is_trusted_domain:
            summary = "Безопасно: верифицированный доверенный домен, признаков вредоносного кода или фишинга не обнаружено."
        else:
            summary = "Проверено (низкий риск): в загруженном HTML и скриптах признаков фишинга, эксплойтов и дрейнеров не выявлено."
    else:
        top_titles = [f.title for f in sorted_findings[:3]]
        summary = f"{_VERDICT_PREFIXES[verdict]}: {'; '.join(top_titles)}."

    return verdict, summary


def compute_contextual_risk(
    url_res: UrlAnalysisResult,
    dom_res: DomAnalysisResult,
    js_res: JsAnalysisResult,
    web3_res: Web3AnalysisResult,
    unpack_res: UnpackResult,
    ssl_valid: Optional[bool] = None,
    ssl_error: Optional[str] = None,
    ssrf_redirect_blocked: Optional[str] = None,
    direct_malware_download: Optional[str] = None,
    extra_findings: Optional[list[Finding]] = None,
    fetch_error: Optional[str] = None,
    html_was_inspected: bool = True,
    domain_age_days: Optional[int] = None,
    ssl_cert_age_hours: Optional[int] = None,
    is_user_allowlisted: bool = False,
    ssl_issuer: Optional[str] = None,
    ssl_is_dv: Optional[bool] = None,
    ssl_san_domains: Optional[list[str]] = None,
    page_reg_domain: str = "",
) -> tuple[int, VerdictLevel, str, list[Finding]]:
    """
    Контекстный движок оценки риска v3.1:
    прогоняет находки через 5 стадий (сбор → контекстные корректировки →
    комбинированные правила → дедупликация и soft-cap → итоговый вердикт).
    """
    all_findings = _collect_base_findings(
        url_res=url_res,
        dom_res=dom_res,
        js_res=js_res,
        web3_res=web3_res,
        unpack_res=unpack_res,
        ssl_valid=ssl_valid,
        ssl_error=ssl_error,
        ssrf_redirect_blocked=ssrf_redirect_blocked,
        direct_malware_download=direct_malware_download,
        extra_findings=extra_findings,
    )

    ctx = _apply_contextual_adjustments(
        all_findings,
        url_res=url_res,
        dom_res=dom_res,
        web3_res=web3_res,
        ssl_valid=ssl_valid,
        ssrf_redirect_blocked=ssrf_redirect_blocked,
        direct_malware_download=direct_malware_download,
        domain_age_days=domain_age_days,
        ssl_cert_age_hours=ssl_cert_age_hours,
        ssl_issuer=ssl_issuer,
        ssl_is_dv=ssl_is_dv,
        ssl_san_domains=ssl_san_domains,
        page_reg_domain=page_reg_domain,
    )

    _apply_compound_synergies(
        all_findings,
        ctx,
        url_res=url_res,
        dom_res=dom_res,
        js_res=js_res,
        web3_res=web3_res,
        unpack_res=unpack_res,
        ssl_valid=ssl_valid,
        domain_age_days=domain_age_days,
    )

    total_score, sorted_findings = _deduplicate_score_and_dampen(all_findings, ctx)

    # Пользовательский Allowlist обнуляет эвристические и репутационные баллы (REP_*),
    # но НИКОГДА не отменяет защиту от SSRF и опасных схем (javascript:, data:).
    if is_user_allowlisted:
        has_invariant_blocker = bool(ssrf_redirect_blocked) or any(
            f.id in {"NET_SSRF_REDIRECT_BLOCKED", "URL_DANGEROUS_SCHEME", "USER_BLOCKLIST_MATCH", "URL_OAUTH_ILLICIT_CONSENT"}
            for f in sorted_findings
        )
        if not has_invariant_blocker:
            return (
                0,
                "SAFE",
                "Безопасно: домен добавлен в пользовательский список доверия (Allowlist).",
                [],
            )

    verdict, summary = _resolve_verdict_and_summary(
        total_score=total_score,
        sorted_findings=sorted_findings,
        is_trusted_domain=url_res.is_trusted_domain,
        fetch_error=fetch_error,
        html_was_inspected=html_was_inspected,
    )
    return total_score, verdict, summary, sorted_findings
