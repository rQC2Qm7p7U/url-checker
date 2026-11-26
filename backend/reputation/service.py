from __future__ import annotations

import asyncio
import os
import urllib.parse
from dataclasses import dataclass, field
from typing import Optional

from backend.analyzers.url_analyzer import get_registrable_domain, is_trusted_hostname
from backend.intel_feeds import intel_feeds
from backend.models import CheckItem, Finding
from backend.reputation.providers import is_safe_for_external_reputation_lookup
from backend.secrets_store import api_secrets


@dataclass
class ReputationResult:
    findings: list[Finding] = field(default_factory=list)
    domain_age_days: Optional[int] = None
    checks: list[CheckItem] = field(default_factory=list)


def _pkg():
    import backend.reputation as rep_pkg
    return rep_pkg


def _evaluate_local_url_feeds(
    urls_to_check: list[str],
    feed_counts: dict[str, int],
    findings: list[Finding],
) -> tuple[CheckItem, CheckItem]:
    threat_hits = intel_feeds.check_threat_feeds_all(urls_to_check)
    op_match = threat_hits.get("openphish")
    uh_match = threat_hits.get("urlhaus")

    if op_match:
        findings.append(
            Finding(
                id="REP_OPENPHISH_MATCH",
                category="phishing",
                severity="critical",
                score_impact=90,
                title="Подтверждённый фишинг по базе OpenPhish",
                description="Ссылка найдена в актуальном фиде активных фишинговых кампаний OpenPhish.",
                evidence=f"OpenPhish match: {op_match[:200]}",
            )
        )
        openphish_check = CheckItem(
            id="openphish",
            label="OpenPhish",
            status="fail",
            group="reputation",
            detail="Ссылка найдена в базе активного фишинга OpenPhish",
        )
    elif feed_counts.get("openphish", 0) > 0:
        openphish_check = CheckItem(
            id="openphish",
            label="OpenPhish",
            status="pass",
            group="reputation",
            detail=f"Угроз нет (локальная база: {feed_counts.get('openphish', 0)} URL)",
        )
    else:
        openphish_check = CheckItem(
            id="openphish",
            label="OpenPhish",
            status="skipped",
            group="reputation",
            detail="Локальная база OpenPhish ещё не загружена",
        )

    if uh_match:
        findings.append(
            Finding(
                id="REP_URLHAUS_MALWARE",
                category="exploit_js",
                severity="critical",
                score_impact=90,
                title="Подтверждённый источник малвари по базе URLhaus (abuse.ch)",
                description="Ссылка числится в актуальном фиде активного распространения вредоносного ПО URLhaus.",
                evidence=f"URLhaus match: {uh_match[:200]}",
            )
        )
        urlhaus_check = CheckItem(
            id="urlhaus",
            label="URLhaus",
            status="fail",
            group="reputation",
            detail="Ссылка найдена в базе вредоносных URL URLhaus (abuse.ch)",
        )
    elif feed_counts.get("urlhaus", 0) > 0:
        urlhaus_check = CheckItem(
            id="urlhaus",
            label="URLhaus",
            status="pass",
            group="reputation",
            detail=f"Угроз нет (локальная база: {feed_counts.get('urlhaus', 0)} URL)",
        )
    else:
        has_uh_key = bool(api_secrets.get_key("urlhaus_auth_key"))
        urlhaus_check = CheckItem(
            id="urlhaus",
            label="URLhaus",
            status="skipped",
            group="reputation",
            detail=(
                "Локальная база URLhaus ещё не загружена"
                if has_uh_key
                else "База URLhaus не загружена (нужен бесплатный Auth-Key в настройках)"
            ),
        )

    return openphish_check, urlhaus_check


def _evaluate_threatfox_feed(
    urls_to_check: list[str],
    chain_hosts: list[str],
    feed_counts: dict[str, int],
    findings: list[Finding],
) -> CheckItem:
    tf_hit = intel_feeds.check_threatfox_ioc(urls_to_check, extra_hosts=chain_hosts)
    tf_count = feed_counts.get("threatfox", 0)
    if tf_hit:
        findings.append(
            Finding(
                id="REP_THREATFOX_IOC",
                category="exploit_js",
                severity="critical",
                score_impact=90,
                title="Подтверждённый индикатор компрометации в базе ThreatFox (abuse.ch)",
                description=(
                    "Адрес или домен найден среди высокодостоверных индикаторов малвари, стиллеров "
                    "и C2-серверов abuse.ch ThreatFox (confidence >= 75)."
                ),
                evidence=f"ThreatFox IOC match: {tf_hit[:200]}",
            )
        )
        return CheckItem(
            id="threatfox",
            label="ThreatFox",
            status="fail",
            group="reputation",
            detail="Совпадение с базой индикаторов малвари/C2 ThreatFox (abuse.ch)",
        )
    if tf_count > 0:
        return CheckItem(
            id="threatfox",
            label="ThreatFox",
            status="pass",
            group="reputation",
            detail=f"Угроз нет (локальная база: {tf_count} IOC)",
        )
    has_uh_key = bool(api_secrets.get_key("urlhaus_auth_key"))
    return CheckItem(
        id="threatfox",
        label="ThreatFox",
        status="skipped",
        group="reputation",
        detail=(
            "Локальная база ThreatFox ещё не загружена"
            if has_uh_key
            else "База ThreatFox не загружена (нужен бесплатный abuse.ch Auth-Key)"
        ),
    )


def _evaluate_scamsniffer_feed(
    hostname: str,
    reg_domain: str,
    chain_hosts: list[str],
    feed_counts: dict[str, int],
    findings: list[Finding],
) -> CheckItem:
    ss_hit = intel_feeds.check_scamsniffer_domain(hostname, reg_domain, extra_hosts=chain_hosts)
    ss_count = feed_counts.get("scamsniffer", 0)
    if ss_hit:
        findings.append(
            Finding(
                id="REP_SCAMSNIFFER_WEB3",
                category="web3_drainer",
                severity="critical",
                score_impact=90,
                title="Домен в чёрном списке Web3-дрейнеров ScamSniffer",
                description=(
                    f"Домен '{ss_hit}' числится в открытой базе ScamSniffer как подтверждённый "
                    "крипто-фишинг или Web3-дрейнер (EVM / Solana / TON)."
                ),
                evidence=f"ScamSniffer blacklist match: {ss_hit}",
            )
        )
        return CheckItem(
            id="scamsniffer",
            label="ScamSniffer Web3",
            status="fail",
            group="reputation",
            detail=f"Домен {ss_hit} в базе Web3-дрейнеров ScamSniffer",
        )
    if ss_count > 0:
        return CheckItem(
            id="scamsniffer",
            label="ScamSniffer Web3",
            status="pass",
            group="reputation",
            detail=f"Чисто (база ScamSniffer: {ss_count} доменов)",
        )
    return CheckItem(
        id="scamsniffer",
        label="ScamSniffer Web3",
        status="skipped",
        group="reputation",
        detail="Локальная база ScamSniffer ещё не загружена",
    )


def _evaluate_metamask_feed(
    hostname: str,
    reg_domain: str,
    chain_hosts: list[str],
    feed_counts: dict[str, int],
    findings: list[Finding],
) -> CheckItem:
    if chain_hosts:
        mm_hit = intel_feeds.check_web3_phishing_domain(hostname, reg_domain, extra_hosts=chain_hosts)
    else:
        mm_hit = intel_feeds.check_web3_phishing_domain(hostname, reg_domain)
    mm_count = feed_counts.get("metamask", 0)
    if mm_hit:
        findings.append(
            Finding(
                id="REP_METAMASK_WEB3_PHISHING",
                category="web3_drainer",
                severity="critical",
                score_impact=90,
                title="Домен в официальном чёрном списке Web3-фишинга MetaMask",
                description=(
                    f"Домен '{mm_hit}' числится в базе MetaMask eth-phishing-detect "
                    "как подтверждённый крипто-фишинг или Web3-дрейнер."
                ),
                evidence=f"MetaMask blacklist match: {mm_hit}",
            )
        )
        return CheckItem(
            id="metamask",
            label="MetaMask Web3",
            status="fail",
            group="reputation",
            detail=f"Домен {mm_hit} в чёрном списке крипто-фишинга MetaMask",
        )
    if mm_count > 0:
        return CheckItem(
            id="metamask",
            label="MetaMask Web3",
            status="pass",
            group="reputation",
            detail=f"Чисто (база MetaMask: {mm_count} доменов)",
        )
    return CheckItem(
        id="metamask",
        label="MetaMask Web3",
        status="skipped",
        group="reputation",
        detail="Локальная база MetaMask ещё не загружена",
    )


def _evaluate_urlscan(
    reg_domain: str,
    urlscan_val: object,
    urlscan_disabled: bool,
    findings: list[Finding],
) -> CheckItem:
    if urlscan_disabled:
        return CheckItem(id="urlscan", label="URLScan", status="skipped", group="reputation", detail="Отключено настройкой окружения")
    if urlscan_val is True:
        findings.append(
            Finding(
                id="REP_URLSCAN_MALICIOUS",
                category="phishing",
                severity="high",
                score_impact=65,
                title="Домен помечен как вредоносный в пассивной базе URLScan.io",
                description=(
                    f"По результатам недавних проверок URLScan.io домен '{reg_domain}' "
                    "получил вредоносный вердикт."
                ),
                evidence=f"URLScan passive domain match: {reg_domain}",
            )
        )
        return CheckItem(
            id="urlscan",
            label="URLScan",
            status="fail",
            group="reputation",
            detail=f"Домен {reg_domain} помечен как вредоносный в URLScan.io",
        )
    if urlscan_val is False:
        return CheckItem(
            id="urlscan",
            label="URLScan",
            status="pass",
            group="reputation",
            detail=f"Вредоносных вердиктов для {reg_domain} нет",
        )
    return CheckItem(
        id="urlscan",
        label="URLScan",
        status="skipped",
        group="reputation",
        detail="Лимит квоты или сервис URLScan.io не ответил",
    )


def _evaluate_virustotal(
    reg_domain: str,
    vt_val: object,
    vt_key: str,
    findings: list[Finding],
) -> CheckItem:
    if not vt_key:
        return CheckItem(id="virustotal", label="VirusTotal", status="skipped", group="reputation", detail="Не задан API-ключ VirusTotal в настройках")
    if isinstance(vt_val, tuple) and len(vt_val) == 2:
        mal_cnt, susp_cnt = vt_val
        if mal_cnt >= 3:
            findings.append(
                Finding(
                    id="REP_VIRUSTOTAL_MALICIOUS",
                    category="phishing",
                    severity="critical",
                    score_impact=85,
                    title=f"Вредоносный домен по данным VirusTotal ({mal_cnt} движков)",
                    description=(
                        f"Пассивная проверка VirusTotal v3 для '{reg_domain}' показала "
                        f"{mal_cnt} срабатываний (malicious) и {susp_cnt} подозрительных (suspicious)."
                    ),
                    evidence=f"VirusTotal domain={reg_domain}: malicious={mal_cnt}, suspicious={susp_cnt}",
                )
            )
            return CheckItem(
                id="virustotal",
                label="VirusTotal",
                status="fail",
                group="reputation",
                detail=f"Обнаружены угрозы: {mal_cnt} вредоносных, {susp_cnt} подозрительных",
            )
        if mal_cnt >= 1 or susp_cnt >= 3:
            findings.append(
                Finding(
                    id="REP_VIRUSTOTAL_SUSPICIOUS",
                    category="phishing",
                    severity="high",
                    score_impact=45,
                    title=f"Подозрительный домен по данным VirusTotal (mal={mal_cnt}, susp={susp_cnt})",
                    description=f"Несколько движков VirusTotal отметили домен '{reg_domain}' как подозрительный.",
                    evidence=f"VirusTotal domain={reg_domain}: malicious={mal_cnt}, suspicious={susp_cnt}",
                )
            )
            return CheckItem(
                id="virustotal",
                label="VirusTotal",
                status="warn",
                group="reputation",
                detail=f"Подозрительный: mal={mal_cnt}, susp={susp_cnt}",
            )
        return CheckItem(
            id="virustotal",
            label="VirusTotal",
            status="pass",
            group="reputation",
            detail=f"Чисто (0 угроз для {reg_domain})",
        )
    return CheckItem(
        id="virustotal",
        label="VirusTotal",
        status="skipped",
        group="reputation",
        detail="Лимит квоты или сервис VirusTotal не ответил",
    )


def _evaluate_gsb(gsb_val: object, gsb_key: str, findings: list[Finding]) -> CheckItem:
    if not gsb_key:
        return CheckItem(
            id="google_safe_browsing",
            label="Google Safe Browsing",
            status="skipped",
            group="reputation",
            detail="Не задан API-ключ Google Safe Browsing в настройках",
        )
    if isinstance(gsb_val, str) and gsb_val:
        findings.append(
            Finding(
                id="REP_GOOGLE_SAFE_BROWSING",
                category="phishing",
                severity="critical",
                score_impact=90,
                title=f"Вредоносный URL по базе Google Safe Browsing ({gsb_val})",
                description="Ссылка числится в активном реестре угроз Google Safe Browsing.",
                evidence=f"Google Safe Browsing match: {gsb_val}",
            )
        )
        return CheckItem(
            id="google_safe_browsing",
            label="Google Safe Browsing",
            status="fail",
            group="reputation",
            detail=f"Угроза в реестре Google: {gsb_val}",
        )
    if gsb_val == "":
        return CheckItem(
            id="google_safe_browsing",
            label="Google Safe Browsing",
            status="pass",
            group="reputation",
            detail="Угроз в базе Google Safe Browsing не найдено",
        )
    return CheckItem(
        id="google_safe_browsing",
        label="Google Safe Browsing",
        status="skipped",
        group="reputation",
        detail="Сервис Google Safe Browsing не ответил или таймаут",
    )


def _evaluate_domain_age(
    reg_domain: str,
    age_days: Optional[int],
    can_query_external: bool,
    enable_network_reputation: bool,
    findings: list[Finding],
) -> CheckItem:
    if age_days is None:
        detail = (
            "RDAP не вернул дату регистрации"
            if can_query_external
            else (
                "Онлайн-проверка репутации отключена в настройках"
                if not enable_network_reputation
                else "Адрес не подходит для RDAP-запроса"
            )
        )
        return CheckItem(id="domain_age", label="Возраст домена", status="skipped", group="network", detail=detail)

    if age_days <= 14:
        findings.append(
            Finding(
                id="REP_NEWLY_REGISTERED_DOMAIN",
                category="network",
                severity="high",
                score_impact=40,
                title=f"Свежезарегистрированный домен (возраст: {age_days} дн.)",
                description=(
                    f"Домен '{reg_domain}' зарегистрирован всего {age_days} дн. назад (по данным RDAP/WHOIS). "
                    "Подавляющее большинство фишинговых доменов живут менее 14 дней."
                ),
                evidence=f"Domain: {reg_domain}, Age: {age_days} days",
            )
        )
        return CheckItem(
            id="domain_age",
            label="Возраст домена",
            status="fail",
            group="network",
            detail=f"Свежий домен ({age_days} дн.) — высокий риск фишинга",
        )
    if age_days <= 30:
        findings.append(
            Finding(
                id="REP_YOUNG_DOMAIN",
                category="network",
                severity="medium",
                score_impact=25,
                title=f"Молодой домен (возраст: {age_days} дн.)",
                description=f"Домен '{reg_domain}' зарегистрирован менее месяца назад ({age_days} дн.).",
                evidence=f"Domain: {reg_domain}, Age: {age_days} days",
            )
        )
        return CheckItem(
            id="domain_age",
            label="Возраст домена",
            status="warn",
            group="network",
            detail=f"Молодой домен ({age_days} дн.)",
        )
    return CheckItem(
        id="domain_age",
        label="Возраст домена",
        status="pass",
        group="network",
        detail=f"Зрелый домен ({age_days} дн. по RDAP)",
    )


def _skipped_online_checks(detail: str) -> tuple[CheckItem, CheckItem, CheckItem]:
    return (
        CheckItem(id="google_safe_browsing", label="Google Safe Browsing", status="skipped", group="reputation", detail=detail),
        CheckItem(id="virustotal", label="VirusTotal", status="skipped", group="reputation", detail=detail),
        CheckItem(id="urlscan", label="URLScan", status="skipped", group="reputation", detail=detail),
    )


async def check_domain_reputation(
    final_url: str,
    enable_network_reputation: bool = False,
    simulated_domain_age_days: Optional[int] = None,
    target_url: Optional[str] = None,
    redirect_chain: Optional[list[str]] = None,
) -> ReputationResult:
    res = ReputationResult()
    intel_feeds.maybe_schedule_background_refresh()

    # Уровень 0 (0 мс, 100% локально): OpenPhish, URLhaus, ThreatFox, ScamSniffer, MetaMask по всей redirect_chain
    feed_counts = intel_feeds.get_loaded_counts()
    urls_to_check: list[str] = []
    seen_urls: set[str] = set()
    for raw_u in (target_url, *(redirect_chain or []), final_url):
        if raw_u and not raw_u.startswith("[BLOCKED SSRF]") and raw_u not in seen_urls:
            seen_urls.add(raw_u)
            urls_to_check.append(raw_u)

    chain_hosts: list[str] = []
    seen_hosts: set[str] = set()
    for u in urls_to_check:
        h_cand = (urllib.parse.urlsplit(u).hostname or "").strip().lower().rstrip(".")
        if h_cand and h_cand not in seen_hosts:
            seen_hosts.add(h_cand)
            chain_hosts.append(h_cand)

    openphish_check, urlhaus_check = _evaluate_local_url_feeds(urls_to_check, feed_counts, res.findings)

    hostname = (urllib.parse.urlsplit(final_url).hostname or "").strip().lower().rstrip(".")
    if not hostname:
        gsb_c, vt_c, us_c = _skipped_online_checks("Нет хоста для онлайн-проверки")
        if chain_hosts:
            threatfox_check = _evaluate_threatfox_feed(urls_to_check, chain_hosts, feed_counts, res.findings)
            scamsniffer_check = _evaluate_scamsniffer_feed("", "", chain_hosts, feed_counts, res.findings)
            metamask_check = _evaluate_metamask_feed("", "", chain_hosts, feed_counts, res.findings)
        else:
            threatfox_check = CheckItem(
                id="threatfox",
                label="ThreatFox",
                status="skipped",
                group="reputation",
                detail="Нет хоста для проверки",
            )
            scamsniffer_check = CheckItem(
                id="scamsniffer",
                label="ScamSniffer Web3",
                status="skipped",
                group="reputation",
                detail="Нет хоста для проверки",
            )
            metamask_check = CheckItem(
                id="metamask",
                label="MetaMask Web3",
                status="skipped",
                group="reputation",
                detail="Нет хоста для проверки",
            )
        res.checks.extend([
            gsb_c,
            vt_c,
            urlhaus_check,
            threatfox_check,
            openphish_check,
            scamsniffer_check,
            metamask_check,
            us_c,
            CheckItem(id="domain_age", label="Возраст домена", status="skipped", group="network", detail="Нет домена для проверки RDAP"),
        ])
        return res

    reg_domain = get_registrable_domain(hostname)
    threatfox_check = _evaluate_threatfox_feed(urls_to_check, chain_hosts, feed_counts, res.findings)
    scamsniffer_check = _evaluate_scamsniffer_feed(hostname, reg_domain, chain_hosts, feed_counts, res.findings)
    metamask_check = _evaluate_metamask_feed(hostname, reg_domain, chain_hosts, feed_counts, res.findings)

    if is_trusted_hostname(hostname):
        gsb_c, vt_c, us_c = _skipped_online_checks("Пропущено для известного официального сайта")
        res.checks.extend([
            gsb_c,
            vt_c,
            us_c,
            urlhaus_check,
            threatfox_check,
            openphish_check,
            scamsniffer_check,
            metamask_check,
            CheckItem(id="domain_age", label="Возраст домена", status="skipped", group="network", detail="Пропущено для известного официального сайта"),
        ])
        return res

    if hostname in {"127.0.0.1", "localhost"} and simulated_domain_age_days is None:
        gsb_c, vt_c, us_c = _skipped_online_checks("Локальный адрес — внешние API не вызываются")
        res.checks.extend([
            gsb_c,
            vt_c,
            us_c,
            urlhaus_check,
            threatfox_check,
            openphish_check,
            scamsniffer_check,
            metamask_check,
            CheckItem(id="domain_age", label="Возраст домена", status="skipped", group="network", detail="Локальный адрес — RDAP не запрашивается"),
        ])
        return res

    age_days = simulated_domain_age_days
    can_query_external = enable_network_reputation and is_safe_for_external_reputation_lookup(hostname) and bool(reg_domain)

    # Уровень 2: параллельные пассивные онлайн-проверки строго по домену
    if can_query_external:
        pkg = _pkg()
        vt_key = api_secrets.get_key("virustotal_api_key")
        urlscan_key = api_secrets.get_key("urlscan_api_key")
        gsb_key = api_secrets.get_key("google_safe_browsing_key")
        urlscan_disabled = os.environ.get("URL_CHECKER_DISABLE_URLSCAN") == "1"

        tasks: dict[str, asyncio.Task] = {}
        if age_days is None:
            tasks["rdap"] = asyncio.create_task(
                asyncio.wait_for(asyncio.to_thread(pkg._sync_query_rdap_domain_age, reg_domain), timeout=3.0)
            )
        if not urlscan_disabled:
            tasks["urlscan"] = asyncio.create_task(
                asyncio.wait_for(asyncio.to_thread(pkg._sync_check_urlscan_domain, reg_domain, urlscan_key), timeout=3.0)
            )
        if vt_key:
            tasks["vt"] = asyncio.create_task(
                asyncio.wait_for(asyncio.to_thread(pkg._sync_check_virustotal_domain, reg_domain, vt_key), timeout=3.0)
            )
        if gsb_key:
            tasks["gsb"] = asyncio.create_task(
                asyncio.wait_for(asyncio.to_thread(pkg._sync_check_google_safe_browsing, urls_to_check, gsb_key), timeout=3.0)
            )

        res_map: dict[str, object] = {}
        if tasks:
            keys = list(tasks.keys())
            results = await asyncio.gather(*tasks.values(), return_exceptions=True)
            res_map = dict(zip(keys, results))

        if isinstance(res_map.get("rdap"), int):
            age_days = res_map["rdap"]  # type: ignore[assignment]

        urlscan_check = _evaluate_urlscan(reg_domain, res_map.get("urlscan"), urlscan_disabled, res.findings)
        vt_check = _evaluate_virustotal(reg_domain, res_map.get("vt"), vt_key, res.findings)
        gsb_check = _evaluate_gsb(res_map.get("gsb"), gsb_key, res.findings)
    else:
        skip_reason = (
            "Онлайн-проверка репутации отключена в настройках"
            if not enable_network_reputation
            else "Внутренний или IP-адрес — внешние API не вызываются"
        )
        gsb_check, vt_check, urlscan_check = _skipped_online_checks(skip_reason)

    res.domain_age_days = age_days
    domain_age_check = _evaluate_domain_age(
        reg_domain,
        age_days,
        can_query_external,
        enable_network_reputation,
        res.findings,
    )

    res.checks.extend([
        gsb_check,
        vt_check,
        urlscan_check,
        urlhaus_check,
        threatfox_check,
        openphish_check,
        scamsniffer_check,
        metamask_check,
        domain_age_check,
    ])
    return res
