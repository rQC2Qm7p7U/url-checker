from __future__ import annotations

import datetime
import threading
import time
import urllib.parse
import uuid
from typing import Callable, Optional

from backend.analyzers.dom_analyzer import analyze_dom
from backend.analyzers.favicon_analyzer import (
    FaviconBrandMatch,
    FaviconCandidate,
    build_favicon_finding,
    extract_best_favicon_candidate,
    match_favicon_digest,
    resolve_candidate_digest,
    resolve_page_reg_domain,
)
from backend.analyzers.js_analyzer import analyze_js
from backend.analyzers.scorer import compute_contextual_risk, compute_recommended_action
from backend.analyzers.url_analyzer import analyze_url, get_effective_brands_map
from backend.analyzers.web3_analyzer import analyze_web3
from backend.demos import resolve_demo_html
from backend.fetcher import fetch_favicon_bytes, is_safe_demo_loopback, safe_fetch_page
from backend.headless import HeadlessInspectResult, inspect_with_headless_browser
from backend.html_dom import parse_html_document
from backend.metrics import metrics_registry
from backend.models import CheckItem, DomStats, Finding, NetworkInfo, ScanReport, ScanRequest
from backend.reputation import check_domain_reputation
from backend.scanner.checks import build_scan_checks
from backend.storage import ScanStorage, build_cache_key
from backend.unpacker import unpack_content
from backend.user_rules import user_rules

MAX_CONCURRENT_SCANS = 8
SCAN_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)

_STORAGE_LOCK = threading.Lock()
_DEFAULT_STORAGE: Optional[ScanStorage] = None


def get_default_storage() -> ScanStorage:
    """Возвращает общий экземпляр ScanStorage с ленивой инициализацией."""
    global _DEFAULT_STORAGE
    if _DEFAULT_STORAGE is None:
        with _STORAGE_LOCK:
            if _DEFAULT_STORAGE is None:
                _DEFAULT_STORAGE = ScanStorage()
    return _DEFAULT_STORAGE


def normalize_url(raw_url: str) -> str:
    u = raw_url.strip()
    if not u:
        return u
    low = u.lower()
    if low.startswith(("http://", "https://", "data:", "javascript:", "vbscript:", "mailto:", "tel:", "sms:")):
        return u
    return "https://" + u


def merge_headless_result(fetch_res, hl_res: HeadlessInspectResult, extra_findings: list[Finding]) -> None:
    """Объединяет DOM, динамически созданные скрипты и runtime-улики 2-го этапа Playwright."""
    if hl_res.findings:
        extra_findings.extend(hl_res.findings)

    if hl_res.rendered_html:
        fetch_res.html_text = (fetch_res.html_text + "\n" + hl_res.rendered_html).strip()
        rendered_doc = parse_html_document(hl_res.rendered_html)
        for sc in rendered_doc.find_all("script"):
            sc_txt = sc.get_text(" ", strip=True)
            if sc_txt and sc_txt not in fetch_res.inline_scripts:
                fetch_res.inline_scripts.append(sc_txt)
        for node in rendered_doc.find_all({"a", "body", "button", "div", "form", "img", "input", "svg"}):
            for attr_name, attr_val in node.attrs.items():
                val = attr_val.strip()
                if not val:
                    continue
                if attr_name.startswith("on"):
                    snippet = f"{attr_name}={val}"
                    if snippet not in fetch_res.inline_scripts:
                        fetch_res.inline_scripts.append(snippet)
                elif attr_name in {"href", "src", "action"} and val.lower().startswith("javascript:"):
                    if val not in fetch_res.inline_scripts:
                        fetch_res.inline_scripts.append(val)

    for dyn_sc in hl_res.dynamic_scripts:
        if dyn_sc and dyn_sc not in fetch_res.inline_scripts:
            fetch_res.inline_scripts.append(dyn_sc)


def run_content_analyzers(normalized_target: str, fetch_res, url_res):
    all_scripts = [*fetch_res.inline_scripts, *fetch_res.external_scripts_content]

    unpack_res = unpack_content(
        raw_url=normalized_target,
        html_text=fetch_res.html_text,
        scripts_text=all_scripts,
    )

    dom_res = analyze_dom(
        final_url=fetch_res.final_url,
        html_text=fetch_res.html_text,
        unpacked_fragments=unpack_res.unpacked_fragments,
        all_scripts_text=all_scripts,
        is_trusted_domain=url_res.is_trusted_domain,
        normalized_scripts=unpack_res.normalized_scripts,
        normalized_html=unpack_res.normalized_html,
    )
    dom_res.stats.external_scripts_total = len(fetch_res.external_script_urls)
    dom_res.stats.external_scripts_scanned = len(fetch_res.external_scripts_content)

    js_res = analyze_js(
        html_text=fetch_res.html_text,
        scripts_list=all_scripts,
        unpacked_fragments=unpack_res.unpacked_fragments,
        is_trusted_domain=url_res.is_trusted_domain,
        normalized_scripts=unpack_res.normalized_scripts,
        norm_techniques=unpack_res.techniques_detected,
    )

    web3_res = analyze_web3(
        html_text=fetch_res.html_text,
        scripts_list=all_scripts,
        unpacked_fragments=unpack_res.unpacked_fragments,
        is_trusted_domain=url_res.is_trusted_domain,
        final_host=urllib.parse.urlsplit(fetch_res.final_url).hostname or "",
        normalized_scripts=unpack_res.normalized_scripts,
    )
    return all_scripts, unpack_res, dom_res, js_res, web3_res


def _extract_url_host(raw_url: str) -> str:
    try:
        return (urllib.parse.urlsplit((raw_url or "").strip()).hostname or "").lower().strip(".")
    except Exception:
        return ""


def _build_user_blocklist_report(
    *,
    normalized_target: str,
    final_url: str,
    matched_host: str,
    started: float,
    fetch_res=None,
) -> ScanReport:
    finding = Finding(
        id="USER_BLOCKLIST_MATCH",
        category="url_spoofing",
        severity="critical",
        score_impact=100,
        title="Домен в пользовательском чёрном списке (Blocklist)",
        description=(
            f"Хост '{matched_host}' совпал с правилом вашего чёрного списка (Blocklist). "
            "Переход заблокирован без дальнейшей загрузки."
        ),
        evidence=f"Host: {matched_host}",
    )
    redirect_chain = list(fetch_res.redirect_chain) if fetch_res is not None else [normalized_target]
    checks = [
        CheckItem(
            id="user_blocklist",
            label="Пользовательский чёрный список",
            status="fail",
            group="reputation",
            detail=f"Заблокирован по правилу: {matched_host}",
        )
    ]
    duration_ms = int((time.perf_counter() - started) * 1000)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    return ScanReport(
        scan_id=str(uuid.uuid4()),
        target_url=normalized_target,
        final_url=final_url or normalized_target,
        timestamp=now_iso,
        cached=False,
        duration_ms=duration_ms,
        risk_score=100,
        verdict="CRITICAL",
        summary=f"Критическая угроза! Переход крайне опасен: {finding.title}.",
        recommended_action="hard_block",
        network=NetworkInfo(
            status_code=fetch_res.status_code if fetch_res is not None else None,
            content_type=fetch_res.content_type if fetch_res is not None else "",
            redirect_chain=redirect_chain,
            ip_address=fetch_res.ip_address if fetch_res is not None else None,
            is_trusted_domain=False,
            ssl_valid=fetch_res.ssl_valid if fetch_res is not None else None,
            ssl_error=fetch_res.ssl_error if fetch_res is not None else None,
            ssl_cert_age_hours=fetch_res.ssl_cert_age_hours if fetch_res is not None else None,
            domain_age_days=None,
            fetch_error=fetch_res.error if fetch_res is not None else None,
        ),
        findings=[finding],
        dom_stats=DomStats(),
        checks=checks,
    )


async def execute_scan(
    req: ScanRequest,
    hop_fetcher=None,
    *,
    storage: Optional[ScanStorage] = None,
    page_fetcher: Optional[Callable] = None,
    headless_inspector: Optional[Callable] = None,
    favicon_fetcher: Optional[Callable] = None,
) -> ScanReport:
    active_storage = storage or get_default_storage()
    fetch_fn = page_fetcher or safe_fetch_page
    headless_fn = headless_inspector or inspect_with_headless_browser

    started = time.perf_counter()
    normalized_target = normalize_url(req.url)
    rules_fp = user_rules.rules_fingerprint()
    cache_key = build_cache_key(
        normalized_target,
        req.rendered_html,
        scan_external_scripts=req.scan_external_scripts,
        enable_reputation=req.enable_reputation,
        enable_headless=req.enable_headless,
        rules_fingerprint=rules_fp,
    )

    if not req.force_rescan:
        cached = active_storage.get_cached_report(cache_key)
        if cached:
            cached.duration_ms = int((time.perf_counter() - started) * 1000)
            metrics_registry.record_scan(cached)
            return cached

    # Проверка 1 (до safe_fetch_page, zero network leak): пользовательский Blocklist на целевом хосте
    target_host = _extract_url_host(normalized_target)
    if target_host and user_rules.is_blocklisted(target_host):
        report = _build_user_blocklist_report(
            normalized_target=normalized_target,
            final_url=normalized_target,
            matched_host=target_host,
            started=started,
        )
        active_storage.save_report(cache_key, report)
        metrics_registry.record_scan(report)
        return report

    fetch_res = await fetch_fn(
        target_url=normalized_target,
        rendered_html=req.rendered_html,
        scan_external_scripts=req.scan_external_scripts,
        internal_demo_resolver=resolve_demo_html,
        hop_fetcher=hop_fetcher,
        skip_network_fetch=req.skip_network_fetch,
    )

    # Проверка 2 (после safe_fetch_page, до Playwright и анализаторов):
    # пользовательский Blocklist для final_url и каждого хопа в redirect_chain
    for hop_url in (*fetch_res.redirect_chain, fetch_res.final_url):
        hop_host = _extract_url_host(hop_url)
        if hop_host and user_rules.is_blocklisted(hop_host):
            report = _build_user_blocklist_report(
                normalized_target=normalized_target,
                final_url=fetch_res.final_url or hop_url,
                matched_host=hop_host,
                started=started,
                fetch_res=fetch_res,
            )
            active_storage.save_report(cache_key, report)
            metrics_registry.record_scan(report)
            return report

    final_host = _extract_url_host(fetch_res.final_url)
    if final_host:
        is_user_allowlisted = user_rules.is_allowlisted(final_host) and (
            not target_host or user_rules.is_allowlisted(target_host)
        )
    else:
        is_user_allowlisted = bool(target_host and user_rules.is_allowlisted(target_host))

    extra_findings: list[Finding] = []
    headless_already_ran = False
    headless_executed = False
    headless_findings: list[Finding] = []
    explicit_headless_html = ""

    # Опциональный 2-й этап: запуск Headless-песочницы (Playwright), если явно запрошен enable_headless
    if req.enable_headless and not fetch_res.error:
        headless_res = await headless_fn(fetch_res.final_url)
        headless_already_ran = True
        if headless_res.executed:
            headless_executed = True
            explicit_headless_html = headless_res.rendered_html or ""
            headless_findings.extend(headless_res.findings)
            merge_headless_result(fetch_res, headless_res, extra_findings)

    # Проверка автообновляемых баз угроз (OpenPhish / URLhaus), возраста домена (RDAP) и GSB
    rep_res = await check_domain_reputation(
        final_url=fetch_res.final_url,
        enable_network_reputation=req.enable_reputation,
        simulated_domain_age_days=req.simulated_domain_age_days,
        target_url=normalized_target,
    )
    extra_findings.extend(rep_res.findings)

    tls_san_domains = fetch_res.ssl_cert_san_domains if fetch_res.ssl_valid is True else None
    url_res = analyze_url(
        target_url=normalized_target,
        final_url=fetch_res.final_url,
        redirect_chain=fetch_res.redirect_chain,
        tls_san_domains=tls_san_domains,
    )
    if is_user_allowlisted:
        url_res.is_trusted_domain = True

    all_scripts, unpack_res, dom_res, js_res, web3_res = run_content_analyzers(
        normalized_target,
        fetch_res,
        url_res,
    )

    async def _default_favicon_fetcher(fav_url: str) -> Optional[bytes]:
        return await fetch_favicon_bytes(fav_url, hop_fn=hop_fetcher)

    eff_favicon_fetcher = favicon_fetcher or _default_favicon_fetcher
    is_demo_loopback = is_safe_demo_loopback(urllib.parse.urlsplit(fetch_res.final_url))
    has_custom_page_mock_only = (
        page_fetcher is not None
        and page_fetcher is not safe_fetch_page
        and hop_fetcher is None
        and favicon_fetcher is None
    )
    allow_favicon_network_fetch = bool(
        not req.skip_network_fetch
        and not (req.rendered_html and not req.scan_external_scripts)
        and not has_custom_page_mock_only
        and (not is_demo_loopback or hop_fetcher is not None or favicon_fetcher is not None)
    )
    has_html_for_favicon = bool(
        not fetch_res.error
        and not fetch_res.direct_malware_download
        and not fetch_res.ssrf_redirect_blocked
        and (fetch_res.html_text.strip() or unpack_res.unpacked_fragments)
    )

    active_fav_cand: Optional[FaviconCandidate] = None
    favicon_match: Optional[FaviconBrandMatch] = None
    favicon_finding: Optional[Finding] = None
    page_reg_domain = resolve_page_reg_domain(fetch_res.final_url)
    effective_brands = get_effective_brands_map() if not url_res.is_trusted_domain else None

    if not url_res.is_trusted_domain and not is_user_allowlisted and has_html_for_favicon:
        combined_stage1_html = (
            fetch_res.html_text + "\n" + "\n".join(unpack_res.unpacked_fragments)
            if unpack_res.unpacked_fragments
            else fetch_res.html_text
        )
        if explicit_headless_html:
            hl_cand = extract_best_favicon_candidate(explicit_headless_html, fetch_res.final_url)
            active_fav_cand = (
                hl_cand
                if (hl_cand is not None and not hl_cand.is_default_fallback)
                else extract_best_favicon_candidate(combined_stage1_html, fetch_res.final_url)
            )
        else:
            active_fav_cand = extract_best_favicon_candidate(combined_stage1_html, fetch_res.final_url)

        fav_digest = await resolve_candidate_digest(
            active_fav_cand,
            allow_network_fetch=allow_favicon_network_fetch,
            favicon_fetcher=eff_favicon_fetcher,
        )
        favicon_match = match_favicon_digest(
            fav_digest,
            page_reg_domain=page_reg_domain,
            is_trusted_domain=url_res.is_trusted_domain,
            is_user_allowlisted=is_user_allowlisted,
            tls_san_domains=tls_san_domains,
            effective_brands=effective_brands,
            source_url_or_data=active_fav_cand.url_or_data if active_fav_cand else "",
        )
        if favicon_match is not None:
            favicon_finding = build_favicon_finding(
                favicon_match,
                final_url=fetch_res.final_url,
                dom_findings=dom_res.findings,
                password_inputs=dom_res.stats.password_inputs,
                seed_phrase_inputs=dom_res.stats.seed_phrase_inputs,
                has_first_step_login_form=dom_res.has_first_step_login_form,
                touches_wallet_provider=web3_res.touches_wallet_provider,
                candidate=active_fav_cand,
            )

    # Автоматическая эскалация на 2-й этап (Headless Playwright), если страница выглядит как пустой SPA-загрузчик,
    # содержит обфускацию ИЛИ обнаружено несоответствие фавиконки бренда без видимой статической формы входа:
    # после рендеринга повторно запускаются ВСЕ анализаторы и при необходимости апгрейдится статус фавиконки.
    if (
        not headless_already_ran
        and not req.rendered_html
        and not fetch_res.error
        and not url_res.is_trusted_domain
        and fetch_res.final_url.startswith(("http://", "https://"))
    ):
        raw_doc = parse_html_document(fetch_res.html_text)
        vis_len = len(raw_doc.get_text(" ", strip=True, exclude_tags={"script", "style", "noscript"}))
        is_empty_spa_shell = vis_len < 40 and bool(all_scripts or fetch_res.external_script_urls)
        has_favicon_mismatch_escalation = (
            favicon_finding is not None and favicon_finding.id == "DOM_FAVICON_BRAND_MISMATCH"
        )
        if is_empty_spa_shell or js_res.has_obfuscation or has_favicon_mismatch_escalation:
            auto_hl = await headless_fn(fetch_res.final_url)
            if auto_hl.executed:
                headless_executed = True
                headless_findings.extend(auto_hl.findings)
                merge_headless_result(fetch_res, auto_hl, extra_findings)
                all_scripts, unpack_res, dom_res, js_res, web3_res = run_content_analyzers(
                    normalized_target,
                    fetch_res,
                    url_res,
                )
                if not url_res.is_trusted_domain and not is_user_allowlisted:
                    stage2_cand = (
                        extract_best_favicon_candidate(auto_hl.rendered_html, fetch_res.final_url)
                        if auto_hl.rendered_html
                        else None
                    )
                    icon_changed_in_stage2 = (
                        stage2_cand is not None
                        and not stage2_cand.is_default_fallback
                        and (active_fav_cand is None or stage2_cand.url_or_data != active_fav_cand.url_or_data)
                    )
                    if icon_changed_in_stage2 and stage2_cand is not None:
                        stage2_digest = await resolve_candidate_digest(
                            stage2_cand,
                            allow_network_fetch=allow_favicon_network_fetch,
                            favicon_fetcher=eff_favicon_fetcher,
                        )
                        favicon_match = match_favicon_digest(
                            stage2_digest,
                            page_reg_domain=page_reg_domain,
                            is_trusted_domain=url_res.is_trusted_domain,
                            is_user_allowlisted=is_user_allowlisted,
                            tls_san_domains=tls_san_domains,
                            effective_brands=effective_brands,
                            source_url_or_data=stage2_cand.url_or_data,
                        )
                        active_fav_cand = stage2_cand

                    if favicon_match is not None:
                        favicon_finding = build_favicon_finding(
                            favicon_match,
                            final_url=fetch_res.final_url,
                            dom_findings=dom_res.findings,
                            password_inputs=dom_res.stats.password_inputs,
                            seed_phrase_inputs=dom_res.stats.seed_phrase_inputs,
                            has_first_step_login_form=dom_res.has_first_step_login_form,
                            touches_wallet_provider=web3_res.touches_wallet_provider,
                            candidate=active_fav_cand,
                        )
                    else:
                        favicon_finding = None

    if favicon_finding is not None:
        dom_res.findings.append(favicon_finding)

    target_scheme = urllib.parse.urlsplit(normalized_target).scheme.lower()
    is_non_web_action_scheme = target_scheme in {"mailto", "tel", "sms"}
    html_was_inspected = bool(
        is_non_web_action_scheme
        or req.skip_network_fetch
        or fetch_res.html_text.strip()
        or unpack_res.unpacked_fragments
        or extra_findings
    )

    risk_score, verdict, summary, sorted_findings = compute_contextual_risk(
        url_res=url_res,
        dom_res=dom_res,
        js_res=js_res,
        web3_res=web3_res,
        unpack_res=unpack_res,
        ssl_valid=fetch_res.ssl_valid,
        ssl_error=fetch_res.ssl_error,
        ssrf_redirect_blocked=fetch_res.ssrf_redirect_blocked,
        direct_malware_download=fetch_res.direct_malware_download,
        extra_findings=extra_findings,
        fetch_error=fetch_res.error,
        html_was_inspected=html_was_inspected,
        domain_age_days=rep_res.domain_age_days,
        ssl_cert_age_hours=fetch_res.ssl_cert_age_hours,
        is_user_allowlisted=is_user_allowlisted,
    )

    recommended_action = compute_recommended_action(verdict, risk_score, sorted_findings)
    scan_checks = build_scan_checks(
        req=req,
        fetch_res=fetch_res,
        rep_res=rep_res,
        url_res=url_res,
        dom_res=dom_res,
        js_res=js_res,
        web3_res=web3_res,
        unpack_res=unpack_res,
        all_scripts=all_scripts,
        headless_executed=headless_executed,
        headless_findings=headless_findings,
        is_non_web_action_scheme=is_non_web_action_scheme,
        sorted_findings=sorted_findings,
        is_user_allowlisted=is_user_allowlisted,
        allowlisted_host=final_host or target_host,
    )
    duration_ms = int((time.perf_counter() - started) * 1000)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    report = ScanReport(
        scan_id=str(uuid.uuid4()),
        target_url=normalized_target,
        final_url=fetch_res.final_url,
        timestamp=now_iso,
        cached=False,
        duration_ms=duration_ms,
        risk_score=risk_score,
        verdict=verdict,
        summary=summary,
        recommended_action=recommended_action,
        network=NetworkInfo(
            status_code=fetch_res.status_code,
            content_type=fetch_res.content_type,
            redirect_chain=fetch_res.redirect_chain,
            ip_address=fetch_res.ip_address,
            is_trusted_domain=url_res.is_trusted_domain,
            ssl_valid=fetch_res.ssl_valid,
            ssl_error=fetch_res.ssl_error,
            ssl_cert_age_hours=fetch_res.ssl_cert_age_hours,
            domain_age_days=rep_res.domain_age_days,
            fetch_error=fetch_res.error,
        ),
        findings=sorted_findings,
        dom_stats=dom_res.stats,
        checks=scan_checks,
    )

    active_storage.save_report(cache_key, report)
    metrics_registry.record_scan(report)
    return report
