from __future__ import annotations

import asyncio
import datetime
import threading
import time
import urllib.parse
import uuid
from typing import Callable, Optional

from backend.analyzers.dom_analyzer import DomAnalysisResult, analyze_dom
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
from backend.analyzers.qr_analyzer import (
    MAX_QR_URLS_PER_PAGE,
    QrExtractionResult,
    decode_qr_image_bytes,
    extract_qr_from_page,
    is_official_app_store_url,
    record_external_qr_payload,
    redact_sensitive_url_for_evidence,
)
from backend.analyzers.scorer import compute_contextual_risk, compute_recommended_action
from backend.analyzers.url_analyzer import (
    UrlAnalysisResult,
    analyze_url,
    get_effective_brands_map,
    get_registrable_domain,
    is_trusted_hostname,
    is_ugc_or_ddns_host,
)
from backend.analyzers.web3_analyzer import analyze_web3
from backend.demos import resolve_demo_html
from backend.fetcher import (
    fetch_favicon_bytes,
    fetch_qr_image_bytes,
    is_known_shortener_host,
    is_safe_demo_loopback,
    safe_fetch_page,
)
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
QR_CHILD_SCAN_TIMEOUT_SECONDS = 5.0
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
    content_trusted = bool(url_res.is_trusted_domain or url_res.is_intrinsic_idp_host)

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
        is_trusted_domain=content_trusted,
        normalized_scripts=unpack_res.normalized_scripts,
        normalized_html=unpack_res.normalized_html,
    )
    dom_res.stats.external_scripts_total = len(fetch_res.external_script_urls)
    dom_res.stats.external_scripts_scanned = len(fetch_res.external_scripts_content)

    js_res = analyze_js(
        html_text=fetch_res.html_text,
        scripts_list=all_scripts,
        unpacked_fragments=unpack_res.unpacked_fragments,
        is_trusted_domain=content_trusted,
        normalized_scripts=unpack_res.normalized_scripts,
        norm_techniques=unpack_res.techniques_detected,
    )

    web3_res = analyze_web3(
        html_text=fetch_res.html_text,
        scripts_list=all_scripts,
        unpacked_fragments=unpack_res.unpacked_fragments,
        is_trusted_domain=content_trusted,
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
            ip_address=fetch_res.ip_address if fetch_res is not None else "",
            is_trusted_domain=False,
            ssl_valid=fetch_res.ssl_valid if fetch_res is not None else None,
            ssl_error=fetch_res.ssl_error if fetch_res is not None else None,
            ssl_cert_age_hours=fetch_res.ssl_cert_age_hours if fetch_res is not None else None,
            ssl_issuer=(
                fetch_res.ssl_issuer
                if (fetch_res is not None and fetch_res.ssl_valid is True)
                else None
            ),
            ssl_san_count=(
                len(fetch_res.ssl_cert_san_domains)
                if (fetch_res is not None and fetch_res.ssl_valid is True)
                else 0
            ),
            domain_age_days=None,
            fetch_error=fetch_res.error if fetch_res is not None else None,
        ),
        findings=[finding],
        dom_stats=DomStats(),
        checks=checks,
    )


async def _resolve_stage1_favicon(
    *,
    fetch_res,
    unpack_res,
    dom_res: DomAnalysisResult,
    web3_res,
    url_res: UrlAnalysisResult,
    is_user_allowlisted: bool,
    has_html_content: bool,
    explicit_headless_html: str,
    allow_favicon_network_fetch: bool,
    eff_favicon_fetcher: Callable,
    page_reg_domain: str,
    tls_san_domains: Optional[list[str]],
    effective_brands: Optional[dict[str, set[str]]],
) -> tuple[Optional[FaviconCandidate], Optional[FaviconBrandMatch], Optional[Finding]]:
    if url_res.is_trusted_domain or is_user_allowlisted or not has_html_content:
        return None, None, None

    combined_stage1_html = (
        fetch_res.html_text + "\n" + "\n".join(unpack_res.unpacked_fragments)
        if unpack_res.unpacked_fragments
        else fetch_res.html_text
    )
    if explicit_headless_html:
        hl_cand = extract_best_favicon_candidate(explicit_headless_html, fetch_res.final_url)
        active_cand = (
            hl_cand
            if (hl_cand is not None and not hl_cand.is_default_fallback)
            else extract_best_favicon_candidate(combined_stage1_html, fetch_res.final_url)
        )
    else:
        active_cand = extract_best_favicon_candidate(combined_stage1_html, fetch_res.final_url)

    fav_digest = await resolve_candidate_digest(
        active_cand,
        allow_network_fetch=allow_favicon_network_fetch,
        favicon_fetcher=eff_favicon_fetcher,
    )
    fav_match = match_favicon_digest(
        fav_digest,
        page_reg_domain=page_reg_domain,
        is_trusted_domain=url_res.is_trusted_domain,
        is_user_allowlisted=is_user_allowlisted,
        tls_san_domains=tls_san_domains,
        effective_brands=effective_brands,
        source_url_or_data=active_cand.url_or_data if active_cand else "",
    )
    fav_finding = (
        build_favicon_finding(
            fav_match,
            final_url=fetch_res.final_url,
            dom_findings=dom_res.findings,
            password_inputs=dom_res.stats.password_inputs,
            seed_phrase_inputs=dom_res.stats.seed_phrase_inputs,
            has_first_step_login_form=dom_res.has_first_step_login_form,
            touches_wallet_provider=web3_res.touches_wallet_provider,
            candidate=active_cand,
        )
        if fav_match is not None
        else None
    )
    return active_cand, fav_match, fav_finding


async def _refresh_stage2_favicon(
    *,
    stage2_html: str,
    fetch_res,
    dom_res: DomAnalysisResult,
    web3_res,
    url_res: UrlAnalysisResult,
    is_user_allowlisted: bool,
    active_fav_cand: Optional[FaviconCandidate],
    favicon_match: Optional[FaviconBrandMatch],
    allow_favicon_network_fetch: bool,
    eff_favicon_fetcher: Callable,
    page_reg_domain: str,
    tls_san_domains: Optional[list[str]],
    effective_brands: Optional[dict[str, set[str]]],
) -> tuple[Optional[FaviconCandidate], Optional[FaviconBrandMatch], Optional[Finding]]:
    if url_res.is_trusted_domain or is_user_allowlisted:
        return active_fav_cand, favicon_match, None

    stage2_cand = extract_best_favicon_candidate(stage2_html, fetch_res.final_url) if stage2_html else None
    icon_changed = (
        stage2_cand is not None
        and not stage2_cand.is_default_fallback
        and (active_fav_cand is None or stage2_cand.url_or_data != active_fav_cand.url_or_data)
    )
    if icon_changed and stage2_cand is not None:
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

    fav_finding = (
        build_favicon_finding(
            favicon_match,
            final_url=fetch_res.final_url,
            dom_findings=dom_res.findings,
            password_inputs=dom_res.stats.password_inputs,
            seed_phrase_inputs=dom_res.stats.seed_phrase_inputs,
            has_first_step_login_form=dom_res.has_first_step_login_form,
            touches_wallet_provider=web3_res.touches_wallet_provider,
            candidate=active_fav_cand,
        )
        if favicon_match is not None
        else None
    )
    return active_fav_cand, favicon_match, fav_finding


async def _extract_and_decode_page_qr(
    *,
    fetch_res,
    unpack_res,
    all_scripts: list[str],
    dom_res: DomAnalysisResult,
    canvas_data_urls: list[str],
    allow_qr_network_fetch: bool,
    eff_qr_image_fetcher: Callable,
) -> QrExtractionResult:
    qr_res = extract_qr_from_page(
        final_url=fetch_res.final_url,
        html_text=fetch_res.html_text,
        unpacked_fragments=unpack_res.unpacked_fragments,
        normalized_scripts=unpack_res.normalized_scripts,
        all_scripts_text=all_scripts,
        canvas_data_urls=canvas_data_urls,
        has_qr_mention=dom_res.has_qr_code_mention,
    )
    if allow_qr_network_fetch and len(qr_res.http_urls) < MAX_QR_URLS_PER_PAGE:
        for ext_img_url in qr_res.external_image_candidates:
            if len(qr_res.http_urls) >= MAX_QR_URLS_PER_PAGE:
                break
            raw_img = await eff_qr_image_fetcher(ext_img_url)
            if raw_img:
                record_external_qr_payload(qr_res, decode_qr_image_bytes(raw_img))
    return qr_res


def _format_qr_evidence(qr_url: str, qr_final_url: str, verdict_label: str) -> str:
    red_src = redact_sensitive_url_for_evidence(qr_url)
    red_dst = redact_sensitive_url_for_evidence(qr_final_url)
    if red_dst and red_dst != red_src:
        return f"QR URL: {red_src} -> {red_dst} ({verdict_label})"
    return f"QR URL: {red_src} ({verdict_label})"


def _classify_single_qr_report(
    *,
    qr_url: str,
    qr_report: Optional[ScanReport],
    page_reg_domain: str,
    strict_parent_brand_spoof: bool,
    lure_or_brand_context: bool,
) -> tuple[Optional[Finding], bool]:
    qr_final_url = (qr_report.final_url if qr_report is not None else "") or qr_url
    qr_final_host = _extract_url_host(qr_final_url)
    qr_final_reg = get_registrable_domain(qr_final_host) if qr_final_host else ""
    verdict_label = qr_report.verdict if qr_report is not None else "UNVERIFIED"

    is_store = (
        (is_official_app_store_url(qr_final_url) or is_official_app_store_url(qr_url))
        and not (qr_final_host and user_rules.is_blocklisted(qr_final_host))
    )
    is_same_reg = bool(page_reg_domain and qr_final_reg and qr_final_reg == page_reg_domain)
    is_unexpanded_shortener = is_known_shortener_host(qr_final_host)
    is_tunnel_or_ugc = is_ugc_or_ddns_host(qr_final_host)
    qr_age = qr_report.network.domain_age_days if qr_report is not None else None
    is_qr_young = qr_age is not None and qr_age <= 30
    qr_trusted = bool(
        (qr_report is not None and qr_report.network.is_trusted_domain)
        or is_trusted_hostname(qr_final_host)
        or (qr_final_host and user_rules.is_allowlisted(qr_final_host))
    )

    child_is_dangerous = qr_report is not None and qr_report.verdict in {"CRITICAL", "DANGEROUS"}
    foreign_lure_malicious = (
        not is_store
        and lure_or_brand_context
        and (
            is_qr_young
            or (
                not is_same_reg
                and not qr_trusted
                and (strict_parent_brand_spoof or (not is_unexpanded_shortener and not is_tunnel_or_ugc))
            )
        )
    )

    if child_is_dangerous or foreign_lure_malicious:
        return (
            Finding(
                id="DOM_QUISHING_MALICIOUS_QR_URL",
                category="phishing",
                severity="critical",
                score_impact=75,
                title=f"Обнаружен вредоносный или фишинговый URL внутри QR-кода ({qr_final_host or 'quishing'})",
                description=(
                    f"Декодированный из QR-кода адрес ведёт на опасный, молодой или чужой недоверенный ресурс "
                    f"'{qr_final_host or 'unknown'}' в контексте авторизации/верификации (атака Quishing)."
                ),
                evidence=_format_qr_evidence(qr_url, qr_final_url, verdict_label),
            ),
            False,
        )

    is_suspicious_shortener_or_ugc = (
        not is_store
        and lure_or_brand_context
        and (
            is_unexpanded_shortener
            or is_tunnel_or_ugc
            or (qr_report is not None and qr_report.verdict == "SUSPICIOUS")
        )
    )
    if is_suspicious_shortener_or_ugc:
        return (
            Finding(
                id="DOM_QUISHING_SUSPICIOUS_QR_URL",
                category="phishing",
                severity="high",
                score_impact=45,
                title=f"Подозрительный URL в QR-коде ({qr_final_host or 'shortener/UGC'}) в контексте входа",
                description=(
                    f"QR-код в контексте входа или проверки аккаунта ведёт на сокращатель ссылок, туннель "
                    f"или бесплатный хостинг ('{qr_final_host or 'unknown'}')."
                ),
                evidence=_format_qr_evidence(qr_url, qr_final_url, verdict_label),
            ),
            False,
        )

    is_benign_suppression_eligible = bool(
        not strict_parent_brand_spoof
        and (is_store or (is_same_reg and qr_report is not None and qr_report.verdict == "SAFE"))
    )
    return None, is_benign_suppression_eligible


async def _evaluate_decoded_qr_urls(
    *,
    qr_extract: QrExtractionResult,
    req: ScanRequest,
    page_reg_domain: str,
    url_res: UrlAnalysisResult,
    dom_res: DomAnalysisResult,
    favicon_match: Optional[FaviconBrandMatch],
    active_storage: ScanStorage,
    hop_fetcher: Optional[Callable],
    page_fetcher: Optional[Callable],
    headless_inspector: Optional[Callable],
    favicon_fetcher: Optional[Callable],
    qr_image_fetcher: Optional[Callable],
) -> None:
    http_items = [it for it in qr_extract.items if it.is_http_url][:MAX_QR_URLS_PER_PAGE]
    if not http_items or req._qr_scan_depth != 0:
        return

    strict_parent_brand_spoof = bool(
        url_res.impersonated_brand
        or dom_res.claimed_brand_in_title
        or favicon_match is not None
    )
    lure_or_brand_context = bool(
        dom_res.has_quishing_lure_context
        or strict_parent_brand_spoof
        or dom_res.prominent_brand_mention
        or dom_res.stats.password_inputs > 0
        or dom_res.stats.seed_phrase_inputs > 0
        or dom_res.has_first_step_login_form
    )

    emitted_qr_findings: list[Finding] = []
    all_benign = True

    for item in http_items:
        qr_url = item.normalized_url
        qr_host = _extract_url_host(qr_url)
        qr_reg = get_registrable_domain(qr_host) if qr_host else ""

        if is_official_app_store_url(qr_url) and not (qr_host and user_rules.is_blocklisted(qr_host)):
            qr_report: Optional[ScanReport] = None
        else:
            skip_child_net = bool(req.skip_network_fetch or item.is_sensitive_one_time)
            inherited_sim_age = (
                req.simulated_domain_age_days
                if (page_reg_domain and qr_reg == page_reg_domain)
                else None
            )
            child_req = ScanRequest(
                url=qr_url,
                rendered_html=None,
                scan_external_scripts=False,
                force_rescan=req.force_rescan,
                enable_reputation=req.enable_reputation,
                enable_headless=False,
                skip_network_fetch=skip_child_net,
                simulated_domain_age_days=inherited_sim_age,
                _qr_scan_depth=1,
            )
            try:
                qr_report = await asyncio.wait_for(
                    execute_scan(
                        child_req,
                        hop_fetcher=hop_fetcher,
                        storage=active_storage,
                        page_fetcher=page_fetcher,
                        headless_inspector=headless_inspector,
                        favicon_fetcher=favicon_fetcher,
                        qr_image_fetcher=qr_image_fetcher,
                    ),
                    timeout=QR_CHILD_SCAN_TIMEOUT_SECONDS,
                )
            except Exception:
                qr_report = None

        finding, is_benign = _classify_single_qr_report(
            qr_url=qr_url,
            qr_report=qr_report,
            page_reg_domain=page_reg_domain,
            strict_parent_brand_spoof=strict_parent_brand_spoof,
            lure_or_brand_context=lure_or_brand_context,
        )
        if finding is not None:
            emitted_qr_findings.append(finding)
            all_benign = False
        elif not is_benign:
            all_benign = False

    if emitted_qr_findings:
        merged_by_id: dict[str, Finding] = {}
        for qf in emitted_qr_findings:
            prev = merged_by_id.get(qf.id)
            if prev is None:
                merged_by_id[qf.id] = qf
            elif qf.evidence and qf.evidence not in prev.evidence:
                merged_by_id[qf.id] = Finding(
                    id=prev.id,
                    category=prev.category,
                    severity=prev.severity,
                    score_impact=max(prev.score_impact, qf.score_impact),
                    title=prev.title,
                    description=prev.description,
                    evidence=f"{prev.evidence} | {qf.evidence}",
                )
        dom_res.suppress_generic_quishing_lure = True
        dom_res.findings = [f for f in dom_res.findings if f.id != "DOM_QUISHING_OR_IMAGE_LURE"]
        dom_res.findings.extend(merged_by_id.values())
    elif all_benign:
        dom_res.suppress_generic_quishing_lure = True
        dom_res.findings = [f for f in dom_res.findings if f.id != "DOM_QUISHING_OR_IMAGE_LURE"]


def _persist_and_record_top_level(
    req: ScanRequest,
    active_storage: ScanStorage,
    cache_key: str,
    report: ScanReport,
) -> None:
    if req._qr_scan_depth == 0:
        active_storage.save_report(cache_key, report)
        metrics_registry.record_scan(report)


async def execute_scan(
    req: ScanRequest,
    hop_fetcher=None,
    *,
    storage: Optional[ScanStorage] = None,
    page_fetcher: Optional[Callable] = None,
    headless_inspector: Optional[Callable] = None,
    favicon_fetcher: Optional[Callable] = None,
    qr_image_fetcher: Optional[Callable] = None,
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
            if req._qr_scan_depth == 0:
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
        _persist_and_record_top_level(req, active_storage, cache_key, report)
        return report

    fetch_res = await fetch_fn(
        target_url=normalized_target,
        rendered_html=req.rendered_html,
        scan_external_scripts=req.scan_external_scripts,
        internal_demo_resolver=resolve_demo_html,
        hop_fetcher=hop_fetcher,
        skip_network_fetch=req.skip_network_fetch,
    )

    # Проверка 2 (после safe_fetch_page, до Playwright и анализаторов): Blocklist на всех хопах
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
            _persist_and_record_top_level(req, active_storage, cache_key, report)
            return report

    final_host = _extract_url_host(fetch_res.final_url)
    is_user_allowlisted = (
        (user_rules.is_allowlisted(final_host) and (not target_host or user_rules.is_allowlisted(target_host)))
        if final_host
        else bool(target_host and user_rules.is_allowlisted(target_host))
    )

    extra_findings: list[Finding] = []
    headless_already_ran = False
    headless_executed = False
    headless_findings: list[Finding] = []
    explicit_headless_html = ""
    headless_canvas_urls: list[str] = []

    if req.enable_headless and req._qr_scan_depth == 0 and not fetch_res.error:
        headless_res = await headless_fn(fetch_res.final_url)
        headless_already_ran = True
        if headless_res.executed:
            headless_executed = True
            explicit_headless_html = headless_res.rendered_html or ""
            headless_canvas_urls.extend(headless_res.canvas_data_urls)
            headless_findings.extend(headless_res.findings)
            merge_headless_result(fetch_res, headless_res, extra_findings)

    rep_res = await check_domain_reputation(
        final_url=fetch_res.final_url,
        enable_network_reputation=req.enable_reputation,
        simulated_domain_age_days=req.simulated_domain_age_days,
        target_url=normalized_target,
        redirect_chain=fetch_res.redirect_chain,
    )
    extra_findings.extend(rep_res.findings)

    tls_san_domains = fetch_res.ssl_cert_san_domains if fetch_res.ssl_valid is True else None
    url_res = analyze_url(
        target_url=normalized_target,
        final_url=fetch_res.final_url,
        redirect_chain=fetch_res.redirect_chain,
        tls_san_domains=tls_san_domains,
    )
    if is_user_allowlisted and not any(f.id == "URL_OAUTH_ILLICIT_CONSENT" for f in url_res.findings):
        url_res.is_trusted_domain = True

    all_scripts, unpack_res, dom_res, js_res, web3_res = run_content_analyzers(
        normalized_target,
        fetch_res,
        url_res,
    )

    async def _default_favicon_fetcher(fav_url: str) -> Optional[bytes]:
        return await fetch_favicon_bytes(fav_url, hop_fn=hop_fetcher)

    async def _default_qr_image_fetcher(img_url: str) -> Optional[bytes]:
        return await fetch_qr_image_bytes(img_url, hop_fn=hop_fetcher)

    eff_favicon_fetcher = favicon_fetcher or _default_favicon_fetcher
    eff_qr_image_fetcher = qr_image_fetcher or _default_qr_image_fetcher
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
    allow_qr_network_fetch = bool(
        not req.skip_network_fetch
        and (
            qr_image_fetcher is not None
            or (
                not (req.rendered_html and not req.scan_external_scripts)
                and not (page_fetcher is not None and page_fetcher is not safe_fetch_page and hop_fetcher is None)
                and (not is_demo_loopback or hop_fetcher is not None)
            )
        )
    )
    has_html_content = bool(
        not fetch_res.error
        and not fetch_res.direct_malware_download
        and not fetch_res.ssrf_redirect_blocked
        and (fetch_res.html_text.strip() or unpack_res.unpacked_fragments)
    )

    page_reg_domain = resolve_page_reg_domain(fetch_res.final_url)
    effective_brands = get_effective_brands_map() if not url_res.is_trusted_domain else None

    active_fav_cand, favicon_match, favicon_finding = await _resolve_stage1_favicon(
        fetch_res=fetch_res,
        unpack_res=unpack_res,
        dom_res=dom_res,
        web3_res=web3_res,
        url_res=url_res,
        is_user_allowlisted=is_user_allowlisted,
        has_html_content=has_html_content,
        explicit_headless_html=explicit_headless_html,
        allow_favicon_network_fetch=allow_favicon_network_fetch,
        eff_favicon_fetcher=eff_favicon_fetcher,
        page_reg_domain=page_reg_domain,
        tls_san_domains=tls_san_domains,
        effective_brands=effective_brands,
    )

    qr_extract: Optional[QrExtractionResult] = None
    if req._qr_scan_depth == 0 and not url_res.is_trusted_domain and not is_user_allowlisted and has_html_content:
        qr_extract = await _extract_and_decode_page_qr(
            fetch_res=fetch_res,
            unpack_res=unpack_res,
            all_scripts=all_scripts,
            dom_res=dom_res,
            canvas_data_urls=headless_canvas_urls,
            allow_qr_network_fetch=allow_qr_network_fetch,
            eff_qr_image_fetcher=eff_qr_image_fetcher,
        )

    # Авто-эскалация на 2-й этап (Headless Playwright): пустой SPA, обфускация JS,
    # несоответствие фавиконки бренда ИЛИ упоминание QR с <canvas> без декодированного URL на Stage 1.
    if (
        req._qr_scan_depth == 0
        and not headless_already_ran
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
        has_qr_canvas_escalation = bool(
            dom_res.has_qr_code_mention
            and qr_extract is not None
            and qr_extract.has_canvas_element
            and not qr_extract.items
        )
        if (
            is_empty_spa_shell
            or js_res.has_obfuscation
            or has_favicon_mismatch_escalation
            or has_qr_canvas_escalation
        ):
            auto_hl = await headless_fn(fetch_res.final_url)
            if auto_hl.executed:
                headless_executed = True
                headless_canvas_urls.extend(auto_hl.canvas_data_urls)
                headless_findings.extend(auto_hl.findings)
                merge_headless_result(fetch_res, auto_hl, extra_findings)
                all_scripts, unpack_res, dom_res, js_res, web3_res = run_content_analyzers(
                    normalized_target,
                    fetch_res,
                    url_res,
                )
                active_fav_cand, favicon_match, favicon_finding = await _refresh_stage2_favicon(
                    stage2_html=auto_hl.rendered_html,
                    fetch_res=fetch_res,
                    dom_res=dom_res,
                    web3_res=web3_res,
                    url_res=url_res,
                    is_user_allowlisted=is_user_allowlisted,
                    active_fav_cand=active_fav_cand,
                    favicon_match=favicon_match,
                    allow_favicon_network_fetch=allow_favicon_network_fetch,
                    eff_favicon_fetcher=eff_favicon_fetcher,
                    page_reg_domain=page_reg_domain,
                    tls_san_domains=tls_san_domains,
                    effective_brands=effective_brands,
                )
                if not url_res.is_trusted_domain and not is_user_allowlisted:
                    qr_extract = await _extract_and_decode_page_qr(
                        fetch_res=fetch_res,
                        unpack_res=unpack_res,
                        all_scripts=all_scripts,
                        dom_res=dom_res,
                        canvas_data_urls=headless_canvas_urls,
                        allow_qr_network_fetch=allow_qr_network_fetch,
                        eff_qr_image_fetcher=eff_qr_image_fetcher,
                    )

    if favicon_finding is not None:
        dom_res.findings.append(favicon_finding)

    if qr_extract is not None and qr_extract.items:
        await _evaluate_decoded_qr_urls(
            qr_extract=qr_extract,
            req=req,
            page_reg_domain=page_reg_domain,
            url_res=url_res,
            dom_res=dom_res,
            favicon_match=favicon_match,
            active_storage=active_storage,
            hop_fetcher=hop_fetcher,
            page_fetcher=page_fetcher,
            headless_inspector=headless_inspector,
            favicon_fetcher=favicon_fetcher,
            qr_image_fetcher=qr_image_fetcher,
        )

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
        ssl_issuer=fetch_res.ssl_issuer if fetch_res.ssl_valid is True else None,
        ssl_is_dv=fetch_res.ssl_is_dv if fetch_res.ssl_valid is True else None,
        ssl_san_domains=tls_san_domains,
        page_reg_domain=page_reg_domain,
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
            ssl_issuer=fetch_res.ssl_issuer if fetch_res.ssl_valid is True else None,
            ssl_san_count=len(fetch_res.ssl_cert_san_domains) if fetch_res.ssl_valid is True else 0,
            domain_age_days=rep_res.domain_age_days,
            fetch_error=fetch_res.error,
        ),
        findings=sorted_findings,
        dom_stats=dom_res.stats,
        checks=scan_checks,
    )

    _persist_and_record_top_level(req, active_storage, cache_key, report)
    return report
