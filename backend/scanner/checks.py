from __future__ import annotations

import urllib.parse
from typing import Optional

from backend.models import CheckItem, CheckStatus, Finding, ScanRequest


def status_from_findings(items: list[Finding]) -> tuple[CheckStatus, str]:
    if not items:
        return "pass", ""
    severities = {f.severity for f in items}
    top_title = items[0].title
    if severities & {"critical", "high"}:
        return "fail", top_title
    return "warn", top_title


def _build_ssl_check(req: ScanRequest, fetch_res) -> CheckItem:
    final_scheme = urllib.parse.urlsplit(fetch_res.final_url or req.url).scheme.lower()
    if fetch_res.ssl_valid is True:
        meta_parts: list[str] = []
        issuer = getattr(fetch_res, "ssl_issuer", None)
        if issuer:
            meta_parts.append(str(issuer))
        age_hours = getattr(fetch_res, "ssl_cert_age_hours", None)
        if age_hours is not None:
            meta_parts.append(f"возраст: {age_hours} ч.")
        san_domains = getattr(fetch_res, "ssl_cert_san_domains", None) or []
        if san_domains:
            meta_parts.append(f"SAN: {len(san_domains)}")
        ssl_detail = (
            f"Действительный HTTPS ({' • '.join(meta_parts)})"
            if meta_parts
            else "Действительный HTTPS-сертификат"
        )
        return CheckItem(id="ssl_tls", label="SSL / HTTPS", status="pass", group="network", detail=ssl_detail)
    if fetch_res.ssl_valid is False:
        return CheckItem(
            id="ssl_tls",
            label="SSL / HTTPS",
            status="fail",
            group="network",
            detail=fetch_res.ssl_error or "Ошибка проверки SSL-сертификата",
        )
    if final_scheme == "http":
        return CheckItem(
            id="ssl_tls",
            label="SSL / HTTPS",
            status="warn",
            group="network",
            detail="Незашифрованное соединение HTTP",
        )
    return CheckItem(
        id="ssl_tls",
        label="SSL / HTTPS",
        status="skipped",
        group="network",
        detail="SSL не применим или соединение не устанавливалось",
    )


def _build_ssrf_redirects_check(
    req: ScanRequest,
    fetch_res,
    url_res,
    is_non_web_action_scheme: bool,
) -> CheckItem:
    network_url_findings = [f for f in url_res.findings if f.category == "network"]
    if fetch_res.ssrf_redirect_blocked:
        return CheckItem(
            id="ssrf_redirects",
            label="Редиректы и SSRF",
            status="fail",
            group="network",
            detail="Заблокирован опасный редирект во внутреннюю сеть (SSRF)",
        )
    if fetch_res.direct_malware_download:
        return CheckItem(
            id="ssrf_redirects",
            label="Редиректы и SSRF",
            status="fail",
            group="network",
            detail="Прямая загрузка потенциально опасного файла",
        )
    if network_url_findings:
        st, title = status_from_findings(network_url_findings)
        return CheckItem(id="ssrf_redirects", label="Редиректы и SSRF", status=st, group="network", detail=title)
    if req.skip_network_fetch or is_non_web_action_scheme:
        return CheckItem(
            id="ssrf_redirects",
            label="Редиректы и SSRF",
            status="skipped",
            group="network",
            detail="Сетевой переход не выполнялся",
        )
    if fetch_res.error:
        return CheckItem(
            id="ssrf_redirects",
            label="Редиректы и SSRF",
            status="skipped",
            group="network",
            detail=f"Загрузка не завершена: {fetch_res.error[:80]}",
        )
    hops = max(0, len(fetch_res.redirect_chain) - 1)
    return CheckItem(
        id="ssrf_redirects",
        label="Редиректы и SSRF",
        status="pass",
        group="network",
        detail=f"Безопасный маршрут (переходов: {hops})",
    )


def _build_content_checks(
    *,
    req: ScanRequest,
    fetch_res,
    dom_res,
    js_res,
    web3_res,
    unpack_res,
    all_scripts: list[str],
    is_non_web_action_scheme: bool,
    final_by_id: dict[str, Finding],
) -> list[CheckItem]:
    content_inspected = bool(fetch_res.html_text.strip() or unpack_res.unpacked_fragments or all_scripts)
    if not content_inspected and (fetch_res.error or req.skip_network_fetch or is_non_web_action_scheme):
        skip_msg = (
            "Одноразовая ссылка — содержимое не загружалось"
            if req.skip_network_fetch
            else ("Не веб-страница" if is_non_web_action_scheme else "HTML-содержимое страницы не получено")
        )
        return [
            CheckItem(id="dom_phishing", label="DOM и формы", status="skipped", group="content", detail=skip_msg),
            CheckItem(id="js_exploit", label="JS и скрипты", status="skipped", group="content", detail=skip_msg),
            CheckItem(id="web3_drainer", label="Web3-дрейнеры", status="skipped", group="content", detail=skip_msg),
        ]

    items: list[CheckItem] = []

    dom_findings_resolved = [
        final_by_id.get(f.id, f)
        for f in dom_res.findings
        if not (f.id == "DOM_QUISHING_OR_IMAGE_LURE" and final_by_id and "DOM_QUISHING_OR_IMAGE_LURE" not in final_by_id)
    ]
    for extra_dom_id in (
        "DOM_QUISHING_MALICIOUS_QR_URL",
        "DOM_QUISHING_SUSPICIOUS_QR_URL",
        "DOM_QUISHING_OR_IMAGE_LURE",
        "DOM_FAVICON_BRAND_SPOOF_LOGIN",
        "DOM_FAVICON_BRAND_MISMATCH",
    ):
        if extra_dom_id in final_by_id and not any(
            f.id == extra_dom_id for f in dom_findings_resolved
        ):
            dom_findings_resolved.append(final_by_id[extra_dom_id])

    if dom_findings_resolved:
        st, title = status_from_findings(dom_findings_resolved)
        items.append(CheckItem(id="dom_phishing", label="DOM и формы", status=st, group="content", detail=title))
    else:
        items.append(
            CheckItem(
                id="dom_phishing",
                label="DOM и формы",
                status="pass",
                group="content",
                detail="Фишинговых форм и скрытых фреймов нет",
            )
        )

    if js_res.findings:
        st, title = status_from_findings(js_res.findings)
        items.append(CheckItem(id="js_exploit", label="JS и скрипты", status=st, group="content", detail=title))
    else:
        items.append(
            CheckItem(
                id="js_exploit",
                label="JS и скрипты",
                status="pass",
                group="content",
                detail=f"Проверено скриптов: {len(all_scripts)}, угроз нет",
            )
        )

    if web3_res.findings:
        st, title = status_from_findings(web3_res.findings)
        items.append(CheckItem(id="web3_drainer", label="Web3-дрейнеры", status=st, group="content", detail=title))
    else:
        items.append(
            CheckItem(
                id="web3_drainer",
                label="Web3-дрейнеры",
                status="pass",
                group="content",
                detail="Признаков крипто-дрейнеров не найдено",
            )
        )

    return items


def _build_headless_check(headless_executed: bool, headless_findings: list[Finding]) -> CheckItem:
    if not headless_executed:
        return CheckItem(
            id="headless_sandbox",
            label="Песочница Chromium",
            status="skipped",
            group="content",
            detail="Запускается в глубоком режиме или при обфускации JS",
        )
    if headless_findings:
        st, title = status_from_findings(headless_findings)
        return CheckItem(id="headless_sandbox", label="Песочница Chromium", status=st, group="content", detail=title)
    return CheckItem(
        id="headless_sandbox",
        label="Песочница Chromium",
        status="pass",
        group="content",
        detail="Динамический рендеринг в Chromium без угроз",
    )


def build_scan_checks(
    *,
    req: ScanRequest,
    fetch_res,
    rep_res,
    url_res,
    dom_res,
    js_res,
    web3_res,
    unpack_res,
    all_scripts: list[str],
    headless_executed: bool,
    headless_findings: list[Finding],
    is_non_web_action_scheme: bool,
    sorted_findings: Optional[list[Finding]] = None,
    is_user_allowlisted: bool = False,
    allowlisted_host: str = "",
) -> list[CheckItem]:
    checks: list[CheckItem] = []
    final_by_id = {f.id: f for f in (sorted_findings or [])}

    # 0. Пользовательский список доверия (если активен и не заблокирован SSRF / опасной схемой)
    if is_user_allowlisted and not any(
        fid in final_by_id
        for fid in ("NET_SSRF_REDIRECT_BLOCKED", "URL_DANGEROUS_SCHEME", "USER_BLOCKLIST_MATCH", "URL_OAUTH_ILLICIT_CONSENT")
    ):
        checks.append(
            CheckItem(
                id="user_allowlist",
                label="Пользовательский список доверия",
                status="pass",
                group="reputation",
                detail=(
                    f"Домен '{allowlisted_host}' в пользовательском списке доверия"
                    if allowlisted_host
                    else "Домен в пользовательском списке доверия"
                ),
            )
        )

    # 1. Онлайн-сервисы и базы угроз (из reputation.py)
    checks.extend(c for c in rep_res.checks if c.group == "reputation")

    # 2. Сеть и домен: SSL/HTTPS, Возраст домена (RDAP), Редиректы и SSRF
    checks.append(_build_ssl_check(req, fetch_res))
    checks.extend(c for c in rep_res.checks if c.group == "network")
    checks.append(_build_ssrf_redirects_check(req, fetch_res, url_res, is_non_web_action_scheme))

    # 3. Эвристика URL и анализ содержимого
    url_spoof_findings = [final_by_id.get(f.id, f) for f in url_res.findings if f.category != "network"]
    if url_spoof_findings:
        st, title = status_from_findings(url_spoof_findings)
        checks.append(CheckItem(id="url_heuristics", label="Структура URL", status=st, group="content", detail=title))
    else:
        checks.append(
            CheckItem(
                id="url_heuristics",
                label="Структура URL",
                status="pass",
                group="content",
                detail="Признаков подмены домена и спуфинга нет",
            )
        )

    checks.extend(
        _build_content_checks(
            req=req,
            fetch_res=fetch_res,
            dom_res=dom_res,
            js_res=js_res,
            web3_res=web3_res,
            unpack_res=unpack_res,
            all_scripts=all_scripts,
            is_non_web_action_scheme=is_non_web_action_scheme,
            final_by_id=final_by_id,
        )
    )
    checks.append(_build_headless_check(headless_executed, headless_findings))
    return checks
