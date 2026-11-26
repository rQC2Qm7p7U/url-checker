from __future__ import annotations

import asyncio
from dataclasses import asdict
import platform
import urllib.parse
from typing import Any, Callable, Optional

from backend import reputation as _reputation
from backend.accelerators import accelerator_installer, get_accelerators_status
from backend.analyzers.qr_analyzer import is_zxing_available
from backend.analyzers.url_analyzer import analyze_url, get_registrable_domain
from backend.demos import get_demo_scenarios_list
from backend.fetcher import (
    is_aiodns_available,
    is_one_time_or_sensitive_url,
    reload_aiodns,
    unshorten_url as _fetcher_unshorten_url,
)
from backend.headless import is_playwright_available
from backend.intel_feeds import intel_feeds
from backend.metrics import metrics_registry
from backend.models import Finding, ScanReport, ScanRequest
from backend.scanner.engine import execute_scan as _engine_execute_scan, get_default_storage, normalize_url
from backend.secrets_store import api_secrets
from backend.storage import ScanStorage
from backend.user_rules import user_rules
from backend.version import APP_VERSION


def _enrich_api_keys_status(raw_status: dict[str, Any]) -> dict[str, Any]:
    st = dict(raw_status)
    if "virustotal_api_key" in st:
        st["virustotal_api_key"] = {**st["virustotal_api_key"], "quota": _reputation.vt_quota.status()}
    if "urlscan_api_key" in st:
        st["urlscan_api_key"] = {**st["urlscan_api_key"], "quota": _reputation.urlscan_quota.status()}
    return st


class ScannerService:
    """
    Единый транспортно-независимый фасад приложения.
    Используется обоими адаптерами (HTTP API и Chrome Native Messaging), устраняя дублирование
    бизнес-логики, валидации и обогащения квотами.
    """

    def __init__(
        self,
        *,
        storage: Optional[ScanStorage] = None,
        scan_runner: Optional[Callable] = None,
    ) -> None:
        self._storage = storage
        self._scan_runner = scan_runner

    @property
    def storage(self) -> ScanStorage:
        return self._storage or get_default_storage()

    def get_health(self, *, mode: Optional[str] = None, refresh_aiodns: bool = False) -> dict[str, Any]:
        intel_feeds.maybe_schedule_background_refresh()
        if refresh_aiodns and not accelerator_installer.is_in_progress():
            reload_aiodns()
        payload: dict[str, Any] = {
            "status": "ok",
            "version": APP_VERSION,
            "service": "URL Checker Deep Scanner",
            "capabilities": {
                "python_version": platform.python_version(),
                "aiodns": is_aiodns_available(),
                "playwright": is_playwright_available(),
                "qr_zxing": is_zxing_available(),
                "feeds": intel_feeds.status(),
                "accelerators": get_accelerators_status(),
            },
        }
        if mode:
            payload["mode"] = mode
        return payload

    def get_accelerators_status(self) -> dict[str, Any]:
        if not accelerator_installer.is_in_progress():
            reload_aiodns()
        return get_accelerators_status()

    def install_accelerators(self, target: str = "all") -> dict[str, Any]:
        started, acc_status = accelerator_installer.start_install(target=str(target or "all").strip().lower())
        return {"started": started, "accelerators": acc_status}

    def cancel_accelerators_install(self) -> dict[str, Any]:
        cancelled, acc_status = accelerator_installer.cancel_install()
        return {"cancelled": cancelled, "accelerators": acc_status}

    def get_dnr_blocklist(self, max_domains: Any = 3000) -> dict[str, Any]:
        try:
            bounded = max(1, min(5000, int(max_domains)))
        except (TypeError, ValueError):
            bounded = 3000
        return {"domains": intel_feeds.export_dnr_blocklist(max_domains=bounded)}

    def refresh_feeds(self, force: bool = True) -> dict[str, Any]:
        started = intel_feeds.maybe_schedule_background_refresh(force=force)
        return {"started": started, "feeds": intel_feeds.status()}

    def get_api_keys_status(self) -> dict[str, Any]:
        return _enrich_api_keys_status(api_secrets.status())

    def set_api_key(self, key_id: str, value: str) -> dict[str, Any]:
        clean_id = str(key_id or "").strip()
        api_secrets.set_key(clean_id, str(value or "").strip())
        if clean_id == "urlhaus_auth_key":
            intel_feeds.maybe_schedule_background_refresh(force=False)
        return _enrich_api_keys_status(api_secrets.status())

    def delete_api_key(self, key_id: str) -> dict[str, Any]:
        api_secrets.delete_key(str(key_id or "").strip())
        return _enrich_api_keys_status(api_secrets.status())

    async def test_api_key(self, key_id: str) -> tuple[bool, dict[str, Any] | str]:
        clean_id = str(key_id or "").strip()
        verifiers = {
            "google_safe_browsing_key": _reputation.verify_google_safe_browsing_key,
            "virustotal_api_key": _reputation.verify_virustotal_key,
            "urlscan_api_key": _reputation.verify_urlscan_key,
        }
        verifier = verifiers.get(clean_id)
        if verifier is None:
            return False, f"Проверка для '{clean_id}' не поддерживается."
        key_val = api_secrets.get_key(clean_id)
        ok_flag, detail = await asyncio.to_thread(verifier, key_val)
        return True, {"valid": ok_flag, "message": detail}

    def list_demos(self) -> list[dict[str, Any]]:
        return [d.model_dump() for d in get_demo_scenarios_list()]

    def get_metrics(self) -> dict[str, Any]:
        return metrics_registry.snapshot()

    def list_history(self, limit: int = 25) -> list[dict[str, Any]]:
        bounded = max(1, min(100, int(limit)))
        return [r.model_dump() for r in self.storage.list_history(limit=bounded)]

    def clear_history(self) -> dict[str, int]:
        return {"deleted": self.storage.clear_history()}

    def get_scan_by_id(self, scan_id: str) -> Optional[dict[str, Any]]:
        rep = self.storage.get_by_id(scan_id)
        return rep.model_dump() if rep else None

    def get_user_rules(self) -> dict[str, Any]:
        return user_rules.get_rules()

    def save_user_rules(self, payload: dict[str, Any]) -> dict[str, Any]:
        return user_rules.save_rules(payload)

    def import_user_rules(
        self,
        payload: dict[str, Any] | bytes | str,
        mode: str = "merge",
    ) -> dict[str, Any]:
        return user_rules.import_rules(payload, mode=mode)

    def export_user_rules(self) -> dict[str, Any]:
        return user_rules.export_rules()

    async def run_scan(self, req: ScanRequest) -> ScanReport:
        runner = self._scan_runner or _engine_execute_scan
        return await runner(req)

    async def unshorten_url(
        self,
        url: str,
        *,
        protect_one_time: bool = True,
        hop_fetcher: Optional[Callable] = None,
    ) -> dict[str, Any]:
        normalized_target = normalize_url(str(url or "").strip())
        target_host = (urllib.parse.urlsplit(normalized_target).hostname or "").lower().rstrip(".")

        # 1. Fail-closed user blocklist check BEFORE any network request
        if target_host and user_rules.is_blocklisted(target_host):
            finding = Finding(
                id="USER_BLOCKLIST_MATCH",
                category="url_spoofing",
                severity="critical",
                score_impact=100,
                title="Домен в пользовательском чёрном списке (Blocklist)",
                description=f"Хост '{target_host}' заблокирован правилом вашего чёрного списка.",
                evidence=f"Host: {target_host}",
            )
            return {
                "target_url": normalized_target,
                "final_url": normalized_target,
                "final_domain": get_registrable_domain(target_host) or target_host,
                "final_host": target_host,
                "redirect_chain": [normalized_target],
                "hops_count": 0,
                "status_code": None,
                "verdict": "CRITICAL",
                "risk_score": 100,
                "summary": finding.title,
                "findings": [asdict(finding)],
                "ssrf_blocked": False,
                "one_time_protected": False,
                "error": None,
            }

        # 2. One-time token protection BEFORE network request
        if protect_one_time and is_one_time_or_sensitive_url(normalized_target):
            url_res = analyze_url(
                target_url=normalized_target,
                final_url=normalized_target,
                redirect_chain=[normalized_target],
            )
            return {
                "target_url": normalized_target,
                "final_url": normalized_target,
                "final_domain": get_registrable_domain(target_host) or target_host,
                "final_host": target_host,
                "redirect_chain": [normalized_target],
                "hops_count": 0,
                "status_code": None,
                "verdict": "UNVERIFIED",
                "risk_score": 0,
                "summary": "Одноразовая или защищённая ссылка не открывалась в фоне, чтобы токен не сгорел.",
                "findings": [asdict(f) for f in url_res.findings[:6]],
                "ssrf_blocked": False,
                "one_time_protected": True,
                "error": None,
            }

        unshorten_res = await _fetcher_unshorten_url(
            normalized_target,
            protect_one_time=protect_one_time,
            hop_fetcher=hop_fetcher,
        )

        final_url = unshorten_res.final_url or normalized_target
        final_host = (urllib.parse.urlsplit(final_url).hostname or "").lower().rstrip(".")
        final_reg = get_registrable_domain(final_host) if final_host else ""
        findings: list[Finding] = []

        # 3. SSRF block check
        if unshorten_res.ssrf_blocked:
            blocked_ref = unshorten_res.ssrf_blocked_url or final_url
            findings.append(
                Finding(
                    id="NET_SSRF_REDIRECT_BLOCKED",
                    category="network",
                    severity="critical",
                    score_impact=95,
                    title="Заблокирован редирект во внутреннюю сеть (SSRF)",
                    description=unshorten_res.error
                    or f"Короткая ссылка перенаправляет на внутренний адрес ({blocked_ref}).",
                    evidence=str(blocked_ref)[:200],
                )
            )

        # 4. User blocklist across redirect chain + final destination
        blocked_hop_host = ""
        for hop_u in (*unshorten_res.redirect_chain, final_url):
            if hop_u.startswith("[BLOCKED SSRF]"):
                continue
            h_cand = (urllib.parse.urlsplit(hop_u).hostname or "").lower().rstrip(".")
            if h_cand and user_rules.is_blocklisted(h_cand):
                blocked_hop_host = h_cand
                break

        if blocked_hop_host:
            findings.append(
                Finding(
                    id="USER_BLOCKLIST_MATCH",
                    category="url_spoofing",
                    severity="critical",
                    score_impact=100,
                    title="Конечный домен в пользовательском чёрном списке (Blocklist)",
                    description=f"Цепочка переходов ведёт на заблокированный хост '{blocked_hop_host}'.",
                    evidence=f"Host: {blocked_hop_host}",
                )
            )

        is_allowlisted = bool(
            not blocked_hop_host
            and not unshorten_res.ssrf_blocked
            and final_host
            and user_rules.is_allowlisted(final_host)
        )

        # 5. Local threat feeds (OpenPhish / URLhaus / ThreatFox / ScamSniffer / MetaMask) + URL heuristics
        if not is_allowlisted and not blocked_hop_host:
            clean_chain = [
                u for u in (*unshorten_res.redirect_chain, final_url) if not u.startswith("[BLOCKED SSRF]")
            ]
            chain_hosts = [
                h
                for u in clean_chain
                if (h := (urllib.parse.urlsplit(u).hostname or "").strip().lower().rstrip("."))
            ]
            feed_hits = intel_feeds.check_threat_feeds_all(clean_chain)
            if feed_hits.get("openphish"):
                findings.append(
                    Finding(
                        id="INTEL_OPENPHISH_MATCH",
                        category="reputation",
                        severity="critical",
                        score_impact=95,
                        title="Подтверждённый фишинг в базе OpenPhish",
                        description="Раскрытый адрес совпал с активной записью фишинговой базы OpenPhish.",
                        evidence=str(feed_hits["openphish"])[:200],
                    )
                )
            if feed_hits.get("urlhaus"):
                findings.append(
                    Finding(
                        id="INTEL_URLHAUS_MATCH",
                        category="reputation",
                        severity="critical",
                        score_impact=95,
                        title="Распространение вредоносного ПО (URLhaus)",
                        description="Раскрытый адрес числится в базе вредоносных ссылок abuse.ch URLhaus.",
                        evidence=str(feed_hits["urlhaus"])[:200],
                    )
                )
            tf_hit = intel_feeds.check_threatfox_ioc(clean_chain, extra_hosts=chain_hosts)
            if tf_hit:
                findings.append(
                    Finding(
                        id="REP_THREATFOX_IOC",
                        category="exploit_js",
                        severity="critical",
                        score_impact=95,
                        title="Индикатор малвари/C2 в базе ThreatFox (abuse.ch)",
                        description="Раскрытый адрес или хост в цепочке переходов числится в базе abuse.ch ThreatFox.",
                        evidence=str(tf_hit)[:200],
                    )
                )
            ss_hit = intel_feeds.check_scamsniffer_domain(final_host, final_reg, extra_hosts=chain_hosts)
            if ss_hit:
                findings.append(
                    Finding(
                        id="REP_SCAMSNIFFER_WEB3",
                        category="web3_drainer",
                        severity="critical",
                        score_impact=90,
                        title="Крипто-фишинг и Web3-дрейнер в базе ScamSniffer",
                        description=f"Домен '{ss_hit}' числится в открытой базе Web3-дрейнеров ScamSniffer.",
                        evidence=ss_hit,
                    )
                )
            mm_hit = intel_feeds.check_web3_phishing_domain(final_host, final_reg, extra_hosts=chain_hosts)
            if mm_hit:
                findings.append(
                    Finding(
                        id="INTEL_METAMASK_PHISHING",
                        category="reputation",
                        severity="critical",
                        score_impact=90,
                        title="Крипто-фишинг в базе MetaMask",
                        description=f"Домен '{mm_hit}' числится в чёрном списке крипто-дрейнеров MetaMask.",
                        evidence=mm_hit,
                    )
                )

            if not unshorten_res.ssrf_blocked:
                url_res = analyze_url(
                    target_url=normalized_target,
                    final_url=final_url,
                    redirect_chain=clean_chain,
                )
                findings.extend(url_res.findings)

        findings.sort(key=lambda f: f.score_impact, reverse=True)

        raw_score = 0
        has_non_low = False
        for f in findings:
            raw_score += int(f.score_impact)
            if f.severity != "low":
                has_non_low = True
        if not has_non_low and raw_score > 35:
            raw_score = 35
        risk_score = max(0, min(100, raw_score))

        if risk_score >= 80:
            verdict = "CRITICAL"
        elif risk_score >= 55:
            verdict = "DANGEROUS"
        elif risk_score >= 25:
            verdict = "SUSPICIOUS"
        elif unshorten_res.error and not unshorten_res.ssrf_blocked:
            verdict = "UNKNOWN"
        else:
            verdict = "SAFE"

        if unshorten_res.ssrf_blocked:
            summary = "Опасный редирект во внутреннюю сеть (SSRF) заблокирован."
        elif findings:
            summary = findings[0].title
        elif unshorten_res.error:
            summary = unshorten_res.error
        elif unshorten_res.one_time_protected:
            summary = f"Раскрыт одноразовый адрес ({final_reg or final_host}) без погашения токена."
        else:
            summary = f"Конечный адрес проверен: {final_reg or final_host}"

        return {
            "target_url": normalized_target,
            "final_url": final_url,
            "final_domain": final_reg or final_host,
            "final_host": final_host,
            "redirect_chain": unshorten_res.redirect_chain,
            "hops_count": unshorten_res.hops_count,
            "status_code": unshorten_res.status_code,
            "verdict": verdict,
            "risk_score": risk_score,
            "summary": summary,
            "findings": [asdict(f) for f in findings[:6]],
            "ssrf_blocked": unshorten_res.ssrf_blocked,
            "one_time_protected": unshorten_res.one_time_protected,
            "error": unshorten_res.error,
        }


default_scanner_service = ScannerService()
