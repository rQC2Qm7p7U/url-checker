from __future__ import annotations

import datetime
import json
import re
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from backend.analyzers.url_analyzer import get_registrable_domain
from backend.common.atomic_io import atomic_write_json
from backend.common.ssrf_http import build_ssrf_safe_opener
from backend.version import APP_VERSION

GLEIF_LEI_API_TEMPLATE = "https://api.gleif.org/api/v1/lei-records/{lei}"
FDIC_INSTITUTIONS_API = "https://api.fdic.gov/banks/institutions"
MISP_BANK_WARNINGLIST_URL = (
    "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/bank-website/list.json"
)

_SAFE_REGISTRY_OPENER = build_ssrf_safe_opener(
    https_only=True,
    https_error_message="Синхронизация реестров допускает только HTTPS-редиректы.",
)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_INACTIVE_GLEIF_STATUSES = frozenset({"INACTIVE", "MERGED", "RETIRED", "ANNULLED"})


@dataclass(frozen=True)
class RegistryCheckOutcome:
    brand: str
    source: str          # "FDIC" | "GLEIF"
    identifier: str      # CERT or LEI
    active: Optional[bool]
    status_label: str
    official_domain: str = ""
    error: str = ""


@dataclass
class BrandSyncReport:
    checked_at: str = ""
    outcomes: list[RegistryCheckOutcome] = field(default_factory=list)
    revoked_brands: list[dict[str, str]] = field(default_factory=list)
    removed_trusted_hosts: list[str] = field(default_factory=list)
    candidate_domains: list[dict[str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def normalize_domain_from_url_or_host(raw: str) -> str:
    """Извлекает чистый registrable domain (eTLD+1) из URL или имени хоста."""
    s = (raw or "").strip().lower()
    if not s:
        return ""
    if "://" not in s:
        s = "https://" + s
    host = (urllib.parse.urlsplit(s).hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or not _DOMAIN_LABEL_RE.match(host):
        return ""
    return get_registrable_domain(host) or host


def _http_get_json(url: str, *, timeout: float = 8.0, max_bytes: int = 2 * 1024 * 1024) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": f"URLChecker-BrandSync/{APP_VERSION}",
        },
        method="GET",
    )
    with _SAFE_REGISTRY_OPENER.open(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes)
        return json.loads(raw.decode("utf-8", errors="ignore"))


def fetch_gleif_lei_status(
    brand: str,
    lei: str,
    *,
    timeout: float = 8.0,
    http_get_json: Callable[..., Any] = _http_get_json,
) -> RegistryCheckOutcome:
    """Проверяет статус юрлица в глобальном реестре GLEIF LEI API (CC0, без ключа)."""
    clean_lei = (lei or "").strip().upper()
    if len(clean_lei) != 20:
        return RegistryCheckOutcome(
            brand=brand,
            source="GLEIF",
            identifier=clean_lei,
            active=None,
            status_label="INVALID_LEI",
            error="LEI должен состоять из 20 символов",
        )
    url = GLEIF_LEI_API_TEMPLATE.format(lei=urllib.parse.quote(clean_lei))
    try:
        payload = http_get_json(url, timeout=timeout)
        attrs = payload.get("data", {}).get("attributes", {})
        entity_status = str(attrs.get("entity", {}).get("status", "")).strip().upper()
        reg_status = str(attrs.get("registration", {}).get("status", "")).strip().upper()
        if entity_status in _INACTIVE_GLEIF_STATUSES or reg_status in {"MERGED", "RETIRED", "ANNULLED"}:
            return RegistryCheckOutcome(
                brand=brand,
                source="GLEIF",
                identifier=clean_lei,
                active=False,
                status_label=f"entity={entity_status or 'UNKNOWN'}, reg={reg_status or 'UNKNOWN'}",
            )
        if entity_status == "ACTIVE":
            return RegistryCheckOutcome(
                brand=brand,
                source="GLEIF",
                identifier=clean_lei,
                active=True,
                status_label=f"entity=ACTIVE, reg={reg_status or 'ISSUED'}",
            )
        return RegistryCheckOutcome(
            brand=brand,
            source="GLEIF",
            identifier=clean_lei,
            active=None,
            status_label=f"entity={entity_status or 'UNKNOWN'}",
        )
    except Exception as exc:
        return RegistryCheckOutcome(
            brand=brand,
            source="GLEIF",
            identifier=clean_lei,
            active=None,
            status_label="ERROR",
            error=str(exc)[:180],
        )


def fetch_fdic_institution_status(
    brand: str,
    cert: str,
    *,
    timeout: float = 8.0,
    http_get_json: Callable[..., Any] = _http_get_json,
) -> RegistryCheckOutcome:
    """Проверяет статус банка США и его официальный домен (WEBADDR) в FDIC BankFind Suite API."""
    clean_cert = "".join(ch for ch in str(cert or "") if ch.isdigit())
    if not clean_cert:
        return RegistryCheckOutcome(
            brand=brand,
            source="FDIC",
            identifier=str(cert or ""),
            active=None,
            status_label="INVALID_CERT",
            error="Пустой или некорректный FDIC CERT",
        )
    qs = urllib.parse.urlencode(
        {
            "filters": f"CERT:{clean_cert}",
            "fields": "CERT,NAME,ACTIVE,WEBADDR,INACTIVE,END_DATE",
            "limit": "1",
        }
    )
    url = f"{FDIC_INSTITUTIONS_API}?{qs}"
    try:
        payload = http_get_json(url, timeout=timeout)
        rows = payload.get("data", [])
        if not rows or not isinstance(rows[0], dict):
            return RegistryCheckOutcome(
                brand=brand,
                source="FDIC",
                identifier=clean_cert,
                active=None,
                status_label="NOT_FOUND",
            )
        item = rows[0].get("data", {})
        active_val = item.get("ACTIVE")
        webaddr = normalize_domain_from_url_or_host(str(item.get("WEBADDR", "")))
        if active_val in {1, "1", True}:
            return RegistryCheckOutcome(
                brand=brand,
                source="FDIC",
                identifier=clean_cert,
                active=True,
                status_label="ACTIVE",
                official_domain=webaddr,
            )
        if active_val in {0, "0", False}:
            end_date = str(item.get("END_DATE", "")).strip()
            label = f"INACTIVE (end_date={end_date})" if end_date else "INACTIVE"
            return RegistryCheckOutcome(
                brand=brand,
                source="FDIC",
                identifier=clean_cert,
                active=False,
                status_label=label,
                official_domain=webaddr,
            )
        return RegistryCheckOutcome(
            brand=brand,
            source="FDIC",
            identifier=clean_cert,
            active=None,
            status_label="UNKNOWN",
            official_domain=webaddr,
        )
    except Exception as exc:
        return RegistryCheckOutcome(
            brand=brand,
            source="FDIC",
            identifier=clean_cert,
            active=None,
            status_label="ERROR",
            error=str(exc)[:180],
        )


def fetch_misp_bank_candidates(
    existing_domains: set[str],
    *,
    tranco_filter: Optional[Callable[[str], bool]] = None,
    max_candidates: int = 25,
    timeout: float = 10.0,
    http_get_json: Callable[..., Any] = _http_get_json,
) -> list[dict[str, str]]:
    """
    Загружает открытый список MISP `bank-website` и возвращает кандидатов на ручное ревью
    (НИКОГДА не добавляет домены автоматически в exact_trusted_hosts).
    """
    payload = http_get_json(MISP_BANK_WARNINGLIST_URL, timeout=timeout, max_bytes=4 * 1024 * 1024)
    raw_list = payload.get("list", [])
    if not isinstance(raw_list, list):
        return []

    seen: set[str] = set()
    candidates: list[dict[str, str]] = []
    for entry in raw_list:
        dom = normalize_domain_from_url_or_host(str(entry))
        if not dom or dom in existing_domains or dom in seen:
            continue
        if tranco_filter is not None and not tranco_filter(dom):
            continue
        seen.add(dom)
        candidates.append({"domain": dom, "source": "MISP bank-website"})
        if len(candidates) >= max_candidates:
            break
    return candidates


def apply_registry_updates(
    brands_data: dict[str, Any],
    outcomes: list[RegistryCheckOutcome],
    *,
    candidates: Optional[list[dict[str, str]]] = None,
    auto_revoke: bool = True,
    today_iso: Optional[str] = None,
) -> tuple[dict[str, Any], BrandSyncReport]:
    """
    Применяет асимметричную политику обновления:
    - При отзыве лицензии / закрытии (`active is False`):
      1) Домены бренда АВТОМАТИЧЕСКИ удаляются из `exact_trusted_hosts` (защита от drop-catching).
      2) Записываются в `revoked_domains` с указанием источника и даты.
      3) Сам ключ в `brands` СОХРАНЯЕТСЯ (чтобы продолжать ловить фишинг «возврат вкладов закрытого банка»).
    - Новые домены/кандидаты НИКОГДА не добавляются в `exact_trusted_hosts` автоматически —
      они попадают только в `report.candidate_domains` для ручного ревью в PR.
    """
    date_str = today_iso or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    updated: dict[str, Any] = {
        "brands": {k: list(v) for k, v in brands_data.get("brands", {}).items()},
        "exact_trusted_hosts": list(brands_data.get("exact_trusted_hosts", [])),
        "registry_meta": dict(brands_data.get("registry_meta", {})),
        "revoked_domains": dict(brands_data.get("revoked_domains", {})),
    }

    report = BrandSyncReport(
        checked_at=date_str,
        outcomes=list(outcomes),
        candidate_domains=list(candidates or []),
    )

    existing_brand_domains: set[str] = {
        d.lower().strip(".")
        for doms in updated["brands"].values()
        for d in doms
    }

    for out in outcomes:
        if out.error:
            report.errors.append(f"{out.brand} ({out.source}:{out.identifier}): {out.error}")
            continue

        # Если FDIC вернул новый официальный домен, которого нет в brands.json -> предлагаем кандидатом
        if out.active is True and out.official_domain and out.official_domain not in existing_brand_domains:
            report.candidate_domains.append(
                {
                    "domain": out.official_domain,
                    "source": f"FDIC CERT:{out.identifier} ({out.brand})",
                }
            )
            existing_brand_domains.add(out.official_domain)

        if out.active is False and auto_revoke:
            brand_domains = [d.lower().strip(".") for d in updated["brands"].get(out.brand, [])]
            if out.official_domain and out.official_domain not in brand_domains:
                brand_domains.append(out.official_domain)

            reason = f"{out.source} ({out.identifier}): {out.status_label}"
            report.revoked_brands.append(
                {
                    "brand": out.brand,
                    "source": out.source,
                    "identifier": out.identifier,
                    "reason": out.status_label,
                }
            )

            for dom in brand_domains:
                if dom not in updated["revoked_domains"]:
                    updated["revoked_domains"][dom] = {
                        "brand": out.brand,
                        "source": out.source,
                        "reason": reason,
                        "detected_at": date_str,
                    }

            # Удаляем все хосты, относящиеся к отозванным доменам, из exact_trusted_hosts
            revoked_set = set(brand_domains)
            kept_hosts: list[str] = []
            for host in updated["exact_trusted_hosts"]:
                h_low = host.lower().strip(".")
                h_reg = get_registrable_domain(h_low)
                if h_low in revoked_set or h_reg in revoked_set:
                    report.removed_trusted_hosts.append(host)
                else:
                    kept_hosts.append(host)
            updated["exact_trusted_hosts"] = kept_hosts

    return updated, report


def run_brand_registry_sync(
    brands_path: Path,
    *,
    apply_changes: bool = False,
    include_misp_candidates: bool = True,
    max_candidates: int = 25,
    http_get_json: Callable[..., Any] = _http_get_json,
    tranco_filter: Optional[Callable[[str], bool]] = None,
) -> BrandSyncReport:
    """Выполняет полный цикл проверки реестров для `brands.json`."""
    raw = json.loads(brands_path.read_text(encoding="utf-8"))
    registry_meta: dict[str, dict[str, Any]] = raw.get("registry_meta", {})

    outcomes: list[RegistryCheckOutcome] = []
    for brand, meta in registry_meta.items():
        if not isinstance(meta, dict):
            continue
        fdic_cert = str(meta.get("fdic_cert", "")).strip()
        lei = str(meta.get("lei", "")).strip()
        if fdic_cert:
            outcomes.append(fetch_fdic_institution_status(brand, fdic_cert, http_get_json=http_get_json))
        if lei:
            outcomes.append(fetch_gleif_lei_status(brand, lei, http_get_json=http_get_json))

    existing_domains: set[str] = {
        d.lower().strip(".")
        for doms in raw.get("brands", {}).values()
        for d in doms
    }
    existing_domains.update(raw.get("revoked_domains", {}).keys())

    candidates: list[dict[str, str]] = []
    if include_misp_candidates:
        try:
            candidates = fetch_misp_bank_candidates(
                existing_domains,
                tranco_filter=tranco_filter,
                max_candidates=max_candidates,
                http_get_json=http_get_json,
            )
        except Exception as exc:
            outcomes.append(
                RegistryCheckOutcome(
                    brand="_misp",
                    source="MISP",
                    identifier="bank-website",
                    active=None,
                    status_label="ERROR",
                    error=str(exc)[:180],
                )
            )

    updated, report = apply_registry_updates(raw, outcomes, candidates=candidates, auto_revoke=True)
    if apply_changes and (report.revoked_brands or report.removed_trusted_hosts):
        atomic_write_json(brands_path, updated, mode=0o644, ensure_dir=False)

    return report


def format_sync_report_markdown(report: BrandSyncReport) -> str:
    """Форматирует отчёт сверки реестров в Markdown (для логов и Pull Request)."""
    lines = [
        f"# Financial Registry Sync Report ({report.checked_at})",
        "",
        f"- Checked registry records: **{len(report.outcomes)}**",
        f"- Revoked / inactive institutions detected: **{len(report.revoked_brands)}**",
        f"- Trusted hosts automatically de-trusted: **{len(report.removed_trusted_hosts)}**",
        f"- New candidate domains for manual review: **{len(report.candidate_domains)}**",
        f"- Transient API errors: **{len(report.errors)}**",
        "",
    ]

    if report.revoked_brands:
        lines.append("## Revoked / Inactive Institutions (Auto-revoked trust)")
        for item in report.revoked_brands:
            lines.append(
                f"- `{item['brand']}` — **{item['source']}** (`{item['identifier']}`): {item['reason']}"
            )
        lines.append("")

    if report.removed_trusted_hosts:
        lines.append("## Removed from `exact_trusted_hosts`")
        for host in report.removed_trusted_hosts:
            lines.append(f"- `{host}`")
        lines.append("")

    if report.candidate_domains:
        lines.append("## Candidate Bank Domains (Manual Review Required)")
        lines.append("> Never auto-trusted; verify ownership and brand name before adding to `backend/brands.json`.")
        lines.append("")
        for cand in report.candidate_domains:
            lines.append(f"- `{cand['domain']}` _(source: {cand['source']})_")
        lines.append("")

    if report.errors:
        lines.append("## Errors")
        for err in report.errors:
            lines.append(f"- {err}")
        lines.append("")

    return "\n".join(lines)
