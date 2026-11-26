from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Optional

SeverityLevel = Literal["low", "medium", "high", "critical"]
VerdictLevel = Literal["SAFE", "UNVERIFIED", "UNKNOWN", "SUSPICIOUS", "DANGEROUS", "CRITICAL"]
RecommendedAction = Literal["allow", "runtime_guard", "soft_warn", "hard_block"]
CheckStatus = Literal["pass", "warn", "fail", "skipped"]
CheckGroup = Literal["reputation", "network", "content"]
CategoryType = Literal[
    "url_spoofing",
    "phishing",
    "exploit_js",
    "web3_drainer",
    "network",
    "compound",
]


@dataclass
class ScanRequest:
    url: str
    rendered_html: Optional[str] = None
    scan_external_scripts: bool = True
    force_rescan: bool = False
    enable_reputation: bool = False
    enable_headless: bool = False
    skip_network_fetch: bool = False
    simulated_domain_age_days: Optional[int] = None
    _qr_scan_depth: int = 0


@dataclass
class Finding:
    id: str
    category: CategoryType
    severity: SeverityLevel
    score_impact: int
    title: str
    description: str
    evidence: str = ""

    def __post_init__(self) -> None:
        self.score_impact = max(0, min(100, int(self.score_impact)))
        self.evidence = (self.evidence or "")[:300]


@dataclass
class NetworkInfo:
    status_code: Optional[int] = None
    content_type: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    ip_address: str = ""
    is_trusted_domain: bool = False
    ssl_valid: Optional[bool] = None
    ssl_error: Optional[str] = None
    ssl_cert_age_hours: Optional[int] = None
    ssl_issuer: Optional[str] = None
    ssl_san_count: int = 0
    domain_age_days: Optional[int] = None
    fetch_error: Optional[str] = None


@dataclass
class DomStats:
    forms_count: int = 0
    password_inputs: int = 0
    seed_phrase_inputs: int = 0
    hidden_iframes: int = 0
    external_scripts_total: int = 0
    external_scripts_scanned: int = 0
    unpacked_blocks: int = 0


@dataclass
class CheckItem:
    id: str
    label: str
    status: CheckStatus
    group: CheckGroup = "content"
    detail: str = ""


@dataclass
class ScanReport:
    scan_id: str
    target_url: str
    final_url: str
    timestamp: str
    risk_score: int
    verdict: VerdictLevel
    summary: str
    network: NetworkInfo
    cached: bool = False
    duration_ms: int = 0
    findings: list[Finding] = field(default_factory=list)
    dom_stats: DomStats = field(default_factory=DomStats)
    recommended_action: RecommendedAction = "allow"
    checks: list[CheckItem] = field(default_factory=list)

    def model_dump(self) -> dict[str, Any]:
        return asdict(self)

    def model_dump_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanReport":
        net_raw = data.get("network", {})
        net = NetworkInfo(
            status_code=net_raw.get("status_code"),
            content_type=net_raw.get("content_type", ""),
            redirect_chain=net_raw.get("redirect_chain", []),
            ip_address=net_raw.get("ip_address", ""),
            is_trusted_domain=bool(net_raw.get("is_trusted_domain", False)),
            ssl_valid=net_raw.get("ssl_valid"),
            ssl_error=net_raw.get("ssl_error"),
            ssl_cert_age_hours=net_raw.get("ssl_cert_age_hours"),
            ssl_issuer=net_raw.get("ssl_issuer"),
            ssl_san_count=int(net_raw.get("ssl_san_count", 0) or 0),
            domain_age_days=net_raw.get("domain_age_days"),
            fetch_error=net_raw.get("fetch_error"),
        )
        stats = DomStats(**data.get("dom_stats", {}))
        findings = [Finding(**f) for f in data.get("findings", [])]
        raw_checks = data.get("checks") or []
        checks: list[CheckItem] = []
        for c in raw_checks:
            if not isinstance(c, dict) or not c.get("id"):
                continue
            raw_status = c.get("status", "skipped")
            status: CheckStatus = raw_status if raw_status in {"pass", "warn", "fail", "skipped"} else "skipped"
            raw_group = c.get("group", "content")
            group: CheckGroup = raw_group if raw_group in {"reputation", "network", "content"} else "content"
            checks.append(
                CheckItem(
                    id=str(c["id"]),
                    label=str(c.get("label", c["id"])),
                    status=status,
                    group=group,
                    detail=str(c.get("detail", "")),
                )
            )
        raw_action = data.get("recommended_action")
        if raw_action not in {"allow", "runtime_guard", "soft_warn", "hard_block"}:
            v = data.get("verdict", "SAFE")
            if v == "CRITICAL":
                raw_action = "hard_block"
            elif v == "DANGEROUS":
                raw_action = "soft_warn"
            elif v == "SUSPICIOUS":
                raw_action = "runtime_guard"
            else:
                raw_action = "allow"
        return cls(
            scan_id=data["scan_id"],
            target_url=data["target_url"],
            final_url=data["final_url"],
            timestamp=data["timestamp"],
            cached=bool(data.get("cached", False)),
            duration_ms=int(data.get("duration_ms", 0)),
            risk_score=int(data["risk_score"]),
            verdict=data["verdict"],
            summary=data["summary"],
            network=net,
            findings=findings,
            dom_stats=stats,
            recommended_action=raw_action,
            checks=checks,
        )


@dataclass
class DemoScenario:
    id: str
    title: str
    category: str
    url: str
    description: str
    expected_verdict: VerdictLevel

    def model_dump(self) -> dict[str, Any]:
        return asdict(self)
