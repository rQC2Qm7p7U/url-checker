from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tests.helpers  # noqa: F401

from backend.analyzers import url_analyzer
from backend.brand_registry_sync import (
    apply_registry_updates,
    fetch_fdic_institution_status,
    fetch_gleif_lei_status,
    fetch_misp_bank_candidates,
    format_sync_report_markdown,
    normalize_domain_from_url_or_host,
    run_brand_registry_sync,
)


class TestBrandRegistrySync(unittest.TestCase):
    def test_normalize_domain_from_url_or_host(self) -> None:
        self.assertEqual(normalize_domain_from_url_or_host("https://www.Chase.com/personal"), "chase.com")
        self.assertEqual(normalize_domain_from_url_or_host("online.sberbank.ru"), "sberbank.ru")
        self.assertEqual(normalize_domain_from_url_or_host("not a domain"), "")

    def test_fetch_gleif_lei_active_and_inactive(self) -> None:
        active_payload = {
            "data": {
                "attributes": {
                    "entity": {"status": "ACTIVE"},
                    "registration": {"status": "ISSUED"},
                }
            }
        }
        res_active = fetch_gleif_lei_status(
            "jpmorgan",
            "7H6GLXDRUGQFU57RNE97",
            http_get_json=lambda _url, **_kw: active_payload,
        )
        self.assertTrue(res_active.active)
        self.assertEqual(res_active.source, "GLEIF")

        inactive_payload = {
            "data": {
                "attributes": {
                    "entity": {"status": "INACTIVE"},
                    "registration": {"status": "MERGED"},
                }
            }
        }
        res_inactive = fetch_gleif_lei_status(
            "closedbank",
            "11112222333344445555",
            http_get_json=lambda _url, **_kw: inactive_payload,
        )
        self.assertFalse(res_inactive.active)
        self.assertIn("INACTIVE", res_inactive.status_label)

    def test_fetch_fdic_institution_active_and_closed(self) -> None:
        active_payload = {
            "data": [
                {
                    "data": {
                        "CERT": 628,
                        "NAME": "JPMorgan Chase Bank",
                        "ACTIVE": 1,
                        "WEBADDR": "https://www.chase.com",
                    }
                }
            ]
        }
        res_ok = fetch_fdic_institution_status(
            "jpmorgan",
            "628",
            http_get_json=lambda _url, **_kw: active_payload,
        )
        self.assertTrue(res_ok.active)
        self.assertEqual(res_ok.official_domain, "chase.com")

        closed_payload = {
            "data": [
                {
                    "data": {
                        "CERT": 24735,
                        "NAME": "Silicon Valley Bank",
                        "ACTIVE": 0,
                        "WEBADDR": "www.svb.com",
                        "END_DATE": "2023-03-10",
                    }
                }
            ]
        }
        res_closed = fetch_fdic_institution_status(
            "svb",
            "24735",
            http_get_json=lambda _url, **_kw: closed_payload,
        )
        self.assertFalse(res_closed.active)
        self.assertEqual(res_closed.official_domain, "svb.com")
        self.assertIn("2023-03-10", res_closed.status_label)

    def test_misp_candidates_dedup_and_never_auto_trusted(self) -> None:
        misp_payload = {
            "list": [
                "https://www.chase.com",
                "new-regional-bank.de",
                "www.new-regional-bank.de",
                "anotherbank.co.uk",
            ]
        }
        cands = fetch_misp_bank_candidates(
            existing_domains={"chase.com"},
            tranco_filter=lambda d: d == "new-regional-bank.de",
            http_get_json=lambda _url, **_kw: misp_payload,
        )
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["domain"], "new-regional-bank.de")

    def test_asymmetric_sync_auto_revokes_trust_but_preserves_antiphishing_brand(self) -> None:
        sample_brands = {
            "brands": {
                "svb": ["svb.com"],
                "chase": ["chase.com"],
            },
            "exact_trusted_hosts": [
                "svb.com",
                "www.svb.com",
                "chase.com",
                "www.chase.com",
            ],
            "registry_meta": {
                "svb": {"country": "US", "fdic_cert": "24735"},
                "chase": {"country": "US", "fdic_cert": "628"},
            },
            "revoked_domains": {},
        }

        def fake_http(url: str, **_kw):
            if "CERT%3A24735" in url or "CERT:24735" in url:
                return {"data": [{"data": {"CERT": 24735, "ACTIVE": 0, "WEBADDR": "svb.com", "END_DATE": "2023-03-10"}}]}
            if "CERT%3A628" in url or "CERT:628" in url:
                return {"data": [{"data": {"CERT": 628, "ACTIVE": 1, "WEBADDR": "jpmorganchase.com"}}]}
            if "misp-warninglists" in url:
                return {"list": ["freshbank.eu", "chase.com"]}
            raise AssertionError(f"Unexpected URL: {url}")

        with tempfile.TemporaryDirectory() as tmpdir:
            bpath = Path(tmpdir) / "brands.json"
            bpath.write_text(json.dumps(sample_brands), encoding="utf-8")

            report = run_brand_registry_sync(
                bpath,
                apply_changes=True,
                include_misp_candidates=True,
                http_get_json=fake_http,
            )

            saved = json.loads(bpath.read_text(encoding="utf-8"))
            # 1) Revoked bank domains are removed from exact_trusted_hosts and recorded in revoked_domains
            self.assertNotIn("svb.com", saved["exact_trusted_hosts"])
            self.assertNotIn("www.svb.com", saved["exact_trusted_hosts"])
            self.assertIn("svb.com", saved["revoked_domains"])
            # 2) Brand key stays in `brands` to keep detecting phishing scams targeting closed bank customers
            self.assertIn("svb", saved["brands"])
            # 3) New candidate domains are NEVER auto-added to exact_trusted_hosts
            self.assertNotIn("freshbank.eu", saved["exact_trusted_hosts"])
            self.assertNotIn("jpmorganchase.com", saved["exact_trusted_hosts"])
            cand_domains = {c["domain"] for c in report.candidate_domains}
            self.assertIn("freshbank.eu", cand_domains)
            self.assertIn("jpmorganchase.com", cand_domains)

            md = format_sync_report_markdown(report)
            self.assertIn("svb", md)
            self.assertIn("freshbank.eu", md)

    def test_url_analyzer_distrusts_and_flags_revoked_institution_domain(self) -> None:
        revoked_mock = {
            "closed-bank.example": {
                "brand": "closedbank",
                "source": "FDIC",
                "reason": "FDIC (99999): INACTIVE",
                "detected_at": "2026-11-21",
            }
        }
        with patch.object(url_analyzer, "REVOKED_INSTITUTION_DOMAINS", revoked_mock), patch.object(
            url_analyzer, "EXACT_TRUSTED_HOSTS", {"closed-bank.example", "www.closed-bank.example"}
        ):
            self.assertFalse(url_analyzer.is_trusted_hostname("www.closed-bank.example"))
            self.assertFalse(url_analyzer.is_soft_reputable_hostname("closed-bank.example"))

            res = url_analyzer.analyze_url(
                "https://www.closed-bank.example/login",
                "https://www.closed-bank.example/login",
                ["https://www.closed-bank.example/login"],
            )
            finding_ids = {f.id for f in res.findings}
            self.assertIn("URL_REVOKED_FINANCIAL_INSTITUTION", finding_ids)
            self.assertFalse(res.is_trusted_domain)
            self.assertTrue(res.has_suspicious_tld_or_host)


if __name__ == "__main__":
    unittest.main()
