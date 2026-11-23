import asyncio
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.analyzers.dom_analyzer import analyze_dom
from backend.analyzers.url_analyzer import analyze_url, get_effective_brands_map
from backend.fetcher import FetchResult
from backend.models import Finding, ScanRequest
from backend.reputation import ReputationResult
from backend.scanner.engine import execute_scan
from backend.storage import ScanStorage
from backend.user_rules import (
    MAX_ALLOWLIST_DOMAINS,
    MAX_BLOCKLIST_DOMAINS,
    MAX_CUSTOM_BRANDS,
    MAX_DOMAINS_PER_BRAND,
    MAX_IMPORT_BYTES,
    UserRulesStore,
    normalize_brand_key,
    normalize_rule_domain,
    parse_import_bytes,
)


class UserRulesStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.rules_path = Path(self._tmp.name) / "user_rules.json"
        self.store = UserRulesStore(file_path=self.rules_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_domain_normalization_and_url_extraction(self) -> None:
        self.assertEqual(normalize_rule_domain("  Example.COM. "), "example.com")
        self.assertEqual(
            normalize_rule_domain("https://Sub.Company.IO:8443/login?next=1#top"),
            "sub.company.io",
        )
        self.assertEqual(
            normalize_rule_domain("пример.рф"),
            "xn--e1afmkfd.xn--p1ai",
        )

    def test_domain_validation_rejects_psl_ip_localhost_and_wildcards(self) -> None:
        invalid_domains = [
            "",
            "com",
            "ru",
            "co.uk",
            "github.io",
            "vercel.app",
            "netlify.app",
            "duckdns.org",
            "localhost",
            "sub.localhost",
            "127.0.0.1",
            "8.8.8.8",
            "2001:db8::1",
            "*.example.com",
            "example.com/path",
            "example.com?a=1",
            "user@example.com",
            "https://user:pass@example.com/login",
            "ftp://example.com",
            "javascript:alert(1)",
            "example.123",
            "-bad.example.com",
            "bad..example.com",
        ]
        for raw in invalid_domains:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    normalize_rule_domain(raw)

    def test_brand_key_and_brand_domain_validation(self) -> None:
        self.assertEqual(normalize_brand_key("  MyCorp24 "), "mycorp24")
        for bad_key in ["abc", "a", "my-corp", "my_corp", "my corp", "a" * 33, "кириллица"]:
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(ValueError):
                    normalize_brand_key(bad_key)

        for bad_brand_domain in ["bit.ly", "t.co", "mycorp.github.io", "mycorp.vercel.app", "test.duckdns.org"]:
            with self.subTest(bad_brand_domain=bad_brand_domain):
                with self.assertRaises(ValueError):
                    normalize_rule_domain(bad_brand_domain, for_brand=True)

        self.assertEqual(normalize_rule_domain("mycorp.io", for_brand=True), "mycorp.io")

    def test_atomic_write_permissions_and_persistence(self) -> None:
        saved = self.store.save_rules(
            {
                "allowlist_domains": ["https://Intranet.Company.com/home"],
                "blocklist_domains": ["scam-partner.xyz"],
                "custom_brands": {"mycorp": ["mycorp.io", "mycorp.com"]},
            }
        )
        self.assertTrue(self.rules_path.is_file())
        mode = stat.S_IMODE(os.stat(self.rules_path).st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(saved["allowlist_domains"], ["intranet.company.com"])
        self.assertEqual(saved["blocklist_domains"], ["scam-partner.xyz"])
        self.assertEqual(saved["custom_brands"], {"mycorp": ["mycorp.com", "mycorp.io"]})
        self.assertTrue(saved["fingerprint"])

        # Перечитывание новым экземпляром
        reloaded = UserRulesStore(file_path=self.rules_path)
        self.assertEqual(reloaded.rules_fingerprint(), saved["fingerprint"])
        self.assertTrue(reloaded.is_allowlisted("portal.intranet.company.com"))
        self.assertTrue(reloaded.is_blocklisted("login.scam-partner.xyz"))

    def test_blocklist_takes_priority_over_allowlist(self) -> None:
        saved = self.store.save_rules(
            {
                "allowlist_domains": ["conflict.example", "safe.example"],
                "blocklist_domains": ["conflict.example", "sub.safe.example"],
            }
        )
        self.assertEqual(saved["allowlist_domains"], ["safe.example"])
        self.assertEqual(saved["blocklist_domains"], ["conflict.example", "sub.safe.example"])
        self.assertTrue(self.store.is_blocklisted("conflict.example"))
        self.assertFalse(self.store.is_allowlisted("conflict.example"))
        # Fail-closed для заблокированного поддомена внутри доверенного родителя
        self.assertTrue(self.store.is_allowlisted("safe.example"))
        self.assertTrue(self.store.is_blocklisted("sub.safe.example"))
        self.assertFalse(self.store.is_allowlisted("sub.safe.example"))

    def test_limits_enforced(self) -> None:
        too_many_allow = [f"allow{i}.example.com" for i in range(MAX_ALLOWLIST_DOMAINS + 1)]
        with self.assertRaises(ValueError):
            self.store.save_rules({"allowlist_domains": too_many_allow})

        too_many_block = [f"block{i}.example.com" for i in range(MAX_BLOCKLIST_DOMAINS + 1)]
        with self.assertRaises(ValueError):
            self.store.save_rules({"blocklist_domains": too_many_block})

        too_many_brands = {
            f"brand{i:02d}": [f"brand{i:02d}.example.com"]
            for i in range(MAX_CUSTOM_BRANDS + 1)
        }
        with self.assertRaises(ValueError):
            self.store.save_rules({"custom_brands": too_many_brands})

        too_many_brand_doms = {
            "mycorp": [f"corp{i}.example.com" for i in range(MAX_DOMAINS_PER_BRAND + 1)]
        }
        with self.assertRaises(ValueError):
            self.store.save_rules({"custom_brands": too_many_brand_doms})

    def test_import_merge_vs_replace_and_error_atomicity(self) -> None:
        self.store.save_rules(
            {
                "allowlist_domains": ["existing-safe.example"],
                "blocklist_domains": ["existing-bad.example"],
                "custom_brands": {"mycorp": ["mycorp.io"]},
            }
        )
        fp_before = self.store.rules_fingerprint()

        # Merge с валидными и невалидными записями + конфликт
        res_merge = self.store.import_rules(
            {
                "schema_version": 1,
                "allowlist_domains": ["new-safe.example", "com", "127.0.0.1"],
                "blocklist_domains": ["existing-safe.example", "new-bad.example"],
                "custom_brands": {
                    "mycorp": ["mycorp.com"],
                    "ab": ["short.example"],
                    "acme": ["acme.org", "bit.ly"],
                },
            },
            mode="merge",
        )
        self.assertEqual(res_merge["summary"]["mode"], "merge")
        self.assertEqual(res_merge["summary"]["added_allowlist"], 1)
        self.assertEqual(res_merge["summary"]["added_blocklist"], 2)
        self.assertEqual(res_merge["summary"]["added_brands"], 1)
        self.assertGreaterEqual(len(res_merge["summary"]["skipped_invalid"]), 4)
        # existing-safe.example был переведён в blocklist (fail-closed)
        self.assertEqual(res_merge["rules"]["allowlist_domains"], ["new-safe.example"])
        self.assertEqual(
            res_merge["rules"]["blocklist_domains"],
            ["existing-bad.example", "existing-safe.example", "new-bad.example"],
        )
        self.assertEqual(
            res_merge["rules"]["custom_brands"],
            {"acme": ["acme.org"], "mycorp": ["mycorp.com", "mycorp.io"]},
        )
        self.assertNotEqual(res_merge["rules"]["fingerprint"], fp_before)

        # Ошибка в режиме replace не должна трогать сохранённые правила
        fp_mid = self.store.rules_fingerprint()
        with self.assertRaises(ValueError):
            self.store.import_rules({"schema_version": 99, "allowlist_domains": []}, mode="replace")
        self.assertEqual(self.store.rules_fingerprint(), fp_mid)

        # Валидный replace
        res_replace = self.store.import_rules(
            {
                "schema_version": 1,
                "allowlist_domains": ["only-safe.example"],
                "blocklist_domains": [],
                "custom_brands": {},
            },
            mode="replace",
        )
        self.assertEqual(res_replace["rules"]["allowlist_domains"], ["only-safe.example"])
        self.assertEqual(res_replace["rules"]["blocklist_domains"], [])
        self.assertEqual(res_replace["rules"]["custom_brands"], {})

    def test_import_rejects_oversized_payload_before_json_loads(self) -> None:
        oversized = b'{"allowlist_domains": ["' + (b"a" * MAX_IMPORT_BYTES) + b'"]}'
        with self.assertRaises(ValueError):
            parse_import_bytes(oversized)
        with self.assertRaises(ValueError):
            self.store.import_rules(oversized, mode="merge")

    def test_export_and_external_mtime_reload(self) -> None:
        self.store.save_rules(
            {
                "allowlist_domains": ["trusted.example"],
                "blocklist_domains": ["blocked.example"],
                "custom_brands": {"mycorp": ["mycorp.io"]},
            }
        )
        exported = self.store.export_rules()
        self.assertEqual(
            set(exported.keys()),
            {"schema_version", "exported_at", "allowlist_domains", "blocklist_domains", "custom_brands"},
        )
        self.assertEqual(exported["allowlist_domains"], ["trusted.example"])

        # Внешнее изменение файла на диске должно подхватиться через st_mtime_ns
        old_fp = self.store.rules_fingerprint()
        updated_doc = {
            "schema_version": 1,
            "updated_at": 1763950000,
            "allowlist_domains": ["trusted.example"],
            "blocklist_domains": ["blocked.example", "external-new.example"],
            "custom_brands": {"mycorp": ["mycorp.io"]},
        }
        self.rules_path.write_text(json.dumps(updated_doc), encoding="utf-8")
        # Гарантируем сдвиг mtime на файловых системах с грубой гранулярностью
        st = os.stat(self.rules_path)
        os.utime(self.rules_path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))

        self.assertTrue(self.store.is_blocklisted("external-new.example"))
        self.assertNotEqual(self.store.rules_fingerprint(), old_fp)


class UserRulesEngineIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.rules_store = UserRulesStore(file_path=self.tmp_dir / "user_rules.json")
        self.storage = ScanStorage(db_path=self.tmp_dir / "scans.db")

    def tearDown(self) -> None:
        self.storage.close()
        self._tmp.cleanup()

    def test_blocklist_target_url_blocks_before_network_fetch(self) -> None:
        self.rules_store.save_rules({"blocklist_domains": ["scam-partner.xyz"]})
        fetch_called = False

        async def fake_fetch(**kwargs):
            nonlocal fetch_called
            fetch_called = True
            return FetchResult(final_url=kwargs["target_url"])

        with patch("backend.scanner.engine.user_rules", self.rules_store):
            report = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://login.scam-partner.xyz/auth"),
                    storage=self.storage,
                    page_fetcher=fake_fetch,
                )
            )

        self.assertFalse(fetch_called)
        self.assertEqual(report.verdict, "CRITICAL")
        self.assertEqual(report.risk_score, 100)
        self.assertEqual(report.recommended_action, "hard_block")
        self.assertTrue(any(f.id == "USER_BLOCKLIST_MATCH" for f in report.findings))
        self.assertTrue(any(c.id == "user_blocklist" and c.status == "fail" for c in report.checks))

    def test_blocklist_after_302_redirect_blocks_without_playwright(self) -> None:
        self.rules_store.save_rules({"blocklist_domains": ["blocked-dest.xyz"]})
        headless_called = False

        async def fake_fetch(**kwargs):
            return FetchResult(
                final_url="https://sub.blocked-dest.xyz/login",
                status_code=200,
                redirect_chain=[
                    "https://bit.ly/promo123",
                    "https://sub.blocked-dest.xyz/login",
                ],
                html_text="<html><body>ok</body></html>",
            )

        async def fake_headless(_url: str):
            nonlocal headless_called
            headless_called = True
            raise AssertionError("Playwright must not run on blocklisted redirect destination")

        with patch("backend.scanner.engine.user_rules", self.rules_store):
            report = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://bit.ly/promo123", enable_headless=True),
                    storage=self.storage,
                    page_fetcher=fake_fetch,
                    headless_inspector=fake_headless,
                )
            )

        self.assertFalse(headless_called)
        self.assertEqual(report.verdict, "CRITICAL")
        self.assertEqual(report.recommended_action, "hard_block")
        self.assertTrue(any(f.id == "USER_BLOCKLIST_MATCH" for f in report.findings))

    def test_allowlist_zeroes_heuristics_and_rep_findings_but_preserves_ssrf(self) -> None:
        self.rules_store.save_rules({"allowlist_domains": ["intranet.company.example"]})

        async def fake_fetch_normal(**kwargs):
            return FetchResult(
                final_url="https://intranet.company.example/login",
                status_code=200,
                redirect_chain=["https://intranet.company.example/login"],
                html_text='<html><body><form action="/auth"><input type="password"></form></body></html>',
                ssl_valid=True,
            )

        async def fake_rep_hit(**kwargs):
            return ReputationResult(
                findings=[
                    Finding(
                        id="REP_OPENPHISH_MATCH",
                        category="reputation",
                        severity="critical",
                        score_impact=85,
                        title="OpenPhish match",
                        description="Simulated FP in feed",
                    )
                ]
            )

        with (
            patch("backend.scanner.engine.user_rules", self.rules_store),
            patch("backend.scanner.engine.check_domain_reputation", side_effect=fake_rep_hit),
        ):
            report = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://intranet.company.example/login"),
                    storage=self.storage,
                    page_fetcher=fake_fetch_normal,
                )
            )

        self.assertEqual(report.verdict, "SAFE")
        self.assertEqual(report.risk_score, 0)
        self.assertEqual(report.recommended_action, "allow")
        self.assertEqual(report.findings, [])
        self.assertTrue(any(c.id == "user_allowlist" and c.status == "pass" for c in report.checks))

        # Инвариант безопасности: SSRF-блок не отключается Allowlist-ом
        async def fake_fetch_ssrf(**kwargs):
            return FetchResult(
                final_url="https://intranet.company.example/redir",
                status_code=302,
                redirect_chain=["https://intranet.company.example/redir"],
                ssrf_redirect_blocked="http://169.254.169.254/latest/meta-data/",
                error="SSRF blocked",
            )

        with (
            patch("backend.scanner.engine.user_rules", self.rules_store),
            patch("backend.scanner.engine.check_domain_reputation", return_value=ReputationResult()),
        ):
            ssrf_report = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://intranet.company.example/redir", force_rescan=True),
                    storage=self.storage,
                    page_fetcher=fake_fetch_ssrf,
                )
            )

        self.assertNotEqual(ssrf_report.verdict, "SAFE")
        self.assertTrue(any(f.id == "NET_SSRF_REDIRECT_BLOCKED" for f in ssrf_report.findings))

    def test_custom_brands_detection_strict_token_matching_and_dom_title(self) -> None:
        self.rules_store.save_rules(
            {
                "custom_brands": {
                    "mycorp": ["mycorp.io"],
                    "portal": ["portal.example.org"],
                    "google": ["google-internal.example.org"],
                }
            }
        )

        with patch("backend.user_rules.user_rules", self.rules_store):
            # 1. Встроенный бренд google не затирается пользовательским доменом
            eff = get_effective_brands_map()
            self.assertIn("google.com", eff["google"])
            self.assertIn("google-internal.example.org", eff["google"])

            # 2. Комбосквоттинг mycorp-login.xyz детектится с пометкой [пользовательский]
            res_phish = analyze_url(
                "https://mycorp-login.xyz/signin",
                "https://mycorp-login.xyz/signin",
                ["https://mycorp-login.xyz/signin"],
            )
            self.assertEqual(res_phish.impersonated_brand, "mycorp")
            self.assertTrue(any(f.id == "URL_BRAND_COMBOSQUATTING" for f in res_phish.findings))
            self.assertTrue(any("[пользовательский]" in f.evidence for f in res_phish.findings))

            # 3. Официальный домен mycorp.io не вызывает FP
            res_official = analyze_url(
                "https://login.mycorp.io/",
                "https://login.mycorp.io/",
                ["https://login.mycorp.io/"],
            )
            self.assertEqual(res_official.impersonated_brand, "")

            # 4. Строгий токенный матчинг: 'portal' (>= 6 симв.) НЕ даёт FP внутри чужого слова 'transportal'
            res_substring = analyze_url(
                "https://transportal.example.net/",
                "https://transportal.example.net/",
                ["https://transportal.example.net/"],
            )
            self.assertEqual(res_substring.impersonated_brand, "")

            # 5. DOM analyzer ловит упоминание пользовательского бренда в <title> на чужом домене с формой входа
            dom_res = analyze_dom(
                final_url="https://evil-login.xyz/",
                html_text=(
                    "<html><head><title>MyCorp Sign In</title></head>"
                    '<body><form action="/steal"><input type="password" name="p"></form></body></html>'
                ),
                unpacked_fragments=[],
                all_scripts_text=[],
                is_trusted_domain=False,
            )
            self.assertTrue(
                any(f.id == "DOM_TITLE_BRAND_MISMATCH" for f in dom_res.findings),
                f"Expected DOM_TITLE_BRAND_MISMATCH, got {[f.id for f in dom_res.findings]}",
            )

    def test_rules_change_invalidates_scan_storage_cache(self) -> None:
        async def fake_fetch(**kwargs):
            return FetchResult(
                final_url=kwargs["target_url"],
                status_code=200,
                redirect_chain=[kwargs["target_url"]],
                html_text="<html><body>Hello world</body></html>",
                ssl_valid=True,
            )

        with (
            patch("backend.scanner.engine.user_rules", self.rules_store),
            patch("backend.scanner.engine.check_domain_reputation", return_value=ReputationResult()),
        ):
            r1 = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://cache-test.example/page"),
                    storage=self.storage,
                    page_fetcher=fake_fetch,
                )
            )
            self.assertEqual(r1.verdict, "SAFE")
            self.assertFalse(r1.cached)

            # Повторный запрос с теми же правилами попадает в кэш
            r2 = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://cache-test.example/page"),
                    storage=self.storage,
                    page_fetcher=fake_fetch,
                )
            )
            self.assertTrue(r2.cached)

            # Добавляем домен в blocklist -> ключ кэша меняется -> мгновенный CRITICAL без force_rescan
            self.rules_store.save_rules({"blocklist_domains": ["cache-test.example"]})
            r3 = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://cache-test.example/page"),
                    storage=self.storage,
                    page_fetcher=fake_fetch,
                )
            )
            self.assertFalse(r3.cached)
            self.assertEqual(r3.verdict, "CRITICAL")
            self.assertTrue(any(f.id == "USER_BLOCKLIST_MATCH" for f in r3.findings))


if __name__ == "__main__":
    unittest.main()
