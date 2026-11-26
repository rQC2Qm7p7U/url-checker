from __future__ import annotations

import asyncio
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.helpers import run_static_pipeline as _run_static_pipeline

from backend.analyzers.dom_analyzer import analyze_dom
from backend.analyzers.js_analyzer import analyze_js
from backend.analyzers.scorer import compute_contextual_risk
from backend.analyzers.url_analyzer import (
    analyze_url,
    get_public_suffix,
    get_registrable_domain,
    is_trusted_hostname,
)
from backend.analyzers.web3_analyzer import analyze_web3
from backend.fetcher import FetchResult, SSRFBlockedError, validate_and_resolve_url
from backend.main import (
    API_TOKEN,
    execute_scan,
    is_allowed_host,
    is_allowed_origin,
    storage,
    verify_api_request_security,
)
from backend.models import DomStats, NetworkInfo, ScanReport, ScanRequest
from backend.storage import ScanStorage, build_cache_key
from backend.unpacker import unpack_content


class TestReputationAndFeeds(unittest.TestCase):
    # =========================================================================
    # 5. Быстрый тест сетевой ошибки (UNKNOWN) без ожидания DNS-таймаута
    # =========================================================================
    def test_network_error_returns_unknown_verdict_and_young_domain_boost(self) -> None:
        fake_failed_fetch = FetchResult(
            final_url="https://unreachable-domain.example/about",
            error="Не удалось разрешить DNS для 'unreachable-domain.example'",
        )
        with patch("backend.main.safe_fetch_page", return_value=fake_failed_fetch):
            rep_unreachable = asyncio.run(
                execute_scan(
                    ScanRequest(
                        url="https://unreachable-domain.example/about",
                        force_rescan=True,
                    )
                )
            )
            self.assertEqual(rep_unreachable.verdict, "UNKNOWN")

        rep_young = asyncio.run(
            execute_scan(
                ScanRequest(
                    url="http://127.0.0.1:8000/demo/safe-page",
                    rendered_html="<html><body><p>Portal login</p><form><input type='password'></form></body></html>",
                    simulated_domain_age_days=3,
                    force_rescan=True,
                )
            )
        )
        self.assertEqual(rep_young.verdict, "CRITICAL")
        self.assertIn("REP_NEWLY_REGISTERED_DOMAIN", {f.id for f in rep_young.findings})
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", {f.id for f in rep_young.findings})

    # =========================================================================
    # 20. Тесты автообновляемых баз (Tranco Top-10k, OpenPhish, URLhaus) и динамического доверия (RDAP >= 365 дн.)
    # =========================================================================
    def test_intel_feeds_tranco_blocklists_and_established_domain_damping(self) -> None:
        import io
        import stat
        import zipfile
        from backend.intel_feeds import (
            IntelFeedsManager,
            _write_text_atomic_0600,
            intel_feeds,
            parse_threat_url_feed_text,
            parse_tranco_zip_bytes,
        )

        # 1) Парсер Tranco ZIP исключает UGC/туннели/сокращатели и сохраняет чистые домены
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "top-1m.csv",
                "1,nytimes.com\n2,github.io\n3,docs.google.com\n4,booking.com\n5,bit.ly\n6,vercel.app\n",
            )
        parsed_tranco = parse_tranco_zip_bytes(zbuf.getvalue(), limit=100)
        self.assertEqual(parsed_tranco, ["nytimes.com", "booking.com"])

        # 2) Персистентность с правами 0600 + загрузка в изолированный менеджер
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = IntelFeedsManager(data_dir=Path(tmpdir))
            _write_text_atomic_0600(mgr.tranco_path, "\n".join(parsed_tranco) + "\n")
            _write_text_atomic_0600(
                mgr.openphish_path,
                "\n".join(parse_threat_url_feed_text("# comment\nhttps://evil-phish-live.org/login\n")) + "\n",
            )
            _write_text_atomic_0600(
                mgr.urlhaus_path,
                "\n".join(parse_threat_url_feed_text("https://malware-drop.net/payload.exe\n")) + "\n",
            )
            self.assertEqual(stat.S_IMODE(mgr.tranco_path.stat().st_mode), 0o600)
            mgr.load_from_disk()

            # Apex / www / m домена из Tranco доверенные, но произвольный поддомен и UGC — НЕТ
            self.assertTrue(mgr.is_tranco_reputable_host("www.nytimes.com", "nytimes.com"))
            self.assertTrue(mgr.is_tranco_reputable_host("booking.com", "booking.com"))
            self.assertFalse(mgr.is_tranco_reputable_host("attacker-sub.nytimes.com", "nytimes.com"))
            self.assertFalse(mgr.is_tranco_reputable_host("docs.google.com", "google.com"))
            self.assertFalse(mgr.is_tranco_reputable_host("evil.github.io", "github.io"))

            self.assertEqual(
                mgr.check_threat_feeds(["https://evil-phish-live.org/login"]),
                ("openphish", "https://evil-phish-live.org/login"),
            )
            self.assertEqual(
                mgr.check_threat_feeds(["https://malware-drop.net/payload.exe"]),
                ("urlhaus", "https://malware-drop.net/payload.exe"),
            )

        # 3) Сквозная проверка OpenPhish/URLhaus через execute_scan -> CRITICAL (90+)
        orig_tranco = intel_feeds._tranco_domains
        orig_op = intel_feeds._openphish_urls
        orig_uh = intel_feeds._urlhaus_urls
        try:
            intel_feeds.set_in_memory_feeds(
                tranco_domains={"nytimes.com"},
                openphish_urls={"https://active-openphish-demo.org/auth"},
                urlhaus_urls={"https://active-urlhaus-demo.org/drop"},
            )
            self.assertTrue(is_trusted_hostname("www.nytimes.com"))
            self.assertFalse(is_trusted_hostname("random-sub.nytimes.com"))

            fake_ok_page = FetchResult(
                final_url="https://active-openphish-demo.org/auth",
                status_code=200,
                content_type="text/html; charset=utf-8",
                ip_address="93.184.216.34",
                ssl_valid=True,
                html_text="<html><body><p>Welcome</p></body></html>",
            )
            with patch("backend.main.safe_fetch_page", return_value=fake_ok_page):
                rep_op = asyncio.run(
                    execute_scan(ScanRequest(url="https://active-openphish-demo.org/auth", force_rescan=True))
                )
                self.assertEqual(rep_op.verdict, "CRITICAL")
                self.assertIn("REP_OPENPHISH_MATCH", {f.id for f in rep_op.findings})
        finally:
            intel_feeds._tranco_domains = orig_tranco
            intel_feeds._openphish_urls = orig_op
            intel_feeds._urlhaus_urls = orig_uh

        # 4) Динамическое доверие по возрасту домена (RDAP >= 365 дн. + валидный SSL):
        # 4a. Обычный 3-летний сайт малого бизнеса с формой входа и SPA data-URI -> SAFE (<= 15)
        old_legit_fetch = FetchResult(
            final_url="https://local-clinic-portal.org/login",
            status_code=200,
            content_type="text/html; charset=utf-8",
            ip_address="93.184.216.34",
            ssl_valid=True,
            html_text=(
                "<html><head><title>Local Clinic Portal</title></head>"
                "<body><form action='/login'><input type='password'></form>"
                '<script src="data:application/javascript;base64,Y29uc29sZS5sb2coIm9rIik7"></script>'
                "</body></html>"
            ),
            inline_scripts=['video.requestFullScreen();'],
        )
        with patch("backend.main.safe_fetch_page", return_value=old_legit_fetch):
            rep_old_ok = asyncio.run(
                execute_scan(
                    ScanRequest(
                        url="https://local-clinic-portal.org/login",
                        simulated_domain_age_days=1095,
                        force_rescan=True,
                    )
                )
            )
            self.assertEqual(rep_old_ok.verdict, "SAFE")
            self.assertLessEqual(rep_old_ok.risk_score, 15)

        # 4b. Тот же 3-летний сайт, но ВЗЛОМАННЫЙ (содержит ClickFix или Web3-дрейнер) -> CRITICAL (без смягчения!)
        old_hacked_fetch = FetchResult(
            final_url="https://local-clinic-portal.org/promo",
            status_code=200,
            content_type="text/html; charset=utf-8",
            ip_address="93.184.216.34",
            ssl_valid=True,
            html_text="<html><body><p>Press Win + R, then Ctrl + V: powershell.exe -w hidden -enc SUVYIA==</p></body></html>",
        )
        with patch("backend.main.safe_fetch_page", return_value=old_hacked_fetch):
            rep_old_hacked = asyncio.run(
                execute_scan(
                    ScanRequest(
                        url="https://local-clinic-portal.org/promo",
                        simulated_domain_age_days=1095,
                        force_rescan=True,
                    )
                )
            )
            self.assertEqual(rep_old_hacked.verdict, "CRITICAL")
            self.assertIn("DOM_CLICKFIX_TEXT_LURE", {f.id for f in rep_old_hacked.findings})

    # =========================================================================
    # 21. Тесты MetaMask Web3-фида, возраста TLS-сертификата и приватных пассивных онлайн-проверок
    # =========================================================================
    def test_metamask_feed_tls_cert_age_and_privacy_safe_online_enrichment(self) -> None:
        from backend.intel_feeds import intel_feeds, parse_metamask_phishing_json
        from backend.reputation import (
            check_domain_reputation,
            is_safe_for_external_reputation_lookup,
            sanitize_url_for_external_api,
        )

        # 1) MetaMask eth-phishing-detect парсинг и сквозной детект
        mm_parsed = parse_metamask_phishing_json(
            '{"blacklist": ["fake-metamask-claim.xyz", "drainer-mint.top", "not a domain"]}'
        )
        self.assertEqual(mm_parsed, ["fake-metamask-claim.xyz", "drainer-mint.top"])

        orig_mm = intel_feeds._metamask_domains
        try:
            intel_feeds.set_in_memory_feeds(metamask_domains={"fake-metamask-claim.xyz"})
            fake_mm_fetch = FetchResult(
                final_url="https://app.fake-metamask-claim.xyz/claim",
                status_code=200,
                content_type="text/html; charset=utf-8",
                ip_address="93.184.216.34",
                ssl_valid=True,
                html_text="<html><body><p>Loading...</p></body></html>",
            )
            with patch("backend.main.safe_fetch_page", return_value=fake_mm_fetch):
                rep_mm = asyncio.run(
                    execute_scan(ScanRequest(url="https://app.fake-metamask-claim.xyz/claim", force_rescan=True))
                )
                self.assertEqual(rep_mm.verdict, "CRITICAL")
                self.assertIn("REP_METAMASK_WEB3_PHISHING", {f.id for f in rep_mm.findings})
        finally:
            intel_feeds._metamask_domains = orig_mm

        # 2) Защита приватности: локальные хосты и секреты в query-параметрах НЕ утекают во внешние API
        for private_host in ("localhost", "printer.local", "wiki.internal", "corp.lan", "192.168.1.10"):
            self.assertFalse(is_safe_for_external_reputation_lookup(private_host))
        self.assertTrue(is_safe_for_external_reputation_lookup("unknown-site.org"))

        sanitized = sanitize_url_for_external_api(
            "https://user:pass@example.org/reset?token=SUPER_SECRET&usp=sharing#section1"
        )
        self.assertEqual(sanitized, "https://example.org/reset")
        self.assertNotIn("SUPER_SECRET", sanitized)
        self.assertNotIn("user:pass", sanitized)

        # 3) Возраст TLS-сертификата (notBefore):
        # 3a. Чистый сайт со свежим автопродлённым Let's Encrypt (12ч) без формы пароля -> SAFE (0 ложных!)
        clean_fresh_cert = FetchResult(
            final_url="https://indie-blog-site.org/post",
            status_code=200,
            content_type="text/html; charset=utf-8",
            ip_address="93.184.216.34",
            ssl_valid=True,
            ssl_cert_age_hours=12,
            html_text="<html><body><h1>My Travel Blog</h1><p>Hello world.</p></body></html>",
        )
        with patch("backend.main.safe_fetch_page", return_value=clean_fresh_cert):
            rep_clean_cert = asyncio.run(
                execute_scan(ScanRequest(url="https://indie-blog-site.org/post", force_rescan=True))
            )
            self.assertEqual(rep_clean_cert.verdict, "SAFE")
            self.assertEqual(rep_clean_cert.risk_score, 0)

        # 3b. Недоверенный сайт с формой пароля и свежим сертификатом (12ч) при скрытом RDAP -> DANGEROUS
        phish_fresh_cert = FetchResult(
            final_url="https://fresh-login-portal.org/auth",
            status_code=200,
            content_type="text/html; charset=utf-8",
            ip_address="93.184.216.34",
            ssl_valid=True,
            ssl_cert_age_hours=12,
            html_text="<html><body><form><input type='password'></form></body></html>",
        )
        with patch("backend.main.safe_fetch_page", return_value=phish_fresh_cert):
            rep_phish_cert = asyncio.run(
                execute_scan(ScanRequest(url="https://fresh-login-portal.org/auth", force_rescan=True))
            )
            cert_ids = {f.id for f in rep_phish_cert.findings}
            self.assertIn("NET_FRESH_TLS_CERT", cert_ids)
            self.assertIn("COMPOUND_CREDENTIAL_PHISHING", cert_ids)
            self.assertIn(rep_phish_cert.verdict, {"DANGEROUS", "CRITICAL"})

        # 4) Пассивные онлайн-проверки (VirusTotal + URLScan) запускаются параллельно и не сливают query
        with patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "demo-vt-key"}, clear=False), patch(
            "backend.reputation._sync_query_rdap_domain_age", return_value=None
        ), patch(
            "backend.reputation._sync_check_virustotal_domain", return_value=(5, 1)
        ) as mock_vt, patch(
            "backend.reputation._sync_check_urlscan_domain", return_value=True
        ) as mock_us:
            rep_online = asyncio.run(
                check_domain_reputation(
                    final_url="https://suspicious-online-target.org/path?secret=123",
                    enable_network_reputation=True,
                )
            )
            online_ids = {f.id for f in rep_online.findings}
            self.assertIn("REP_VIRUSTOTAL_MALICIOUS", online_ids)
            self.assertIn("REP_URLSCAN_MALICIOUS", online_ids)
            # Проверяем, что в VT и URLScan передавался строго домен (без пути и ?secret=123!)
            mock_vt.assert_called_once_with("suspicious-online-target.org", "demo-vt-key")
            mock_us.assert_called_once_with("suspicious-online-target.org", "")

    # =========================================================================
    # 23. Тесты локального хранилища API-ключей (права 0600, маскировка и Native RPC)
    # =========================================================================
    def test_secrets_store_api_keys_0600_masking_and_native_rpc(self) -> None:
        import stat
        from backend.native_host import handle_native_request
        from backend.secrets_store import ApiSecretsStore

        with tempfile.TemporaryDirectory() as tmpdir:
            keys_file = Path(tmpdir) / "api_keys.json"
            store = ApiSecretsStore(file_path=keys_file)
            store.set_key("virustotal_api_key", "vt_super_secret_key_9988")
            self.assertEqual(stat.S_IMODE(keys_file.stat().st_mode), 0o600)
            self.assertEqual(store.get_key("virustotal_api_key"), "vt_super_secret_key_9988")

            st = store.status()
            self.assertTrue(st["virustotal_api_key"]["configured"])
            self.assertEqual(st["virustotal_api_key"]["masked"], "••••9988")
            # Открытый ключ НИКОГДА не возвращается в status()
            self.assertNotIn("vt_super_secret_key_9988", str(st))

            store.delete_key("virustotal_api_key")
            self.assertFalse(store.status()["virustotal_api_key"]["configured"])

            with self.assertRaises(ValueError):
                store.set_key("unknown_key_id", "abc123")

        # Сквозная проверка через Native Host RPC (изолировано в _TEST_DATA_DIR)
        set_r = asyncio.run(
            handle_native_request(
                {"id": "k1", "action": "set_api_key", "payload": {"key_id": "urlscan_api_key", "value": "us_demo_1234"}}
            )
        )
        self.assertTrue(set_r["ok"])
        self.assertEqual(set_r["data"]["urlscan_api_key"]["masked"], "••••1234")

        del_r = asyncio.run(
            handle_native_request(
                {"id": "k2", "action": "delete_api_key", "payload": {"key_id": "urlscan_api_key"}}
            )
        )
        self.assertTrue(del_r["ok"])
        self.assertFalse(del_r["data"]["urlscan_api_key"]["configured"])

        # Проверка парсера официального CSV URLhaus (recent.csv) и приоритета online-записей
        from backend.intel_feeds import parse_urlhaus_csv_text
        sample_csv = (
            "# URLhaus Database Dump\n"
            "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
            '"1","2026-11-19","http://offline-old.example/a.exe","offline","","malware_download","","","rep"\n'
            '"2","2026-11-19","https://active-drop.example/b.exe","online","","malware_download","","","rep"\n'
        )
        parsed_uh = parse_urlhaus_csv_text(sample_csv, limit=10)
        self.assertEqual(parsed_uh[0], "https://active-drop.example/b.exe")
        self.assertIn("http://offline-old.example/a.exe", parsed_uh)

    # =========================================================================
    # 24. Тесты лимитера VirusTotal (4/мин, 500/день, 15.5K/мес), 429 и verify_virustotal_key
    # =========================================================================
    def test_virustotal_quota_limiter_and_verify(self) -> None:
        import io
        import json
        import stat
        import urllib.error
        from backend import reputation
        from backend.native_host import handle_native_request
        from backend.reputation import VirusTotalQuotaLimiter

        with tempfile.TemporaryDirectory() as tmpdir:
            qfile = Path(tmpdir) / "vt_quota.json"
            # 1) Минутный лимит (4/мин), суточный (5/день для теста) и месячный (6/мес для теста)
            limiter = VirusTotalQuotaLimiter(
                file_path=qfile,
                per_minute_limit=4,
                daily_limit=5,
                monthly_limit=6,
                minute_window_seconds=60.0,
            )
            t0 = 1795000000.0  # Фиксированный UTC-timestamp
            for i in range(4):
                ok, reason = limiter.try_acquire(now=t0 + i)
                self.assertTrue(ok, f"Request {i+1} should succeed")
                self.assertEqual(reason, "")
            # Права на файл квоты строго 0600
            self.assertEqual(stat.S_IMODE(qfile.stat().st_mode), 0o600)

            # 5-й запрос в ту же минуту блокируется по minute_limit
            ok5, reason5 = limiter.try_acquire(now=t0 + 10)
            self.assertFalse(ok5)
            self.assertEqual(reason5, "minute_limit")

            # Перезагрузка с диска сохраняет счётчики
            reloaded = VirusTotalQuotaLimiter(
                file_path=qfile,
                per_minute_limit=4,
                daily_limit=5,
                monthly_limit=6,
                minute_window_seconds=60.0,
            )
            ok5_r, reason5_r = reloaded.try_acquire(now=t0 + 20)
            self.assertFalse(ok5_r)
            self.assertEqual(reason5_r, "minute_limit")

            # Через 61 секунду минутное окно очищается -> 5-й запрос за день проходит
            ok_after_min, _ = reloaded.try_acquire(now=t0 + 65)
            self.assertTrue(ok_after_min)
            # 6-й запрос за тот же день упирается в daily_limit
            ok_day_cap, reason_day = reloaded.try_acquire(now=t0 + 130)
            self.assertFalse(ok_day_cap)
            self.assertEqual(reason_day, "daily_limit")

            # На следующий UTC-день суточный лимит сбрасывается, 6-й запрос за месяц проходит
            ok_next_day, _ = reloaded.try_acquire(now=t0 + 86400)
            self.assertTrue(ok_next_day)
            # 7-й запрос в том же месяце упирается в monthly_limit
            ok_month_cap, reason_month = reloaded.try_acquire(now=t0 + 86500)
            self.assertFalse(ok_month_cap)
            self.assertEqual(reason_month, "monthly_limit")

            # Через 35 дней (следующий месяц) лимиты снова сбрасываются
            ok_next_month, _ = reloaded.try_acquire(now=t0 + 35 * 86400)
            self.assertTrue(ok_next_month)

            # Cooldown после HTTP 429
            reloaded.note_rate_limited(60.0, now=t0 + 35 * 86400)
            ok_cd, reason_cd = reloaded.try_acquire(now=t0 + 35 * 86400 + 10)
            self.assertFalse(ok_cd)
            self.assertTrue(reason_cd.startswith("cooldown_"))

            # 2) Проверка _sync_check_virustotal_domain: кэш не тратит квоту, 429 не кэшируется
            test_limiter = VirusTotalQuotaLimiter(file_path=Path(tmpdir) / "vt_q2.json")

            class _FakeResp:
                def __init__(self, payload: dict, status: int = 200):
                    self.status = status
                    self._body = json.dumps(payload).encode("utf-8")

                def read(self, _n: int = -1) -> bytes:
                    return self._body

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            reputation._VT_CACHE.clear()
            with patch.object(reputation, "vt_quota", test_limiter), patch.object(
                reputation._SAFE_URL_OPENER,
                "open",
                return_value=_FakeResp({"data": {"attributes": {"last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 60}}}}),
            ) as mock_open:
                r1 = reputation._sync_check_virustotal_domain("vt-test-domain.example", "vt-secret-key")
                r2 = reputation._sync_check_virustotal_domain("vt-test-domain.example", "vt-secret-key")
                self.assertEqual(r1, (4, 1))
                self.assertEqual(r2, (4, 1))
                # Второй запрос обслужен из кэша -> ровно 1 сетевой вызов и 1 единица квоты
                self.assertEqual(mock_open.call_count, 1)
                self.assertEqual(test_limiter.status()["day_used"], 1)

            # При HTTP 429 результат None, включается cooldown, а домен НЕ кэшируется
            err_429 = urllib.error.HTTPError(
                "https://www.virustotal.com/api/v3/domains/rate-limited.example",
                429,
                "Too Many Requests",
                hdrs={},
                fp=io.BytesIO(b'{"error":{"message":"Quota exceeded"}}'),
            )
            self.addCleanup(err_429.close)
            with patch.object(reputation, "vt_quota", test_limiter), patch.object(
                reputation._SAFE_URL_OPENER, "open", side_effect=err_429
            ):
                r429 = reputation._sync_check_virustotal_domain("rate-limited.example", "vt-secret-key")
                self.assertIsNone(r429)
                self.assertNotIn("rate-limited.example", reputation._VT_CACHE)
                self.assertGreater(test_limiter.status()["cooldown_remaining_sec"], 0)

            # 3) Проверка verify_virustotal_key + Native Host RPC (test_api_key и get_api_keys_status)
            test_limiter3 = VirusTotalQuotaLimiter(file_path=Path(tmpdir) / "vt_q3.json")
            with patch.object(reputation, "vt_quota", test_limiter3), patch.object(
                reputation._SAFE_URL_OPENER,
                "open",
                return_value=_FakeResp({"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70}}}}),
            ), patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "vt_live_test_key_5555"}, clear=False):
                rpc_res = asyncio.run(
                    handle_native_request({"id": "vt1", "action": "test_api_key", "payload": {"key_id": "virustotal_api_key"}})
                )
                self.assertTrue(rpc_res["ok"])
                self.assertTrue(rpc_res["data"]["valid"])
                self.assertIn("70 движков", rpc_res["data"]["message"])
                self.assertNotIn("vt_live_test_key_5555", rpc_res["data"]["message"])

                st_res = asyncio.run(handle_native_request({"id": "vt2", "action": "get_api_keys_status", "payload": {}}))
                self.assertTrue(st_res["ok"])
                self.assertEqual(st_res["data"]["virustotal_api_key"]["quota"]["day_used"], 1)
                self.assertEqual(st_res["data"]["virustotal_api_key"]["quota"]["minute_limit"], 4)
                self.assertEqual(st_res["data"]["virustotal_api_key"]["quota"]["day_limit"], 500)
                self.assertEqual(st_res["data"]["virustotal_api_key"]["quota"]["month_limit"], 15500)

    # =========================================================================
    # 25. Тесты лимитера URLScan.io (120/мин, 1000/час, 1000/день), 429/403 и verify_urlscan_key
    # =========================================================================
    def test_urlscan_quota_limiter_and_verify(self) -> None:
        import io
        import json
        import stat
        import urllib.error
        from backend import reputation
        from backend.native_host import handle_native_request
        from backend.reputation import UrlScanQuotaLimiter

        with tempfile.TemporaryDirectory() as tmpdir:
            qfile = Path(tmpdir) / "urlscan_quota.json"
            # 1) Минутный (3/мин), часовой (4/час) и суточный (5/день) лимиты + сохранение на диск
            limiter = UrlScanQuotaLimiter(
                file_path=qfile,
                per_minute_limit=3,
                hourly_limit=4,
                daily_limit=5,
                minute_window_seconds=60.0,
            )
            t0 = 1795003200.0  # 00:00:00 UTC ровного часа
            for i in range(3):
                ok, reason = limiter.try_acquire(now=t0 + i)
                self.assertTrue(ok, f"Request {i+1} should succeed")
                self.assertEqual(reason, "")
            self.assertEqual(stat.S_IMODE(qfile.stat().st_mode), 0o600)

            # 4-й запрос в ту же минуту блокируется по minute_limit
            ok4, reason4 = limiter.try_acquire(now=t0 + 10)
            self.assertFalse(ok4)
            self.assertEqual(reason4, "minute_limit")

            # Перезагрузка с диска сохраняет счётчики
            reloaded = UrlScanQuotaLimiter(
                file_path=qfile,
                per_minute_limit=3,
                hourly_limit=4,
                daily_limit=5,
                minute_window_seconds=60.0,
            )
            ok4_r, reason4_r = reloaded.try_acquire(now=t0 + 20)
            self.assertFalse(ok4_r)
            self.assertEqual(reason4_r, "minute_limit")

            # Через 65 сек минутное окно очищается -> 4-й запрос за час проходит
            ok_after_min, _ = reloaded.try_acquire(now=t0 + 65)
            self.assertTrue(ok_after_min)
            # 5-й запрос за тот же час упирается в hourly_limit
            ok_hour_cap, reason_hour = reloaded.try_acquire(now=t0 + 130)
            self.assertFalse(ok_hour_cap)
            self.assertEqual(reason_hour, "hourly_limit")

            # В следующем UTC-часе часовой счётчик сбрасывается -> 5-й запрос за день проходит
            ok_next_hour, _ = reloaded.try_acquire(now=t0 + 3600)
            self.assertTrue(ok_next_hour)
            # 6-й запрос за тот же день упирается в daily_limit
            ok_day_cap, reason_day = reloaded.try_acquire(now=t0 + 3605)
            self.assertFalse(ok_day_cap)
            self.assertEqual(reason_day, "daily_limit")

            # На следующий UTC-день суточный лимит сбрасывается
            ok_next_day, _ = reloaded.try_acquire(now=t0 + 86400)
            self.assertTrue(ok_next_day)

            # Cooldown после HTTP 429
            reloaded.note_rate_limited(60.0, now=t0 + 86400)
            ok_cd, reason_cd = reloaded.try_acquire(now=t0 + 86410)
            self.assertFalse(ok_cd)
            self.assertTrue(reason_cd.startswith("cooldown_"))

            # 2) Проверка _sync_check_urlscan_domain: кэш HTTP 200 не тратит квоту, 429/403/ошибки НЕ кэшируются
            test_limiter = UrlScanQuotaLimiter(file_path=Path(tmpdir) / "us_q2.json")

            class _FakeResp:
                def __init__(self, payload: dict, status: int = 200):
                    self.status = status
                    self._body = json.dumps(payload).encode("utf-8")

                def read(self, _n: int = -1) -> bytes:
                    return self._body

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            reputation._URLSCAN_CACHE.clear()
            malicious_payload = {
                "total": 1,
                "results": [
                    {
                        "page": {"domain": "phish-urlscan.example"},
                        "verdicts": {"overall": {"malicious": True, "score": 100}},
                    }
                ],
            }
            with patch.object(reputation, "urlscan_quota", test_limiter), patch.object(
                reputation._SAFE_URL_OPENER, "open", return_value=_FakeResp(malicious_payload)
            ) as mock_open:
                r1 = reputation._sync_check_urlscan_domain("phish-urlscan.example", "us-secret-key")
                r2 = reputation._sync_check_urlscan_domain("phish-urlscan.example", "us-secret-key")
                self.assertTrue(r1)
                self.assertTrue(r2)
                self.assertEqual(mock_open.call_count, 1)
                self.assertEqual(test_limiter.status()["day_used"], 1)

            # При HTTP 429 результат None, включается cooldown, а домен НЕ кэшируется
            err_429 = urllib.error.HTTPError(
                "https://urlscan.io/api/v1/search/?q=domain%3Arate-limited-us.example&size=5",
                429,
                "Too Many Requests",
                hdrs={},
                fp=io.BytesIO(b'{"message":"Rate limit exceeded"}'),
            )
            self.addCleanup(err_429.close)
            with patch.object(reputation, "urlscan_quota", test_limiter), patch.object(
                reputation._SAFE_URL_OPENER, "open", side_effect=err_429
            ):
                r429 = reputation._sync_check_urlscan_domain("rate-limited-us.example", "")
                self.assertIsNone(r429)
                self.assertNotIn("rate-limited-us.example", reputation._URLSCAN_CACHE)
                self.assertGreater(test_limiter.status()["cooldown_remaining_sec"], 0)

            # При HTTP 403 результат None и домен НЕ кэшируется
            test_limiter_403 = UrlScanQuotaLimiter(file_path=Path(tmpdir) / "us_q403.json")
            err_403 = urllib.error.HTTPError(
                "https://urlscan.io/api/v1/search/?q=domain%3Anew-acc.example&size=5",
                403,
                "Forbidden",
                hdrs={},
                fp=io.BytesIO(b'{"message":"Your account is too new to perform this action"}'),
            )
            self.addCleanup(err_403.close)
            with patch.object(reputation, "urlscan_quota", test_limiter_403), patch.object(
                reputation._SAFE_URL_OPENER, "open", side_effect=err_403
            ):
                r403 = reputation._sync_check_urlscan_domain("new-acc.example", "us_new_acc_key")
                self.assertIsNone(r403)
                self.assertNotIn("new-acc.example", reputation._URLSCAN_CACHE)

                # verify_urlscan_key распознаёт антиспам-карантин 403 и не светит ключ
                ok_new, msg_new = reputation.verify_urlscan_key("us_new_acc_key")
                self.assertFalse(ok_new)
                self.assertIn("карантин", msg_new.lower())
                self.assertNotIn("us_new_acc_key", msg_new)

            # 3) Проверка verify_urlscan_key + Native Host RPC (test_api_key и get_api_keys_status)
            test_limiter3 = UrlScanQuotaLimiter(file_path=Path(tmpdir) / "us_q3.json")
            with patch.object(reputation, "urlscan_quota", test_limiter3), patch.object(
                reputation._SAFE_URL_OPENER,
                "open",
                return_value=_FakeResp({"total": 42, "results": []}),
            ), patch.dict(os.environ, {"URLSCAN_API_KEY": "us_live_test_key_9999"}, clear=False):
                rpc_res = asyncio.run(
                    handle_native_request({"id": "us1", "action": "test_api_key", "payload": {"key_id": "urlscan_api_key"}})
                )
                self.assertTrue(rpc_res["ok"])
                self.assertTrue(rpc_res["data"]["valid"])
                self.assertIn("42 записей", rpc_res["data"]["message"])
                self.assertNotIn("us_live_test_key_9999", rpc_res["data"]["message"])

                st_res = asyncio.run(handle_native_request({"id": "us2", "action": "get_api_keys_status", "payload": {}}))
                self.assertTrue(st_res["ok"])
                self.assertEqual(st_res["data"]["urlscan_api_key"]["quota"]["day_used"], 1)
                self.assertEqual(st_res["data"]["urlscan_api_key"]["quota"]["minute_limit"], 120)
                self.assertEqual(st_res["data"]["urlscan_api_key"]["quota"]["hour_limit"], 1000)
                self.assertEqual(st_res["data"]["urlscan_api_key"]["quota"]["day_limit"], 1000)

    def test_scan_report_checks_pass_fail_skipped_and_serialization(self) -> None:
        from backend.intel_feeds import intel_feeds
        from backend.reputation import api_secrets

        def fake_clean_hop(url: str, max_bytes: int, timeout: float = 5.0):
            return (
                200,
                {"content-type": "text/html; charset=utf-8"},
                b"<html><head><title>Safe</title></head><body><h1>Hello</h1></body></html>",
                "93.184.216.34",
                True,
                None,
            )

        with patch.object(
            intel_feeds,
            "get_loaded_counts",
            return_value={
                "tranco": 1000,
                "openphish": 250,
                "urlhaus": 500,
                "threatfox": 320,
                "scamsniffer": 1500,
                "metamask": 1200,
            },
        ), patch.object(
            intel_feeds,
            "check_threat_feeds_all",
            return_value={"openphish": None, "urlhaus": None},
        ), patch.object(
            intel_feeds,
            "check_threatfox_ioc",
            return_value=None,
        ), patch.object(
            intel_feeds,
            "check_scamsniffer_domain",
            return_value=None,
        ), patch.object(
            intel_feeds,
            "check_web3_phishing_domain",
            return_value=None,
        ), patch.object(
            api_secrets,
            "get_key",
            side_effect=lambda name: {
                "virustotal_api_key": "vt-key",
                "google_safe_browsing_key": "gsb-key",
                "urlscan_api_key": "us-key",
            }.get(name, ""),
        ), patch(
            "backend.reputation._sync_query_rdap_domain_age", return_value=2400
        ), patch(
            "backend.reputation._sync_check_virustotal_domain", return_value=(0, 0)
        ), patch(
            "backend.reputation._sync_check_urlscan_domain", return_value=False
        ), patch(
            "backend.reputation._sync_check_google_safe_browsing", return_value=""
        ), patch(
            "backend.fetcher.HAS_AIODNS", False
        ), patch(
            "backend.fetcher.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ):
            clean_report = asyncio.run(
                execute_scan(
                    ScanRequest(
                        url="https://clean-checks-test.example/",
                        enable_reputation=True,
                        force_rescan=True,
                    ),
                    hop_fetcher=fake_clean_hop,
                )
            )

        clean_map = {c.id: c for c in clean_report.checks}
        for cid in (
            "google_safe_browsing",
            "virustotal",
            "urlscan",
            "urlhaus",
            "threatfox",
            "openphish",
            "scamsniffer",
            "metamask",
            "ssl_tls",
            "domain_age",
            "ssrf_redirects",
            "url_heuristics",
            "dom_phishing",
            "js_exploit",
            "web3_drainer",
        ):
            self.assertIn(cid, clean_map)
            self.assertEqual(clean_map[cid].status, "pass", f"Expected {cid} to pass, got {clean_map[cid]}")
        self.assertEqual(clean_map["headless_sandbox"].status, "skipped")

        # Round-trip serialization via model_dump / from_dict
        reloaded = ScanReport.from_dict(clean_report.model_dump())
        self.assertEqual(len(reloaded.checks), len(clean_report.checks))
        self.assertEqual(reloaded.checks[0].id, clean_report.checks[0].id)

        # Failing reputation checks + missing API keys -> fail / skipped accurately reported
        with patch.object(
            intel_feeds,
            "get_loaded_counts",
            return_value={"tranco": 1000, "openphish": 250, "urlhaus": 500, "metamask": 1200},
        ), patch.object(
            intel_feeds,
            "check_threat_feeds_all",
            return_value={"openphish": None, "urlhaus": "https://evil-checks.example/drop.exe"},
        ), patch.object(
            intel_feeds,
            "check_web3_phishing_domain",
            return_value=None,
        ), patch.object(
            api_secrets,
            "get_key",
            side_effect=lambda name: {"virustotal_api_key": "vt-key"}.get(name, ""),
        ), patch(
            "backend.reputation._sync_query_rdap_domain_age", return_value=5
        ), patch(
            "backend.reputation._sync_check_virustotal_domain", return_value=(6, 2)
        ), patch(
            "backend.reputation._sync_check_urlscan_domain", return_value=True
        ), patch(
            "backend.fetcher.HAS_AIODNS", False
        ), patch(
            "backend.fetcher.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ):
            bad_report = asyncio.run(
                execute_scan(
                    ScanRequest(
                        url="https://evil-checks.example/drop.exe",
                        enable_reputation=True,
                        force_rescan=True,
                    ),
                    hop_fetcher=fake_clean_hop,
                )
            )

        bad_map = {c.id: c for c in bad_report.checks}
        self.assertEqual(bad_map["virustotal"].status, "fail")
        self.assertEqual(bad_map["urlscan"].status, "fail")
        self.assertEqual(bad_map["urlhaus"].status, "fail")
        self.assertEqual(bad_map["domain_age"].status, "fail")
        self.assertEqual(bad_map["openphish"].status, "pass")
        self.assertEqual(bad_map["google_safe_browsing"].status, "skipped")
        self.assertIn("API-ключ", bad_map["google_safe_browsing"].detail)

    # =========================================================================
    # 26. Тесты ScamSniffer, ThreatFox API v1, анти-отравления, поддоменов 4-го уровня,
    #     проверки всей redirect_chain и Round-Robin балансировки DNR (3000)
    # =========================================================================
    def test_scamsniffer_threatfox_subdomains_redirect_chain_and_dnr_round_robin(self) -> None:
        import io
        import json
        import subprocess
        import sys
        import zipfile
        from backend.intel_feeds import (
            IntelFeedsManager,
            intel_feeds,
            parse_scamsniffer_domains_json,
            parse_threatfox_iocs_payload,
        )
        from backend.secrets_store import api_secrets

        # 1) Отсутствие циклических импортов при прямом импорте backend.intel_feeds с нуля
        proc = subprocess.run(
            [sys.executable, "-B", "-c", "import backend.intel_feeds as m; assert 'google.com' in m._EXACT_TRUSTED_HOSTS"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

        # 2) Парсинг ScamSniffer с защитой холодного старта (brands.json + UGC + Tranco)
        raw_ss = json.dumps([
            "inferno-drainer-claim.xyz",
            "pink-ton-airdrop.top:8443",
            "uniswap.org",          # официальный бренд из brands.json -> отфильтрован
            "docs.google.com",      # UGC -> отфильтрован
            "nytimes.com",          # Tranco -> отфильтрован
        ])
        parsed_ss = parse_scamsniffer_domains_json(raw_ss, tranco_domains=frozenset({"nytimes.com"}))
        self.assertEqual(parsed_ss, ["inferno-drainer-claim.xyz", "pink-ton-airdrop.top"])

        # 3) Парсинг ThreatFox API v1 (confidence >= 75, очистка :port, прозрачный ZIP fallback)
        tf_json_obj = {
            "query_status": "ok",
            "data": [
                {"ioc": "https://stealer-gate.monster/panel/gate.php", "ioc_type": "url", "confidence_level": 90},
                {"ioc": "c2.lumma-node.icu:8080", "ioc_type": "domain", "confidence_level": 75},
                {"ioc": "low-conf-noise.xyz", "ioc_type": "domain", "confidence_level": 50},
                {"ioc": "raw.githubusercontent.com", "ioc_type": "domain", "confidence_level": 100},
                {"ioc": "google.com", "ioc_type": "domain", "confidence_level": 100},
                {"ioc": "198.51.100.77:4444", "ioc_type": "ip:port", "confidence_level": 100},
            ],
        }
        tf_urls, tf_doms = parse_threatfox_iocs_payload(json.dumps(tf_json_obj).encode("utf-8"))
        self.assertEqual(tf_urls, ["https://stealer-gate.monster/panel/gate.php"])
        self.assertEqual(tf_doms, ["c2.lumma-node.icu"])

        # Прозрачная распаковка ZIP при PK\x03\x04
        # Прозрачная распаковка ZIP при PK\x03\x04 и GZIP (\x1f\x8b) + восстановление обрезанного JSON (>10 MB)
        import gzip
        from backend.intel_feeds import OPENPHISH_URL, _FEED_OPENER, _download_feed_bytes

        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("threatfox_recent.json", json.dumps(tf_json_obj))
        zip_urls, zip_doms = parse_threatfox_iocs_payload(zbuf.getvalue())
        self.assertEqual(zip_urls, ["https://stealer-gate.monster/panel/gate.php"])
        self.assertEqual(zip_doms, ["c2.lumma-node.icu"])

        gz_bytes = gzip.compress(json.dumps(tf_json_obj, indent=2).encode("utf-8"))
        gz_urls, gz_doms = parse_threatfox_iocs_payload(gz_bytes)
        self.assertEqual(gz_urls, ["https://stealer-gate.monster/panel/gate.php"])
        self.assertEqual(gz_doms, ["c2.lumma-node.icu"])

        # Имитация обрезания pretty-printed JSON прямо на двоеточии внутри объекта ("Expecting value: line ... column ...")
        pretty_tf = json.dumps(tf_json_obj, indent=4)
        cut_idx = pretty_tf.index('"low-conf-noise.xyz"') - 2
        truncated_tf = pretty_tf[:cut_idx]
        salv_urls, salv_doms = parse_threatfox_iocs_payload(truncated_tf.encode("utf-8"))
        self.assertEqual(salv_urls, ["https://stealer-gate.monster/panel/gate.php"])
        self.assertEqual(salv_doms, ["c2.lumma-node.icu"])

        # Проверка _download_feed_bytes с Accept-Encoding: gzip и распаковкой Content-Encoding: gzip
        captured_headers: dict[str, str] = {}

        class _FakeGzipFeedResp:
            status = 200
            headers = {"Content-Encoding": "gzip", "Content-Length": str(len(gz_bytes))}

            def __init__(self, body: bytes) -> None:
                self._fp = io.BytesIO(body)

            def read(self, amt: int = -1) -> bytes:
                return self._fp.read(amt)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _fake_opener_open(req, timeout=8.0):
            captured_headers.update({k.lower(): v for k, v in req.header_items()})
            return _FakeGzipFeedResp(gz_bytes)

        with patch("backend.intel_feeds.validate_and_resolve_url", return_value=(unittest.mock.MagicMock(scheme="https", hostname="openphish.com", path="/feed.txt"), "93.184.216.34")), patch.object(
            _FEED_OPENER, "open", side_effect=_fake_opener_open
        ):
            dl_unpacked = _download_feed_bytes(OPENPHISH_URL, 1024 * 1024)
            self.assertEqual(captured_headers.get("accept-encoding"), "gzip")
            self.assertEqual(json.loads(dl_unpacked.decode("utf-8"))["query_status"], "ok")

        # 4) Без urlhaus_auth_key threatfox НЕ попадает в stale_feeds; с ключом — соблюдает cooldown и маскирует секрет
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = IntelFeedsManager(data_dir=Path(tmpdir))
            with patch.object(api_secrets, "get_key", return_value=""):
                st_no_key = mgr.status()
                self.assertNotIn("threatfox", st_no_key["stale_feeds"])
                self.assertNotIn("urlhaus", st_no_key["stale_feeds"])
                self.assertIn("scamsniffer", st_no_key["stale_feeds"])

            secret_val = "abusech_secret_token_777"
            with patch.object(api_secrets, "get_key", side_effect=lambda k: secret_val if k == "urlhaus_auth_key" else ""):
                st_with_key = mgr.status()
                self.assertIn("threatfox", st_with_key["stale_feeds"])

                # Проверяем порядок плана ("tranco" первым), маскирование ключа и Fair Use cooldown 5 минут
                called_order: list[str] = []

                def fake_download(url: str, max_bytes: int, **kwargs):
                    called_order.append(url)
                    if "tranco" in url:
                        zb = io.BytesIO()
                        with zipfile.ZipFile(zb, "w") as z:
                            rows = "\n".join(f"{i},trusted-{i}.org" for i in range(1, 520))
                            z.writestr("top-1m.csv", rows)
                        return zb.getvalue()
                    if "scamsniffer" in url:
                        # Включаем trusted-1.org, чтобы убедиться, что уже обновлённый на шаге 1 Tranco его отсечёт!
                        items = ["trusted-1.org", *(f"drainer-{i}.xyz" for i in range(120))]
                        return json.dumps(items).encode("utf-8")
                    if "threatfox" in url:
                        raise RuntimeError(f"Upstream error with key={secret_val}")
                    if "openphish" in url:
                        return ("\n".join(f"https://phish-{i}.top/login" for i in range(10))).encode("utf-8")
                    if "urlhaus" in url:
                        return ("\n".join(f'"1","2026-11-20","https://uh-{i}.icu/a.exe","online"' for i in range(10))).encode("utf-8")
                    if "MetaMask" in url:
                        return json.dumps({"blacklist": [f"mm-{i}.cfd" for i in range(120)]}).encode("utf-8")
                    return b""

                with patch("backend.intel_feeds._download_feed_bytes", side_effect=fake_download):
                    mgr.refresh_stale_feeds_sync(force=True)
                    self.assertTrue(called_order[0].startswith("https://tranco-list.eu/"))
                    self.assertIsNone(mgr.check_scamsniffer_domain("trusted-1.org", "trusted-1.org"))
                    self.assertEqual(mgr.check_scamsniffer_domain("drainer-5.xyz", "drainer-5.xyz"), "drainer-5.xyz")
                    err_tf = mgr.status()["last_errors"].get("threatfox", "")
                    self.assertIn("***", err_tf)
                    self.assertNotIn(secret_val, err_tf)

                    # Повторный force=True сразу же НЕ дёргает ThreatFox повторно (Fair Use 5 мин)
                    called_order.clear()
                    mgr.refresh_stale_feeds_sync(force=True)
                    self.assertFalse(any("threatfox" in u for u in called_order))

            # 5) Динамическое анти-отравление при чтении + поиск поддоменов 4-го уровня (a.b.evil.com -> b.evil.com)
            mgr.set_in_memory_feeds(
                tranco_domains=set(),
                scamsniffer_domains={"b.evil-drainer.com", "later-tranco.org"},
                threatfox_domains={"sub.c2- redirector.net".replace(" ", "")},
                metamask_domains={"deep.wallet-steal.org"},
            )
            self.assertEqual(
                mgr.check_scamsniffer_domain("a.b.evil-drainer.com", "evil-drainer.com"),
                "b.evil-drainer.com",
            )
            self.assertEqual(
                mgr.check_web3_phishing_domain("x.y.deep.wallet-steal.org", "wallet-steal.org"),
                "deep.wallet-steal.org",
            )
            # Как только later-tranco.org попадает в Tranco — он мгновенно исключается при чтении
            mgr._tranco_domains = frozenset({"later-tranco.org"})
            self.assertIsNone(mgr.check_scamsniffer_domain("later-tranco.org", "later-tranco.org"))

            # 6) Round-Robin балансировка DNR (3000): переполненный OpenPhish не вытесняет Web3/ThreatFox фиды
            mgr.set_in_memory_feeds(
                tranco_domains={"google.com"},
                openphish_urls={f"https://op-flood-{i}.xyz/login" for i in range(4000)},
                urlhaus_urls={"http://198.51.100.99/bin.exe", "https://uh-host-1.icu/bin.exe"},
                threatfox_domains={"tf-c2-host.monster"},
                scamsniffer_domains={"ss-web3-drain.top"},
                metamask_domains={"mm-seed-steal.cfd"},
            )
            dnr_list = mgr.export_dnr_blocklist()
            self.assertEqual(len(dnr_list), 3000)
            self.assertIn("uh-host-1.icu", dnr_list)
            self.assertIn("tf-c2-host.monster", dnr_list)
            self.assertIn("ss-web3-drain.top", dnr_list)
            self.assertIn("mm-seed-steal.cfd", dnr_list)
            self.assertNotIn("198.51.100.99", dnr_list)

        # 7) Сквозная проверка промежуточного хопа в redirect_chain (ThreatFox) и ScamSniffer -> CRITICAL + hard_block
        orig_state = (
            intel_feeds._scamsniffer_domains,
            intel_feeds._threatfox_urls,
            intel_feeds._threatfox_domains,
        )
        try:
            intel_feeds.set_in_memory_feeds(
                scamsniffer_domains={"sub.angel-drainer.xyz"},
                threatfox_domains={"tds-hop.malware-gate.icu"},
            )
            # 7a. Промежуточный TDS-редирект ведёт на безобидный конечный сайт, но перехватывается по redirect_chain
            tds_fetch = FetchResult(
                final_url="https://benign-landing.example/welcome",
                redirect_chain=[
                    "https://promo-link.example/start",
                    "https://node1.tds-hop.malware-gate.icu/jump",
                    "https://benign-landing.example/welcome",
                ],
                status_code=200,
                content_type="text/html; charset=utf-8",
                ip_address="93.184.216.34",
                ssl_valid=True,
                html_text="<html><body><h1>Welcome</h1></body></html>",
            )
            with patch("backend.main.safe_fetch_page", return_value=tds_fetch):
                rep_tf = asyncio.run(
                    execute_scan(ScanRequest(url="https://promo-link.example/start", force_rescan=True))
                )
                self.assertEqual(rep_tf.verdict, "CRITICAL")
                self.assertEqual(rep_tf.recommended_action, "hard_block")
                self.assertIn("REP_THREATFOX_IOC", {f.id for f in rep_tf.findings})

            # 7b. Поддомен 4-го уровня dapp.v2.sub.angel-drainer.xyz ловится ScamSniffer -> CRITICAL + hard_block
            ss_fetch = FetchResult(
                final_url="https://dapp.v2.sub.angel-drainer.xyz/claim",
                redirect_chain=["https://dapp.v2.sub.angel-drainer.xyz/claim"],
                status_code=200,
                content_type="text/html; charset=utf-8",
                ip_address="93.184.216.34",
                ssl_valid=True,
                html_text="<html><body><p>Claim</p></body></html>",
            )
            with patch("backend.main.safe_fetch_page", return_value=ss_fetch):
                rep_ss = asyncio.run(
                    execute_scan(ScanRequest(url="https://dapp.v2.sub.angel-drainer.xyz/claim", force_rescan=True))
                )
                self.assertEqual(rep_ss.verdict, "CRITICAL")
                self.assertEqual(rep_ss.recommended_action, "hard_block")
                self.assertIn("REP_SCAMSNIFFER_WEB3", {f.id for f in rep_ss.findings})
        finally:
            (
                intel_feeds._scamsniffer_domains,
                intel_feeds._threatfox_urls,
                intel_feeds._threatfox_domains,
            ) = orig_state


if __name__ == "__main__":
    unittest.main()
