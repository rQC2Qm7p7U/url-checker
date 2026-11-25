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


class TestSecurityAndTransport(unittest.TestCase):
    # =========================================================================
    # 7. Тесты SSRF-защиты и живого 302 редиректа во внутреннюю сеть
    # =========================================================================
    def test_ssrf_blocks_all_internal_and_obfuscated_ips_and_redirects(self) -> None:
        for bad_url in (
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://0x7f.1/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
        ):
            with self.assertRaises(SSRFBlockedError):
                validate_and_resolve_url(bad_url)

        rep = asyncio.run(
            execute_scan(
                ScanRequest(
                    url="http://127.0.0.1:8000/demo/ssrf-redirect",
                    force_rescan=True,
                )
            )
        )
        self.assertEqual(rep.verdict, "CRITICAL")
        self.assertIn("NET_SSRF_REDIRECT_BLOCKED", {f.id for f in rep.findings})
        self.assertTrue(
            any("[BLOCKED SSRF] http://169.254.169.254" in hop for hop in rep.network.redirect_chain)
        )

    # =========================================================================
    # 8. Прямая проверка SQLite: rendered_html и значения инпутов НЕ сохраняются
    # =========================================================================
    def test_rendered_html_never_stored_in_sqlite(self) -> None:
        secret_input_val = "SUPER_SECRET_PASSWORD_VALUE_998877"
        unique_dom_marker = "UNIQUE_RENDERED_DOM_BODY_MARKER_112233"
        rendered_html = f"""
        <html>
          <body>
            <p>{unique_dom_marker}</p>
            <form action="http://198.51.100.99/steal">
              <input type="password" name="pw" value="{secret_input_val}">
            </form>
          </body>
        </html>
        """
        rep = asyncio.run(
            execute_scan(
                ScanRequest(
                    url="http://127.0.0.1:8000/demo/safe-page",
                    rendered_html=rendered_html,
                    force_rescan=True,
                )
            )
        )
        self.assertEqual(rep.dom_stats.password_inputs, 1)

        conn = sqlite3.connect(str(storage.db_path))
        try:
            rows = conn.execute(
                "SELECT scan_id, target_url, normalized_url, final_url, report_json FROM scans WHERE scan_id = ?",
                (rep.scan_id,),
            ).fetchall()
            self.assertEqual(len(rows), 1)
            for col_val in rows[0]:
                col_str = str(col_val)
                self.assertNotIn(secret_input_val, col_str)
                self.assertNotIn(unique_dom_marker, col_str)
        finally:
            conn.close()

    # =========================================================================
    # 9. Тесты кэша по хэшу DOM и ротации истории SQLite
    # =========================================================================
    def test_storage_rotation_and_dom_hash_cache(self) -> None:
        key1 = build_cache_key("https://example.com", "<html><body>v1</body></html>")
        key2 = build_cache_key("https://example.com", "<html><body>v2</body></html>")
        self.assertNotEqual(key1, key2)
        self.assertTrue(key1.startswith("https://example.com/#cfg:"))
        self.assertIn("|dom:", key1)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "test_history.db"
            with ScanStorage(db_path=db_file, max_rows=5) as store:
                for i in range(10):
                    rep = ScanReport(
                        scan_id=f"id-{i}",
                        target_url=f"https://example.com/{i}",
                        final_url=f"https://example.com/{i}",
                        timestamp="2026-11-18T00:00:00Z",
                        risk_score=10,
                        verdict="SAFE",
                        summary="OK",
                        network=NetworkInfo(status_code=200),
                        findings=[],
                        dom_stats=DomStats(),
                    )
                    store.save_report(f"https://example.com/{i}", rep)

                history = store.list_history(limit=20)
                self.assertEqual(len(history), 5)
                self.assertEqual(history[0].scan_id, "id-9")

    # =========================================================================
    # 10. Тест безопасности локального API (bootstrap закрыт по умолчанию)
    # =========================================================================
    def test_api_security_origin_host_and_bootstrap_disabled_by_default(self) -> None:
        self.assertFalse(is_allowed_origin("null"))
        self.assertFalse(is_allowed_origin("https://evil-attacker.com"))
        self.assertFalse(is_allowed_host("evil-rebind.com:8000"))

        ok_boot, code_boot, _ = verify_api_request_security(
            path="/api/v1/auth-bootstrap",
            method="GET",
            host_header="127.0.0.1:8000",
            origin_header="http://127.0.0.1:8000",
            sec_fetch_site="same-origin",
            client_header="web-dashboard",
            token_header=None,
        )
        self.assertFalse(ok_boot)
        self.assertEqual(code_boot, 403)

        ok_scan, code_scan, _ = verify_api_request_security(
            path="/api/v1/scan",
            method="POST",
            host_header="127.0.0.1:8000",
            origin_header="http://127.0.0.1:8000",
            sec_fetch_site="same-origin",
            client_header="web-dashboard",
            token_header=API_TOKEN,
        )
        self.assertTrue(ok_scan)
        self.assertEqual(code_scan, 200)

    # =========================================================================
    # 11. Тесты защиты от DoS в нормализаторе, SSRF в RDAP и ротации аудит-лога
    # =========================================================================
    def test_security_hardening_dos_rdap_and_log_rotation(self) -> None:
        import time
        from backend.metrics import ScannerMetrics
        from backend.reputation import _RDAP_CACHE, _RDAP_MAX_ENTRIES, _SafeSSRFRedirectHandler, _rdap_cache_put
        from backend.unpacker import normalize_and_fold_js

        # 1) Алгоритмический DoS-тест: 3000 объявлений переменных должны обрабатываться < 0.5 сек (O(N))
        huge_vars_js = "\n".join(f'var v_{i} = "val_{i}";' for i in range(3000)) + "\nconst x = v_1 + v_2;"
        t0 = time.perf_counter()
        normalized, _ = normalize_and_fold_js(huge_vars_js)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.5, f"Нормализация заняла слишком много времени ({elapsed:.2f}s) — риск DoS!")
        self.assertIn("val_1", normalized)

        # 2) RDAP SSRF-редирект блокируется
        handler = _SafeSSRFRedirectHandler()
        with self.assertRaises(SSRFBlockedError):
            handler.redirect_request(None, None, 302, "Found", {}, "http://127.0.0.1:8000/api/v1/history")

        # 3) LRU-кэш RDAP ограничен _RDAP_MAX_ENTRIES
        for idx in range(_RDAP_MAX_ENTRIES + 50):
            _rdap_cache_put(f"domain-{idx}.example", time.time(), 100)
        self.assertLessEqual(len(_RDAP_CACHE), _RDAP_MAX_ENTRIES)

        # 4) Ротация файла аудит-лога по размеру
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "audit.log"
            m = ScannerMetrics(log_path=log_file, max_log_bytes=200)
            rep = ScanReport(
                scan_id="rot-1",
                target_url="https://example.com",
                final_url="https://example.com",
                timestamp="2026-11-19T00:00:00Z",
                risk_score=0,
                verdict="SAFE",
                summary="OK",
                network=NetworkInfo(status_code=200),
                findings=[],
                dom_stats=DomStats(),
            )
            for _ in range(5):
                m.record_scan(rep)
            self.assertTrue(log_file.is_file())
            self.assertTrue(log_file.with_suffix(".log.1").is_file())

    # =========================================================================
    # 12. Тесты 5 ключевых усилений: gzip/zip-bomb/cp1251, UGC на доверенных доменах, HttpOnly cookie + Brute-Force Guard
    # =========================================================================
    def test_top_5_security_hardening_fixes(self) -> None:
        import gzip
        from backend.fetcher import decode_http_body, safe_decompress_body
        from backend.main import (
            SESSION_COOKIE_NAME,
            auth_brute_force_guard,
            session_store,
        )

        # 1) Распаковка gzip + защита от zip-бомбы + декодирование windows-1251
        cp1251_html = "<html><head><meta charset='windows-1251'></head><body>Привет, фишинг!</body></html>".encode("cp1251")
        gz_payload = gzip.compress(cp1251_html)
        decoded = decode_http_body(gz_payload, "text/html", "gzip", max_uncompressed=65536)
        self.assertIn("Привет, фишинг!", decoded)

        # Zip-бомба (10 МБ нулей, сжатых в ~10 КБ) должна жёстко обрезаться до max_uncompressed = 4096 байт
        zip_bomb = gzip.compress(b"A" * (10 * 1024 * 1024))
        bounded = safe_decompress_body(zip_bomb, "gzip", max_uncompressed=4096)
        self.assertEqual(len(bounded), 4096)

        # 2) UGC на доверенном домене (github.com): ClickFix и Web3-дрейнер НЕ пропускаются!
        score_gh, verdict_gh, _, ids_gh = _run_static_pipeline(
            "https://github.com/attacker/fake-tool",
            "<html><body><p>Press Win + R, then Ctrl + V and Enter: powershell.exe -w hidden -enc SUVYIA==</p></body></html>",
            ["contract.setApprovalForAll(attacker, !0);"],
        )
        self.assertEqual(verdict_gh, "CRITICAL")
        self.assertIn("DOM_CLICKFIX_TEXT_LURE", ids_gh)
        self.assertIn("WEB3_DRAINER_APPROVAL", ids_gh)

        # Но легитимная страница github.com/login остаётся SAFE 0
        score_gh_legit, verdict_gh_legit, _, _ = _run_static_pipeline(
            "https://github.com/login",
            "<html><head><title>Sign in to GitHub</title></head><body><form action='/session'><input type='password'></form></body></html>",
        )
        self.assertEqual(verdict_gh_legit, "SAFE")
        self.assertEqual(score_gh_legit, 0)

        # 3) Авторизация через HttpOnly cookie (без X-Scanner-Token в localStorage)
        sid = session_store.create()
        ok_cookie, code_cookie, _ = verify_api_request_security(
            path="/api/v1/scan",
            method="POST",
            host_header="127.0.0.1:8000",
            origin_header="http://127.0.0.1:8000",
            sec_fetch_site="same-origin",
            client_header="web-dashboard",
            token_header=None,
            cookie_header=f"{SESSION_COOKIE_NAME}={sid}",
            client_ip="127.0.0.99",
        )
        self.assertTrue(ok_cookie)
        self.assertEqual(code_cookie, 200)
        session_store.revoke(sid)

        # 4) Защита от подбора токена (brute-force lockout -> 429 после 10 ошибок)
        test_ip = "127.0.0.200"
        auth_brute_force_guard.reset(test_ip)
        for _ in range(10):
            ok_fail, code_fail, _ = verify_api_request_security(
                path="/api/v1/scan",
                method="POST",
                host_header="127.0.0.1:8000",
                origin_header="http://127.0.0.1:8000",
                sec_fetch_site="same-origin",
                client_header="web-dashboard",
                token_header="wrong-token",
                client_ip=test_ip,
            )
            self.assertFalse(ok_fail)
            self.assertEqual(code_fail, 401)

        ok_locked, code_locked, _ = verify_api_request_security(
            path="/api/v1/scan",
            method="POST",
            host_header="127.0.0.1:8000",
            origin_header="http://127.0.0.1:8000",
            sec_fetch_site="same-origin",
            client_header="web-dashboard",
            token_header=API_TOKEN,
            client_ip=test_ip,
        )
        self.assertFalse(ok_locked)
        self.assertEqual(code_locked, 429)
        auth_brute_force_guard.reset(test_ip)

    # =========================================================================
    # 13. Тесты DOM-бомбы (без RecursionError), прямой отдачи .exe/.apk и однократного DNS-резолва
    # =========================================================================
    def test_dom_bomb_direct_malware_and_single_dns_hop(self) -> None:
        from backend.fetcher import detect_direct_binary_malware, safe_fetch_page
        from backend.html_dom import parse_html_document

        # 1) DOM-бомба: 2500 вложенных <div> не вызывают RecursionError!
        deep_html = "<div>" * 2500 + "<p>Deep payload text</p><input type='password'>" + "</div>" * 2500
        doc = parse_html_document(deep_html)
        self.assertIn("Deep payload text", doc.get_text())
        self.assertEqual(len(doc.find_all("input")), 1)

        # 2) Прямая выдача исполняемого бинарника (Content-Type / Content-Disposition)
        self.assertIsNotNone(
            detect_direct_binary_malware("https://dl.example/file", "application/x-msdownload", "")
        )
        self.assertIsNotNone(
            detect_direct_binary_malware(
                "https://dl.example/get",
                "application/octet-stream",
                'attachment; filename="SecurityUpdate.exe"',
            )
        )
        self.assertIsNotNone(
            detect_direct_binary_malware("https://dl.example/app.apk", "application/octet-stream", "")
        )
        self.assertIsNone(
            detect_direct_binary_malware("https://site.example/index.html", "text/html; charset=utf-8", "")
        )

        # Сквозная проверка: сервер отдает application/x-msdownload -> CRITICAL (NET_DIRECT_MALWARE_DOWNLOAD)
        def fake_exe_hop(url: str, max_bytes: int, timeout: float = 5.0):
            return (
                200,
                {
                    "content-type": "application/x-msdownload",
                    "content-disposition": 'attachment; filename="patch.exe"',
                },
                b"",
                "93.184.216.34",
                True,
                None,
            )

        with patch("backend.fetcher.HAS_AIODNS", False), patch(
            "backend.fetcher.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ) as mock_dns:
            rep = asyncio.run(
                execute_scan(
                    ScanRequest(url="https://download-test.example/get-patch", force_rescan=True),
                    hop_fetcher=fake_exe_hop,
                )
            )
            self.assertEqual(rep.verdict, "CRITICAL")
            self.assertGreaterEqual(rep.risk_score, 85)
            self.assertIn("NET_DIRECT_MALWARE_DOWNLOAD", {f.id for f in rep.findings})
            # 3) Проверяем, что на 1 хоп выполнен ровно 1 DNS-запрос (нет дублирующего резолва)
            self.assertEqual(mock_dns.call_count, 1)

    # =========================================================================
    # 14. Тесты изоляции cookie по портам (same-site), прав 0600, лимита BruteForce и целостности кэша
    # =========================================================================
    def test_same_site_port_isolation_atomic_token_and_cache_integrity(self) -> None:
        import stat
        from backend.main import (
            DATA_DIR,
            SESSION_COOKIE_NAME,
            TOKEN_FILE,
            _AuthBruteForceGuard,
            session_store,
        )
        from backend.storage import canonicalize_url

        # 1) Изоляция same-site (соседний локальный порт 127.0.0.1:3000) и требование X-Scanner-Client для cookie
        sid = session_store.create()
        ok_samesite, code_samesite, _ = verify_api_request_security(
            path="/api/v1/history",
            method="GET",
            host_header="127.0.0.1:8000",
            origin_header=None,
            sec_fetch_site="same-site",
            client_header="web-dashboard",
            token_header=None,
            cookie_header=f"{SESSION_COOKIE_NAME}={sid}",
            client_ip="127.0.0.50",
        )
        self.assertFalse(ok_samesite)
        self.assertEqual(code_samesite, 403)

        # Cookie без заголовка X-Scanner-Client: web-dashboard отклоняется (защита от <form>/<img> CSRF)
        ok_nocli, code_nocli, _ = verify_api_request_security(
            path="/api/v1/history",
            method="GET",
            host_header="127.0.0.1:8000",
            origin_header=None,
            sec_fetch_site="same-origin",
            client_header=None,
            token_header=None,
            cookie_header=f"{SESSION_COOKIE_NAME}={sid}",
            client_ip="127.0.0.51",
        )
        self.assertFalse(ok_nocli)
        self.assertEqual(code_nocli, 401)

        # Logout CSRF без X-Scanner-Client блокируется
        ok_logout, code_logout, _ = verify_api_request_security(
            path="/api/v1/auth/logout",
            method="POST",
            host_header="127.0.0.1:8000",
            origin_header="http://127.0.0.1:8000",
            sec_fetch_site="same-origin",
            client_header=None,
            token_header=None,
            cookie_header=f"{SESSION_COOKIE_NAME}={sid}",
            client_ip="127.0.0.52",
        )
        self.assertFalse(ok_logout)
        self.assertEqual(code_logout, 403)
        session_store.revoke(sid)

        # 2) Проверка прав доступа 0700 на DATA_DIR и 0600 на TOKEN_FILE
        if TOKEN_FILE.is_file():
            self.assertEqual(stat.S_IMODE(TOKEN_FILE.stat().st_mode), 0o600)
        if DATA_DIR.is_dir():
            self.assertEqual(stat.S_IMODE(DATA_DIR.stat().st_mode), 0o700)

        # 3) Канонизация URL и разделение ключей кэша по режимам сканирования
        self.assertEqual(canonicalize_url("HTTPS://EXAMPLE.COM:443/Login"), "https://example.com/Login")
        self.assertEqual(canonicalize_url("HTTP://EXAMPLE.COM:80/"), "http://example.com/")
        k_shallow = build_cache_key("https://example.com/", enable_reputation=False, enable_headless=False)
        k_deep = build_cache_key("https://example.com/", enable_reputation=True, enable_headless=True)
        self.assertNotEqual(k_shallow, k_deep)

        # 4) Временные ошибки UNKNOWN не должны возвращаться из кэша SQLite
        with tempfile.TemporaryDirectory() as tmpdir:
            with ScanStorage(db_path=Path(tmpdir) / "cache_test.db") as store:
                unk_report = ScanReport(
                    scan_id="unk-1",
                    target_url="https://flaky.example/",
                    final_url="https://flaky.example/",
                    timestamp="2026-11-19T00:00:00Z",
                    risk_score=0,
                    verdict="UNKNOWN",
                    summary="Network timeout",
                    network=NetworkInfo(fetch_error="Timeout"),
                    findings=[],
                    dom_stats=DomStats(),
                )
                key = build_cache_key("https://flaky.example/")
                store.save_report(key, unk_report)
                self.assertIsNone(store.get_cached_report(key))

        # 5) Лимит отслеживаемых IP в _AuthBruteForceGuard
        bf = _AuthBruteForceGuard(max_tracked_ips=50)
        for i in range(120):
            bf.record_failure(f"10.0.0.{i}")
        self.assertLessEqual(len(bf._failures), 50)

    # =========================================================================
    # 15. Тесты асинхронного DNS (aiodns dual-stack SSRF + таймаут + fallback)
    # =========================================================================
    def test_aiodns_nonblocking_dual_stack_ssrf_and_timeout(self) -> None:
        import time
        import types
        import backend.fetcher as fetcher_mod

        class _FakeRecord:
            def __init__(self, host: str) -> None:
                self.host = host

        # 1) RFC 6761 localhost и публичный литеральный IP (без DNS-запросов)
        for bad_localhost in ("http://localhost/admin", "http://sub.localhost/secret"):
            with self.assertRaises(SSRFBlockedError):
                asyncio.run(fetcher_mod.async_validate_and_resolve_url(bad_localhost))

        parsed_lit, ip_lit = asyncio.run(fetcher_mod.async_validate_and_resolve_url("https://93.184.216.34/page"))
        self.assertEqual(ip_lit, "93.184.216.34")
        self.assertEqual(parsed_lit.hostname, "93.184.216.34")

        # 2) aiodns: публичный dual-stack (A + AAAA) -> возвращает IPv4
        class _PublicDualStackResolver:
            def __init__(self, *args, **kwargs) -> None:
                pass

            async def query(self, host: str, rtype: str):
                if rtype == "A":
                    return [_FakeRecord("93.184.216.34")]
                return [_FakeRecord("2606:2800:220:1:248:1893:25c8:1946")]

        fake_aiodns_pub = types.SimpleNamespace(DNSResolver=_PublicDualStackResolver)
        fetcher_mod._AIODNS_RESOLVERS.clear()
        with patch.object(fetcher_mod, "HAS_AIODNS", True), patch.object(fetcher_mod, "aiodns", fake_aiodns_pub):
            _, resolved_ip = asyncio.run(
                fetcher_mod.async_validate_and_resolve_url("https://dual-stack.example/test")
            )
            self.assertEqual(resolved_ip, "93.184.216.34")

        # 3) aiodns: dual-stack SSRF (публичный A + внутренний IPv6 AAAA ::1) -> ДОЛЖЕН блокироваться!
        class _DualStackSSRFResolver:
            def __init__(self, *args, **kwargs) -> None:
                pass

            async def query(self, host: str, rtype: str):
                if rtype == "A":
                    return [_FakeRecord("93.184.216.34")]
                return [_FakeRecord("::ffff:169.254.169.254")]

        fake_aiodns_ssrf = types.SimpleNamespace(DNSResolver=_DualStackSSRFResolver)
        fetcher_mod._AIODNS_RESOLVERS.clear()
        with patch.object(fetcher_mod, "HAS_AIODNS", True), patch.object(fetcher_mod, "aiodns", fake_aiodns_ssrf):
            with self.assertRaises(SSRFBlockedError):
                asyncio.run(fetcher_mod.async_validate_and_resolve_url("https://ssrf-v6.example/"))

        # 4) aiodns: жёсткий таймаут при зависшем DNS-сервере
        class _SlowResolver:
            def __init__(self, *args, **kwargs) -> None:
                pass

            async def query(self, host: str, rtype: str):
                await asyncio.sleep(1.5)
                return [_FakeRecord("93.184.216.34")]

        fake_aiodns_slow = types.SimpleNamespace(DNSResolver=_SlowResolver)
        fetcher_mod._AIODNS_RESOLVERS.clear()
        with patch.object(fetcher_mod, "HAS_AIODNS", True), patch.object(fetcher_mod, "aiodns", fake_aiodns_slow):
            t0 = time.perf_counter()
            with self.assertRaises(SSRFBlockedError) as ctx:
                asyncio.run(fetcher_mod.async_validate_and_resolve_url("https://tarpit-dns.example/", timeout=0.05))
            self.assertLess(time.perf_counter() - t0, 0.5)
            self.assertIn("Превышен лимит ожидания DNS", str(ctx.exception))

        # 5) Zero-Dependency fallback: жёсткий таймаут через изолированный _DNS_EXECUTOR
        def _slow_getaddrinfo(*args, **kwargs):
            time.sleep(0.3)
            return [(2, 1, 6, "", ("93.184.216.34", 443))]

        with patch.object(fetcher_mod, "HAS_AIODNS", False), patch(
            "backend.fetcher.socket.getaddrinfo",
            side_effect=_slow_getaddrinfo,
        ):
            t0 = time.perf_counter()
            with self.assertRaises(SSRFBlockedError) as ctx_fb:
                asyncio.run(fetcher_mod.async_validate_and_resolve_url("https://tarpit-fb.example/", timeout=0.05))
            self.assertLess(time.perf_counter() - t0, 0.25)
            self.assertIn("Превышен лимит ожидания DNS", str(ctx_fb.exception))

    # =========================================================================
    # 17. Тесты заголовков Cache-Control: no-store, CSP sandbox на /demo/* и гигиены Chrome MV3
    # =========================================================================
    def test_http_headers_no_store_demo_csp_sandbox_and_extension_hygiene(self) -> None:
        import io
        import json
        from backend.main import UrlCheckerHTTPRequestHandler, get_demo_csp

        # 1) Проверка CSP sandbox на /demo/* (opaque origin, без allow-scripts и allow-same-origin)
        csp_attack = get_demo_csp("/demo/phishing-telegram")
        self.assertIn("sandbox", csp_attack)
        self.assertNotIn("allow-scripts", csp_attack)
        self.assertNotIn("allow-same-origin", csp_attack)

        csp_safe = get_demo_csp("/demo/safe-page")
        self.assertIn("sandbox allow-popups", csp_safe)
        self.assertNotIn("allow-scripts", csp_safe)
        self.assertNotIn("allow-same-origin", csp_safe)

        # 2) Прямая проверка HTTP-ответов обработчика (без привязки к TCP-порту)
        class _DummyHandler(UrlCheckerHTTPRequestHandler):
            def __init__(self, path: str, headers_dict: dict[str, str]) -> None:
                self.path = path
                self.headers = headers_dict  # type: ignore[assignment]
                self.client_address = ("127.0.0.1", 55555)
                self.sent_status = 0
                self.sent_headers: dict[str, str] = {}
                self.wfile = io.BytesIO()

            def send_response(self, code: int, message=None) -> None:
                self.sent_status = code

            def send_header(self, keyword: str, value: str) -> None:
                self.sent_headers[keyword.lower()] = value

            def end_headers(self) -> None:
                return

        h_health = _DummyHandler("/api/v1/health", {"Host": "127.0.0.1:8000"})
        h_health.do_GET()
        self.assertEqual(h_health.sent_status, 200)
        self.assertEqual(h_health.sent_headers.get("cache-control"), "no-store")
        self.assertEqual(h_health.sent_headers.get("pragma"), "no-cache")
        from backend.version import APP_VERSION
        health_body = json.loads(h_health.wfile.getvalue().decode("utf-8"))
        self.assertEqual(health_body["version"], APP_VERSION)
        self.assertIn("aiodns", health_body["capabilities"])
        self.assertIn("playwright", health_body["capabilities"])
        self.assertIn("feeds", health_body["capabilities"])

        h_demo = _DummyHandler("/demo/phishing-telegram", {"Host": "127.0.0.1:8000"})
        h_demo.do_GET()
        self.assertEqual(h_demo.sent_status, 200)
        self.assertEqual(h_demo.sent_headers.get("cache-control"), "no-store")
        self.assertIn("sandbox", h_demo.sent_headers.get("content-security-policy", ""))
        self.assertNotIn("allow-scripts", h_demo.sent_headers.get("content-security-policy", ""))

        # 3) Проверка статических инвариантов безопасности расширения Chrome MV3
        ext_dir = Path(__file__).resolve().parent.parent / "chrome_extension"
        manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertNotIn("web_accessible_resources", manifest)
        self.assertIn("nativeMessaging", manifest["permissions"])
        self.assertNotIn("host_permissions", manifest)
        self.assertIn("optional_host_permissions", manifest)

        content_js = (ext_dir / "content.js").read_text(encoding="utf-8")
        self.assertIn("sender.id !== chrome.runtime.id", content_js)
        self.assertIn("[contenteditable]", content_js)
        self.assertIn("MAX_SNAPSHOT_CHARS", content_js)
        self.assertIn("URL_CHECKER_OPEN_DASHBOARD", content_js)

        popup_js = (ext_dir / "popup.js").read_text(encoding="utf-8")
        self.assertNotIn("tokenInput.value = scannerApiToken", popup_js)

    # =========================================================================
    # 18. Тесты Chrome Native Messaging Host (протокол, RPC и установщик)
    # =========================================================================
    def test_native_messaging_host_protocol_and_installer(self) -> None:
        import io
        import stat
        import struct
        from backend.native_host import (
            MAX_NATIVE_INCOMING_BYTES,
            handle_native_request,
            read_native_message,
            write_native_message,
        )
        from install_native_host import (
            HOST_NAME,
            build_native_manifest,
            is_valid_extension_id,
            write_launcher_script,
        )

        # 1) Бинарный фрейминг Native Messaging (<I length + UTF-8 JSON)
        buf = io.BytesIO()
        sample_msg = {"id": "req-1", "action": "health", "payload": {}}
        write_native_message(buf, sample_msg)
        buf.seek(0)
        decoded = read_native_message(buf)
        self.assertEqual(decoded, sample_msg)

        # Отклонение слишком большого входящего пакета
        bad_buf = io.BytesIO(struct.pack("<I", MAX_NATIVE_INCOMING_BYTES + 100))
        with self.assertRaises(ValueError):
            read_native_message(bad_buf)

        # 2) Сквозные RPC-вызовы Native Host: health, demos, scan, get_scan, history, metrics
        h_resp = asyncio.run(handle_native_request({"id": "h1", "action": "health"}))
        self.assertTrue(h_resp["ok"])
        self.assertEqual(h_resp["data"]["mode"], "native-messaging")
        self.assertIn("aiodns", h_resp["data"]["capabilities"])

        d_resp = asyncio.run(handle_native_request({"id": "d1", "action": "demos"}))
        self.assertTrue(d_resp["ok"])
        self.assertGreaterEqual(len(d_resp["data"]), 5)

        s_resp = asyncio.run(
            handle_native_request(
                {
                    "id": "s1",
                    "action": "scan",
                    "payload": {
                        "url": "http://127.0.0.1:8000/demo/phishing-telegram",
                        "force_rescan": True,
                    },
                }
            )
        )
        self.assertTrue(s_resp["ok"])
        self.assertEqual(s_resp["data"]["verdict"], "CRITICAL")

        scan_id = s_resp["data"]["scan_id"]
        g_resp = asyncio.run(handle_native_request({"id": "g1", "action": "get_scan", "payload": {"scan_id": scan_id}}))
        self.assertTrue(g_resp["ok"])
        self.assertEqual(g_resp["data"]["scan_id"], scan_id)

        err_resp = asyncio.run(handle_native_request({"id": "e1", "action": "unknown_cmd"}))
        self.assertFalse(err_resp["ok"])

        # 3) Установщик: валидация ID расширения, манифест и экранирование пробелов/кириллицы в лаунчере
        valid_id = "abcdefghijklmnopabcdefghijklmnop"
        self.assertTrue(is_valid_extension_id(valid_id))
        self.assertFalse(is_valid_extension_id("invalid-id-123"))
        self.assertFalse(is_valid_extension_id("z" * 32))

        with tempfile.TemporaryDirectory() as tmpdir:
            launcher = Path(tmpdir) / "native_host.sh"
            project_with_spaces = Path(tmpdir) / "Папка Проекта URL Checker"
            project_with_spaces.mkdir()
            write_launcher_script(launcher, "/opt/homebrew/bin/python3", project_with_spaces)
            self.assertEqual(stat.S_IMODE(launcher.stat().st_mode), 0o755)
            script_txt = launcher.read_text(encoding="utf-8")
            self.assertIn("backend.native_host", script_txt)
            self.assertIn("Папка Проекта URL Checker", script_txt)

            manifest = build_native_manifest(valid_id, launcher)
            self.assertEqual(manifest["name"], HOST_NAME)
            self.assertEqual(manifest["type"], "stdio")
            self.assertEqual(manifest["allowed_origins"], [f"chrome-extension://{valid_id}/"])

    # =========================================================================
    # 22. Тесты защиты одноразовых ссылок, DNR-блоклиста, устаревания фидов, прав 0600 и единой версии
    # =========================================================================
    def test_one_time_link_protection_dnr_export_staleness_and_version_sync(self) -> None:
        import json
        import stat
        from backend.fetcher import is_one_time_or_sensitive_url, safe_fetch_page
        from backend.intel_feeds import IntelFeedsManager
        from backend.metrics import ScannerMetrics
        from backend.native_host import handle_native_request
        from backend.version import APP_VERSION

        # 1) Единый источник версии: backend/version.py == chrome_extension/manifest.json
        manifest = json.loads(
            (Path(__file__).resolve().parent.parent / "chrome_extension/manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["version"], APP_VERSION)

        # 2) Защита одноразовых ссылок и пропуск повторного GET при наличии rendered_html
        self.assertTrue(is_one_time_or_sensitive_url("https://service.example/reset-password/abc"))
        self.assertTrue(is_one_time_or_sensitive_url("https://service.example/login?token=secret123"))
        self.assertFalse(is_one_time_or_sensitive_url("https://service.example/blog/post-1"))

        with patch("backend.fetcher.async_validate_and_resolve_url") as mock_dns:
            res_skip = asyncio.run(
                safe_fetch_page("https://service.example/login?token=secret123", skip_network_fetch=True)
            )
            self.assertEqual(mock_dns.call_count, 0)
            self.assertIsNone(res_skip.error)

            res_live = asyncio.run(
                safe_fetch_page(
                    "https://service.example/dashboard",
                    rendered_html="<html><body><h1>Live Tab</h1></body></html>",
                    scan_external_scripts=False,
                )
            )
            self.assertEqual(mock_dns.call_count, 0)
            self.assertIn("Live Tab", res_live.html_text)

        # 3) Экспорт DNR-блоклиста исключает UGC и Tranco-домены, а status() сообщает об устаревших фидах
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = IntelFeedsManager(data_dir=Path(tmpdir))
            mgr.set_in_memory_feeds(
                tranco_domains={"google.com", "github.com"},
                openphish_urls={
                    "https://sites.google.com/view/phish123",
                    "https://dedicated-phish-site.xyz/login",
                },
                metamask_domains={"fake-wallet-drain.top", "docs.google.com"},
            )
            dnr_domains = mgr.export_dnr_blocklist(max_domains=100)
            self.assertIn("dedicated-phish-site.xyz", dnr_domains)
            self.assertIn("fake-wallet-drain.top", dnr_domains)
            self.assertNotIn("sites.google.com", dnr_domains)
            self.assertNotIn("docs.google.com", dnr_domains)

            st = mgr.status()
            self.assertTrue(st["is_stale"])
            self.assertIn("openphish", st["stale_feeds"])

            # 4) Принудительный chmod 0600 на уже существующем 0644 файле аудит-лога
            log_file = Path(tmpdir) / "existing_audit.log"
            log_file.write_text("", encoding="utf-8")
            os.chmod(log_file, 0o644)
            m = ScannerMetrics(log_path=log_file)
            m.record_scan(
                ScanReport(
                    scan_id="perm-test",
                    target_url="https://example.com",
                    final_url="https://example.com",
                    timestamp="2026-11-19T00:00:00Z",
                    risk_score=0,
                    verdict="SAFE",
                    summary="OK",
                    network=NetworkInfo(status_code=200),
                )
            )
            self.assertEqual(stat.S_IMODE(log_file.stat().st_mode), 0o600)

        # 5) Native Host RPC action "dnr_blocklist"
        dnr_resp = asyncio.run(handle_native_request({"id": "dnr1", "action": "dnr_blocklist"}))
        self.assertTrue(dnr_resp["ok"])
        self.assertIsInstance(dnr_resp["data"]["domains"], list)

    # =========================================================================
    # 27. Тесты управляемого установщика ускорителей (aiodns + Playwright Chromium) и Native RPC
    # =========================================================================
    def test_accelerators_paths_detection_installer_and_native_rpc(self) -> None:
        import tempfile
        from pathlib import Path
        from backend import accelerators as acc_mod
        from backend import storage as storage_mod
        from backend.common import runtime_env as runtime_env_mod
        from backend.native_host import handle_native_request

        with tempfile.TemporaryDirectory() as tmp:
            tmp_data_dir = Path(tmp) / "data"
            tmp_data_dir.mkdir(parents=True, exist_ok=True)
            fake_default_cache = Path(tmp) / "empty-default-cache"

            with patch.object(storage_mod, "DATA_DIR", tmp_data_dir), patch.object(
                runtime_env_mod, "_get_default_playwright_cache", return_value=fake_default_cache
            ), patch.dict(os.environ, {"PLAYWRIGHT_BROWSERS_PATH": ""}, clear=False):
                paths = acc_mod.get_accelerators_paths()
                self.assertEqual(paths.root_dir, tmp_data_dir / "accelerators")
                self.assertEqual(paths.site_packages_dir, tmp_data_dir / "accelerators" / "site-packages")
                self.assertEqual(paths.browsers_dir, tmp_data_dir / "accelerators" / "browsers")

                # Пока Chromium не установлен -> False и None
                ok_chr, src_chr, loc_chr = acc_mod.has_chromium_binary()
                self.assertFalse(ok_chr)
                self.assertIsNone(src_chr)
                self.assertIsNone(loc_chr)
                self.assertIsNone(acc_mod.resolve_playwright_browsers_path())

                # Создаём управляемый каталог chromium-1148 с файлом -> обнаруживается как managed
                chr_dir = paths.browsers_dir / "chromium-1148"
                chr_dir.mkdir(parents=True, exist_ok=True)
                (chr_dir / "chrome").write_text("bin", encoding="utf-8")

                ok_chr2, src_chr2, loc_chr2 = acc_mod.has_chromium_binary()
                self.assertTrue(ok_chr2)
                self.assertEqual(src_chr2, "managed")
                self.assertEqual(loc_chr2, str(paths.browsers_dir))
                self.assertEqual(acc_mod.resolve_playwright_browsers_path(), paths.browsers_dir)

                # Проверка структуры статуса и ручных команд
                st = acc_mod.get_accelerators_status()
                self.assertIn("aiodns", st)
                self.assertIn("playwright", st)
                self.assertTrue(st["playwright"]["chromium_installed"])
                self.assertEqual(st["paths"]["accelerators_dir"], str(paths.root_dir))
                self.assertIn("pip install aiodns playwright", st["manual_commands"]["all"])
                self.assertIn("playwright install chromium", st["manual_commands"]["playwright"])

                # Проверка валидации недопустимой цели установки
                inst = acc_mod.AcceleratorInstaller()
                with self.assertRaises(ValueError):
                    inst.start_install("rm -rf /")

                # Проверка парсинга прогресса и ANSI-очистки в _run_subprocess
                class _FakeProc:
                    def __init__(self) -> None:
                        self.stdout = iter([
                            "\x1b[32mDownloading Chromium...\x1b[0m\n",
                            "|█████     | 50% of 180.0 MiB\n",
                            "|██████████| 100% of 180.0 MiB\n",
                        ])

                    def poll(self):
                        return 0

                    def wait(self, timeout=None):
                        return 0

                with patch.object(acc_mod.subprocess, "Popen", return_value=_FakeProc()):
                    rc = inst._run_subprocess(
                        ["python3", "-m", "playwright", "install", "chromium"],
                        os.environ.copy(),
                        percent_start=50,
                        percent_end=90,
                        progress_prefix="Загрузка Chromium",
                    )
                self.assertEqual(rc, 0)
                st_after = inst.install_status()
                self.assertEqual(st_after["percent"], 90)
                self.assertEqual(st_after["stage_label"], "Загрузка Chromium (100%)")
                self.assertTrue(any("Downloading Chromium..." in line for line in st_after["log_tail"]))
                self.assertFalse(any("\x1b[" in line for line in st_after["log_tail"]))

                # Проверка Native Messaging RPC: health + get_accelerators_status + cancel_accelerators_install
                h_resp = asyncio.run(handle_native_request({"id": "acc-1", "action": "health"}))
                self.assertTrue(h_resp["ok"])
                self.assertIn("accelerators", h_resp["data"]["capabilities"])

                st_resp = asyncio.run(handle_native_request({"id": "acc-2", "action": "get_accelerators_status"}))
                self.assertTrue(st_resp["ok"])
                self.assertIn("paths", st_resp["data"])
                self.assertIn("manual_commands", st_resp["data"])

                cancel_resp = asyncio.run(
                    handle_native_request({"id": "acc-3", "action": "cancel_accelerators_install"})
                )
                self.assertTrue(cancel_resp["ok"])
                self.assertFalse(cancel_resp["data"]["cancelled"])

                # Проверка install_accelerators через RPC с замоканным start_install
                with patch.object(
                    acc_mod.accelerator_installer,
                    "start_install",
                    return_value=(True, st),
                ) as mock_start:
                    inst_resp = asyncio.run(
                        handle_native_request(
                            {"id": "acc-4", "action": "install_accelerators", "payload": {"target": "aiodns"}}
                        )
                    )
                self.assertTrue(inst_resp["ok"])
                self.assertTrue(inst_resp["data"]["started"])
                mock_start.assert_called_once_with(target="aiodns")

                # Пока установка активна, опрос статуса НЕ должен вызывать reload_aiodns() (защита от mid-install Gatekeeper)
                with patch.object(acc_mod.accelerator_installer, "is_in_progress", return_value=True), patch(
                    "backend.fetcher.reload_aiodns"
                ) as mock_reload:
                    poll_resp = asyncio.run(
                        handle_native_request({"id": "acc-5", "action": "get_accelerators_status"})
                    )
                self.assertTrue(poll_resp["ok"])
                mock_reload.assert_not_called()

    def test_cws_preflight_validator_and_clean_zip_packager(self) -> None:
        import zipfile
        from scripts.package_cws import build_cws_zip, validate_extension

        root_dir = Path(__file__).resolve().parent.parent
        ext_dir = root_dir / "chrome_extension"

        manifest, errors = validate_extension(ext_dir)
        self.assertEqual(errors, [], f"CWS preflight errors: {errors}")
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertLessEqual(len(manifest["description"]), 132)

        # Store listing & privacy policy docs must exist in project root
        self.assertTrue((root_dir / "CHROMEWEBSTORE.md").is_file())
        self.assertTrue((root_dir / "PRIVACY_POLICY.md").is_file())

        with tempfile.TemporaryDirectory() as tmpdir:
            zip_path, sha256, file_count = build_cws_zip(ext_dir, Path(tmpdir) / "test-cws.zip")
            self.assertTrue(zip_path.is_file())
            self.assertEqual(len(sha256), 64)
            self.assertGreaterEqual(file_count, 20)

            with zipfile.ZipFile(zip_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("manifest.json", names)
                self.assertIn("warning.css", names)
                self.assertIn("icons/icon-128.png", names)
                # Ensure no dev/store docs or hidden files leak into the uploadable ZIP
                for forbidden in ("CHROMEWEBSTORE.md", "PRIVACY_POLICY.md", "README.md", ".DS_Store"):
                    self.assertNotIn(forbidden, names)

    def test_user_rules_http_api_and_native_rpc(self) -> None:
        import io
        import json
        from unittest.mock import patch
        from backend.native_host import handle_native_request
        from backend.server.http_server import UrlCheckerHTTPRequestHandler
        from backend.server.security import get_api_token
        from backend.user_rules import MAX_IMPORT_BYTES, UserRulesStore

        class _DummyHandler(UrlCheckerHTTPRequestHandler):
            def __init__(self, path: str, headers_dict: dict[str, str], body: bytes = b"") -> None:
                self.path = path
                self.headers = headers_dict  # type: ignore[assignment]
                self.client_address = ("127.0.0.1", 55555)
                self.sent_status = 0
                self.sent_headers: dict[str, str] = {}
                self.rfile = io.BytesIO(body)
                self.wfile = io.BytesIO()

            def send_response(self, code: int, message=None) -> None:
                self.sent_status = code

            def send_header(self, keyword: str, value: str) -> None:
                self.sent_headers[keyword.lower()] = value

            def end_headers(self) -> None:
                return

        token = get_api_token()
        auth_headers = {
            "Host": "127.0.0.1:8000",
            "Origin": "http://127.0.0.1:8000",
            "Sec-Fetch-Site": "same-origin",
            "X-Scanner-Token": token,
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            isolated_store = UserRulesStore(file_path=Path(tmpdir) / "user_rules.json")
            with patch("backend.app_service.user_rules", isolated_store):
                # 1) Без авторизации и с чужим Origin / Sec-Fetch-Site — отказ
                h_unauth = _DummyHandler("/api/v1/user-rules", {"Host": "127.0.0.1:8000"})
                h_unauth.do_GET()
                self.assertIn(h_unauth.sent_status, (401, 403))

                h_bad_origin = _DummyHandler(
                    "/api/v1/user-rules",
                    {
                        "Host": "127.0.0.1:8000",
                        "Origin": "https://evil.example",
                        "Sec-Fetch-Site": "cross-site",
                        "X-Scanner-Token": token,
                    },
                )
                h_bad_origin.do_GET()
                self.assertEqual(h_bad_origin.sent_status, 403)

                # 2) POST /api/v1/user-rules (сохранение) + Cache-Control: no-store
                save_body = json.dumps(
                    {
                        "allowlist_domains": ["intranet.company.example"],
                        "blocklist_domains": ["scam.example"],
                        "custom_brands": {"mycorp": ["mycorp.io"]},
                    }
                ).encode("utf-8")
                h_save = _DummyHandler(
                    "/api/v1/user-rules",
                    {**auth_headers, "Content-Length": str(len(save_body))},
                    body=save_body,
                )
                h_save.do_POST()
                self.assertEqual(h_save.sent_status, 200)
                self.assertEqual(h_save.sent_headers.get("cache-control"), "no-store")
                saved_json = json.loads(h_save.wfile.getvalue().decode("utf-8"))
                self.assertEqual(saved_json["allowlist_domains"], ["intranet.company.example"])
                self.assertEqual(saved_json["blocklist_domains"], ["scam.example"])

                # 3) GET /api/v1/user-rules
                h_get = _DummyHandler("/api/v1/user-rules", auth_headers)
                h_get.do_GET()
                self.assertEqual(h_get.sent_status, 200)
                self.assertEqual(h_get.sent_headers.get("cache-control"), "no-store")
                got_json = json.loads(h_get.wfile.getvalue().decode("utf-8"))
                self.assertEqual(got_json["custom_brands"], {"mycorp": ["mycorp.io"]})

                # 4) POST /api/v1/user-rules/import (merge)
                imp_body = json.dumps(
                    {
                        "mode": "merge",
                        "rules": {
                            "schema_version": 1,
                            "blocklist_domains": ["new-bad.example"],
                            "allowlist_domains": ["com"],
                        },
                    }
                ).encode("utf-8")
                h_imp = _DummyHandler(
                    "/api/v1/user-rules/import",
                    {**auth_headers, "Content-Length": str(len(imp_body))},
                    body=imp_body,
                )
                h_imp.do_POST()
                self.assertEqual(h_imp.sent_status, 200)
                imp_json = json.loads(h_imp.wfile.getvalue().decode("utf-8"))
                self.assertEqual(imp_json["rules"]["blocklist_domains"], ["new-bad.example", "scam.example"])
                self.assertEqual(imp_json["summary"]["added_blocklist"], 1)
                self.assertEqual(len(imp_json["summary"]["skipped_invalid"]), 1)

                # 5) Превышение лимита 256 КБ -> 413
                h_big = _DummyHandler(
                    "/api/v1/user-rules/import",
                    {**auth_headers, "Content-Length": str(MAX_IMPORT_BYTES + 10)},
                    body=b"{}",
                )
                h_big.do_POST()
                self.assertEqual(h_big.sent_status, 413)

                # 6) GET /api/v1/user-rules/export
                h_exp = _DummyHandler("/api/v1/user-rules/export", auth_headers)
                h_exp.do_GET()
                self.assertEqual(h_exp.sent_status, 200)
                exp_json = json.loads(h_exp.wfile.getvalue().decode("utf-8"))
                self.assertEqual(exp_json["schema_version"], 1)
                self.assertIn("exported_at", exp_json)
                self.assertNotIn("token", exp_json)

                # 7) Native Host RPC: get_user_rules, save_user_rules, import_user_rules, export_user_rules
                rpc_get = asyncio.run(handle_native_request({"id": "ur-1", "action": "get_user_rules"}))
                self.assertTrue(rpc_get["ok"])
                self.assertEqual(rpc_get["data"]["custom_brands"], {"mycorp": ["mycorp.io"]})

                rpc_save = asyncio.run(
                    handle_native_request(
                        {
                            "id": "ur-2",
                            "action": "save_user_rules",
                            "payload": {
                                "allowlist_domains": ["trusted.example"],
                                "blocklist_domains": ["blocked.example"],
                                "custom_brands": {"acme": ["acme.org"]},
                            },
                        }
                    )
                )
                self.assertTrue(rpc_save["ok"])
                self.assertEqual(rpc_save["data"]["allowlist_domains"], ["trusted.example"])

                rpc_imp = asyncio.run(
                    handle_native_request(
                        {
                            "id": "ur-3",
                            "action": "import_user_rules",
                            "payload": {
                                "mode": "merge",
                                "rules": {"blocklist_domains": ["extra-bad.example"]},
                            },
                        }
                    )
                )
                self.assertTrue(rpc_imp["ok"])
                self.assertEqual(
                    rpc_imp["data"]["rules"]["blocklist_domains"],
                    ["blocked.example", "extra-bad.example"],
                )

                rpc_exp = asyncio.run(handle_native_request({"id": "ur-4", "action": "export_user_rules"}))
                self.assertTrue(rpc_exp["ok"])
                self.assertEqual(rpc_exp["data"]["custom_brands"], {"acme": ["acme.org"]})

    def test_safe_unshorten_3xx_zero_bytes_tco_meta_refresh_ssrf_and_http_semaphore(self) -> None:
        import io
        import json
        import urllib.parse
        from backend.app_service import default_scanner_service
        from backend.fetcher import MAX_UNSHORTEN_META_REFRESH_BYTES, _sync_unshorten_hop
        from backend.native_host import handle_native_request
        from backend.scanner.engine import MAX_CONCURRENT_SCANS, SCAN_SEMAPHORE
        from backend.server.http_server import UrlCheckerHTTPRequestHandler
        from backend.server.security import get_api_token
        from backend.user_rules import UserRulesStore

        # 1) Direct socket/response verification of _sync_unshorten_hop:
        #    - 302 reads 0 bytes (resp.read never called)
        #    - 200 on non-shortener (max_peek_bytes=0) reads 0 bytes
        #    - 200 text/html on t.co (max_peek_bytes=4096) reads <= 4096 bytes and closes connection
        class _FakeHTTPResp:
            def __init__(self, status: int, headers: list[tuple[str, str]], payload: bytes) -> None:
                self.status = status
                self._headers = headers
                self._payload = payload
                self.read_calls: list[int] = []

            def getheaders(self):
                return self._headers

            def read(self, amt: int = -1) -> bytes:
                self.read_calls.append(amt)
                return self._payload[:amt] if amt >= 0 else self._payload

        class _FakeHTTPConn:
            def __init__(self, resp: _FakeHTTPResp) -> None:
                self._resp = resp
                self.closed = False

            def request(self, method: str, path: str, headers=None) -> None:
                return

            def getresponse(self) -> _FakeHTTPResp:
                return self._resp

            def close(self) -> None:
                self.closed = True

        parsed_bitly = urllib.parse.urlsplit("http://bit.ly/abc")
        resp_302 = _FakeHTTPResp(302, [("Location", "https://t.co/xyz")], b"IGNORED_BODY" * 500)
        conn_302 = _FakeHTTPConn(resp_302)
        with patch("backend.fetcher.http.client.HTTPConnection", return_value=conn_302):
            st, hdrs, body, ip = _sync_unshorten_hop(
                "http://bit.ly/abc",
                max_peek_bytes=MAX_UNSHORTEN_META_REFRESH_BYTES,
                pre_resolved=(parsed_bitly, "93.184.216.34"),
            )
        self.assertEqual(st, 302)
        self.assertEqual(body, b"")
        self.assertEqual(resp_302.read_calls, [])
        self.assertTrue(conn_302.closed)

        parsed_dest = urllib.parse.urlsplit("http://github.com/org/repo")
        resp_200_dest = _FakeHTTPResp(200, [("Content-Type", "text/html")], b"<html>big page</html>" * 1000)
        conn_200_dest = _FakeHTTPConn(resp_200_dest)
        with patch("backend.fetcher.http.client.HTTPConnection", return_value=conn_200_dest):
            st2, _, body2, _ = _sync_unshorten_hop(
                "http://github.com/org/repo",
                max_peek_bytes=0,
                pre_resolved=(parsed_dest, "140.82.121.4"),
            )
        self.assertEqual(st2, 200)
        self.assertEqual(body2, b"")
        self.assertEqual(resp_200_dest.read_calls, [])
        self.assertTrue(conn_200_dest.closed)

        tco_html = (
            b"<noscript><META http-equiv=\"refresh\" content=\"0;URL=https://github.com/torvalds/linux\"></noscript>"
            + b"X" * 32768
        )
        parsed_tco = urllib.parse.urlsplit("http://t.co/xyz")
        resp_tco = _FakeHTTPResp(200, [("Content-Type", "text/html; charset=utf-8")], tco_html)
        conn_tco = _FakeHTTPConn(resp_tco)
        with patch("backend.fetcher.http.client.HTTPConnection", return_value=conn_tco):
            st3, _, body3, _ = _sync_unshorten_hop(
                "http://t.co/xyz",
                max_peek_bytes=MAX_UNSHORTEN_META_REFRESH_BYTES,
                pre_resolved=(parsed_tco, "104.244.42.1"),
            )
        self.assertEqual(st3, 200)
        self.assertLessEqual(len(body3), 4096)
        self.assertEqual(resp_tco.read_calls, [4096])
        self.assertTrue(conn_tco.closed)

        # 2) End-to-end chain: 302 (bit.ly) -> 301 (tinyurl.com) -> 200 meta-refresh (t.co) -> final URL
        async def _fake_resolve(url_str: str, timeout: float = 2.5):
            # Keep real SSRF validation on internal IPs while mocking public DNS
            parsed = urllib.parse.urlsplit(url_str)
            host = (parsed.hostname or "").lower()
            if host in {"127.0.0.1", "169.254.169.254", "localhost"} or host.startswith("192.168."):
                return validate_and_resolve_url(url_str)
            return parsed, "93.184.216.34"

        fetched_hops: list[tuple[str, int]] = []

        def _chain_hop_fetcher(url_str: str, peek_limit: int, _timeout: float):
            fetched_hops.append((url_str, peek_limit))
            if url_str == "https://bit.ly/step1":
                return 302, {"location": "https://tinyurl.com/step2"}, b""
            if url_str == "https://tinyurl.com/step2":
                return 301, {"location": "https://t.co/step3"}, b""
            if url_str == "https://t.co/step3":
                return (
                    200,
                    {"content-type": "text/html; charset=utf-8"},
                    b'<head><meta content="0; url=https://paypa1-security.xyz/login" http-equiv="refresh"></head>',
                )
            return 200, {"content-type": "text/html"}, b""

        with tempfile.TemporaryDirectory() as tmpdir:
            isolated_rules = UserRulesStore(file_path=Path(tmpdir) / "rules.json")
            with patch("backend.fetcher.async_validate_and_resolve_url", side_effect=_fake_resolve), patch(
                "backend.app_service.user_rules", isolated_rules
            ):
                res_chain = asyncio.run(
                    default_scanner_service.unshorten_url(
                        "https://bit.ly/step1",
                        hop_fetcher=_chain_hop_fetcher,
                    )
                )
                self.assertEqual(res_chain["final_url"], "https://paypa1-security.xyz/login")
                self.assertEqual(res_chain["hops_count"], 3)
                self.assertIn(res_chain["verdict"], ("SUSPICIOUS", "DANGEROUS", "CRITICAL"))
                # Destination non-shortener hop has peek_limit == 0 (0 bytes read!)
                self.assertEqual(fetched_hops[-1], ("https://paypa1-security.xyz/login", 0))

                # 3) SSRF block on 302 redirect to 127.0.0.1 AND on t.co meta-refresh to 169.254.169.254
                res_ssrf_302 = asyncio.run(
                    default_scanner_service.unshorten_url(
                        "https://bit.ly/ssrf302",
                        hop_fetcher=lambda u, _p, _t: (302, {"location": "http://127.0.0.1/admin"}, b""),
                    )
                )
                self.assertTrue(res_ssrf_302["ssrf_blocked"])
                self.assertEqual(res_ssrf_302["verdict"], "CRITICAL")
                self.assertTrue(
                    any(f["id"] == "NET_SSRF_REDIRECT_BLOCKED" for f in res_ssrf_302["findings"])
                )

                res_ssrf_meta = asyncio.run(
                    default_scanner_service.unshorten_url(
                        "https://t.co/ssrfmeta",
                        hop_fetcher=lambda u, _p, _t: (
                            200,
                            {"content-type": "text/html"},
                            b'<meta http-equiv="refresh" content="0;url=http://169.254.169.254/latest/meta-data/">',
                        ),
                    )
                )
                self.assertTrue(res_ssrf_meta["ssrf_blocked"])
                self.assertEqual(res_ssrf_meta["verdict"], "CRITICAL")

                # 4) Hidden magic-link behind shortener stops BEFORE hitting the magic-link
                magic_calls: list[str] = []

                def _magic_hop(u: str, _p: int, _t: float):
                    magic_calls.append(u)
                    return 301, {"location": "https://service.org/magic-link?token=one-time-123"}, b""

                res_magic = asyncio.run(
                    default_scanner_service.unshorten_url("https://bit.ly/magic1", hop_fetcher=_magic_hop)
                )
                self.assertEqual(res_magic["final_url"], "https://service.org/magic-link?token=one-time-123")
                self.assertTrue(res_magic["one_time_protected"])
                self.assertEqual(magic_calls, ["https://bit.ly/magic1"])

                # 5) HTTP POST /api/v1/unshorten auth, CORS, SCAN_SEMAPHORE + Native Host RPC
                class _DummyHandler(UrlCheckerHTTPRequestHandler):
                    def __init__(self, path: str, headers_dict: dict[str, str], body: bytes = b"") -> None:
                        self.path = path
                        self.headers = headers_dict  # type: ignore[assignment]
                        self.client_address = ("127.0.0.1", 55556)
                        self.sent_status = 0
                        self.sent_headers: dict[str, str] = {}
                        self.rfile = io.BytesIO(body)
                        self.wfile = io.BytesIO()

                    def send_response(self, code: int, message=None) -> None:
                        self.sent_status = code

                    def send_header(self, keyword: str, value: str) -> None:
                        self.sent_headers[keyword.lower()] = value

                    def end_headers(self) -> None:
                        return

                token = get_api_token()
                req_body = json.dumps({"url": "https://bit.ly/magic?token=abc"}).encode("utf-8")

                # Missing auth -> 401/403
                h_no_auth = _DummyHandler(
                    "/api/v1/unshorten",
                    {"Host": "127.0.0.1:8000", "Content-Length": str(len(req_body))},
                    body=req_body,
                )
                h_no_auth.do_POST()
                self.assertIn(h_no_auth.sent_status, (401, 403))

                # Evil Origin -> 403
                h_evil_cors = _DummyHandler(
                    "/api/v1/unshorten",
                    {
                        "Host": "127.0.0.1:8000",
                        "Origin": "https://evil.example",
                        "Sec-Fetch-Site": "cross-site",
                        "X-Scanner-Token": token,
                        "Content-Length": str(len(req_body)),
                    },
                    body=req_body,
                )
                h_evil_cors.do_POST()
                self.assertEqual(h_evil_cors.sent_status, 403)

                auth_hdrs = {
                    "Host": "127.0.0.1:8000",
                    "Origin": "http://127.0.0.1:8000",
                    "Sec-Fetch-Site": "same-origin",
                    "X-Scanner-Token": token,
                    "Content-Length": str(len(req_body)),
                }

                # Exhaust SCAN_SEMAPHORE -> 429
                acquired = 0
                try:
                    for _ in range(MAX_CONCURRENT_SCANS):
                        if SCAN_SEMAPHORE.acquire(blocking=False):
                            acquired += 1
                    h_busy = _DummyHandler("/api/v1/unshorten", auth_hdrs, body=req_body)
                    h_busy.do_POST()
                    self.assertEqual(h_busy.sent_status, 429)
                finally:
                    for _ in range(acquired):
                        SCAN_SEMAPHORE.release()

                # Valid authorized POST -> 200 + one_time_protected
                h_ok = _DummyHandler("/api/v1/unshorten", auth_hdrs, body=req_body)
                h_ok.do_POST()
                self.assertEqual(h_ok.sent_status, 200)
                ok_json = json.loads(h_ok.wfile.getvalue().decode("utf-8"))
                self.assertTrue(ok_json["one_time_protected"])

                # Native Host RPC action == "unshorten_url"
                rpc_unsh = asyncio.run(
                    handle_native_request(
                        {"id": "unsh-1", "action": "unshorten_url", "payload": {"url": "https://bit.ly/x?token=1"}}
                    )
                )
                self.assertTrue(rpc_unsh["ok"])
                self.assertTrue(rpc_unsh["data"]["one_time_protected"])


if __name__ == "__main__":
    unittest.main()
