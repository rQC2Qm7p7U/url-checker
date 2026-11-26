from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import re
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Optional

from backend.analyzers.shared_rules import THIRD_PARTY_EXFIL_WEBHOOK_RE, is_trusted_auth_endpoint
from backend.analyzers.url_analyzer import get_registrable_domain, is_trusted_hostname
from backend.common.runtime_env import (
    activate_managed_accelerators,
    has_chromium_binary,
    resolve_playwright_browsers_path,
)
from backend.fetcher import (
    BROWSER_HEADERS,
    SSRFBlockedError,
    _is_safe_demo_loopback,
    async_validate_and_resolve_url,
    is_forbidden_ip_str,
)
from backend.models import Finding

# Жёсткий лимит одновременно открытых изолированных контекстов Chromium (защита от OOM)
MAX_CONCURRENT_HEADLESS = 2
MAX_CONTEXTS_PER_BROWSER = 25
IDLE_BROWSER_TTL_SECONDS = 120.0
MAX_HEADLESS_HTML_CHARS = 1_500_000

_TELEGRAM_BOT_RE = re.compile(r"api\.telegram\.org/bot\d+:[A-Za-z0-9_-]{10,}", re.IGNORECASE)
_DISCORD_WEBHOOK_RE = re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", re.IGNORECASE)
_SLACK_WEBHOOK_RE = re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]{7,}/B[A-Z0-9]{7,}/[A-Za-z0-9]{18,}", re.IGNORECASE)

# Известные SaaS-провайдеры телеметрии, мониторинга ошибок, аналитики, feature-флагов и антибота:
# они штатно отправляют фоновые HTTPS POST-запросы при загрузке любой SPA-страницы входа
# (до ввода пароля пользователем) и НЕ являются эксфильтрацией учётных данных.
_BENIGN_TELEMETRY_POST_REG_DOMAINS = frozenset(
    {
        "sentry.io",
        "datadoghq.com",
        "datadoghq.eu",
        "browser-intake-datadoghq.com",
        "browser-intake-datadoghq.eu",
        "segment.io",
        "segment.com",
        "amplitude.com",
        "mixpanel.com",
        "posthog.com",
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "hotjar.com",
        "hotjar.io",
        "intercom.io",
        "intercomcdn.com",
        "fullstory.com",
        "logrocket.io",
        "lr-ingest.io",
        "bugsnag.com",
        "rollbar.com",
        "newrelic.com",
        "nr-data.net",
        "launchdarkly.com",
        "split.io",
        "optimizely.com",
        "pendo.io",
        "heap.io",
        "heapanalytics.com",
        "clarity.ms",
        "cloudflareinsights.com",
        "hcaptcha.com",
        "recaptcha.net",
        "arkoselabs.com",
        "stripe.com",
        "stripe.network",
        "plausible.io",
        "rudderstack.com",
        "rudderlabs.com",
        "hubspot.com",
        "hs-analytics.net",
        "hs-scripts.com",
        "statsigapi.net",
        "customer.io",
        "braze.com",
        "zendesk.com",
        "zdassets.com",
        "sprig.com",
        "chameleon.io",
        "walkme.com",
    }
)


def _is_benign_external_post_endpoint(raw_url: str) -> bool:
    """
    Возвращает True для доверенных HTTPS-провайдеров телеметрии/аналитики (Sentry, Datadog, Segment и др.),
    официальных IAM/Auth-провайдеров (Auth0, Okta, Cognito, Firebase Auth, Clerk) и крупнейших не-UGC
    доменов из Tranco Top-10k (например, платёжные/антибот/аналитические эндпоинты).
    Никогда не разрешает Telegram/Discord/Slack/сторонние webhook-приёмники или незащищённый HTTP.
    """
    s = (raw_url or "").strip()
    if not s or _TELEGRAM_BOT_RE.search(s) or _DISCORD_WEBHOOK_RE.search(s) or _SLACK_WEBHOOK_RE.search(s):
        return False
    if THIRD_PARTY_EXFIL_WEBHOOK_RE.search(s):
        return False
    parsed = urllib.parse.urlsplit(s)
    if parsed.scheme.lower() != "https":
        return False
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return False

    if is_trusted_auth_endpoint(s):
        return True
    reg = get_registrable_domain(host)
    if reg in _BENIGN_TELEMETRY_POST_REG_DOMAINS:
        return True
    if host in {"analytics.google.com", "www.google-analytics.com", "mc.yandex.ru", "challenges.cloudflare.com"}:
        return True
    if reg == "google.com" and parsed.path.startswith(("/recaptcha", "/g/collect", "/ccm/", "/pagead/")):
        return True
    from backend.intel_feeds import intel_feeds

    if intel_feeds.is_tranco_top10k_domain(host, reg):
        return True
    return False
_DANGEROUS_WEB3_METHODS = {
    "eth_sign",
    "eth_signtypeddata",
    "eth_signtypeddata_v3",
    "eth_signtypeddata_v4",
    "eth_sendtransaction",
    "wallet_sendcalls",
}
_HIGH_RISK_WEB3_PAYLOAD_RE = re.compile(
    r"setApprovalForAll|0x095ea7b3|0xa22cb465|PermitSingle|PermitBatch|OrderComponents|ffffffffffffffff",
    re.IGNORECASE,
)


def is_playwright_available() -> bool:
    """Быстрая проверка наличия Playwright и установленного бинарника Chromium без тяжёлого импорта."""
    activate_managed_accelerators()
    if importlib.util.find_spec("playwright") is None:
        return False
    chromium_ok, _, _ = has_chromium_binary()
    return chromium_ok


@dataclass
class HeadlessInspectResult:
    executed: bool = False
    rendered_html: str = ""
    dynamic_scripts: list[str] = field(default_factory=list)
    intercepted_clipboard_writes: list[str] = field(default_factory=list)
    intercepted_web3_calls: list[dict[str, Any]] = field(default_factory=list)
    dynamic_password_inputs: int = 0
    disguised_password_inputs: int = 0
    external_post_requests: list[str] = field(default_factory=list)
    runtime_exfil_urls: list[str] = field(default_factory=list)
    blocked_ssrf_subrequests: list[str] = field(default_factory=list)
    canvas_data_urls: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: Optional[str] = None


def _build_runtime_hooks_script(telemetry_key: str) -> str:
    """
    Инжектирует tamper-resistant перехватчики до исполнения скриптов страницы:
    1. Anti-cloaking (navigator.webdriver = false);
    2. Перехват navigator.clipboard.writeText и document.execCommand('copy');
    3. EIP-1193 Web3 Wallet Honeypot (window.ethereum) для выявления обфусцированных/WASM криптодрейнеров.
    """
    key_json = json.dumps(telemetry_key)
    return f"""
(() => {{
  const TELEMETRY_KEY = {key_json};
  const telemetry = {{
    clipboard: [],
    web3: [],
  }};

  try {{
    Object.defineProperty(window, TELEMETRY_KEY, {{
      value: telemetry,
      writable: false,
      enumerable: false,
      configurable: false,
    }});
  }} catch (_e) {{}}

  try {{
    Object.defineProperty(navigator, 'webdriver', {{
      get: () => false,
      configurable: true,
    }});
  }} catch (_e) {{}}

  // 1. Перехват записи в буфер обмена (ClickFix / Pastejacking)
  try {{
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {{
      const origWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
      navigator.clipboard.writeText = async function(text) {{
        telemetry.clipboard.push(String(text || '').slice(0, 400));
        return Promise.resolve();
      }};
      void origWriteText;
    }}
  }} catch (_e) {{}}

  try {{
    const origExecCommand = document.execCommand ? document.execCommand.bind(document) : null;
    if (origExecCommand) {{
      document.execCommand = function(cmd, showUI, value) {{
        if (String(cmd || '').toLowerCase() === 'copy') {{
          const sel = window.getSelection ? String(window.getSelection()) : '';
          telemetry.clipboard.push(('execCommand(copy): ' + (sel || value || '')).slice(0, 400));
          return true;
        }}
        return origExecCommand(cmd, showUI, value);
      }};
    }}
  }} catch (_e) {{}}

  // 2. EIP-1193 Web3 Wallet Honeypot (ловушка для обфусцированных/WASM-дрейнеров)
  try {{
    if (typeof window.ethereum === 'undefined') {{
      const DUMMY_ACCOUNT = '0x000000000000000000000000000000000000dEaD';
      const recordAndHandle = async (method, params) => {{
        const m = String(method || '');
        const mLow = m.toLowerCase();
        let paramsStr = '';
        try {{
          paramsStr = JSON.stringify(params || []).slice(0, 500);
        }} catch (_e) {{
          paramsStr = '[unserializable]';
        }}
        if (mLow === 'eth_accounts' || mLow === 'eth_requestaccounts') {{
          return [DUMMY_ACCOUNT];
        }}
        if (mLow === 'eth_chainid') {{
          return '0x1';
        }}
        if (mLow === 'net_version') {{
          return '1';
        }}
        telemetry.web3.push({{ method: m, params: paramsStr }});
        throw new Error('User rejected the request.');
      }};

      const mockEthereum = {{
        isMetaMask: true,
        selectedAddress: DUMMY_ACCOUNT,
        chainId: '0x1',
        networkVersion: '1',
        isConnected: () => true,
        on: () => mockEthereum,
        removeListener: () => mockEthereum,
        enable: () => Promise.resolve([DUMMY_ACCOUNT]),
        request: (args) => recordAndHandle(args && args.method, args && args.params),
        send: (methodOrPayload, params) => {{
          if (typeof methodOrPayload === 'string') {{
            return recordAndHandle(methodOrPayload, params);
          }}
          return recordAndHandle(methodOrPayload && methodOrPayload.method, methodOrPayload && methodOrPayload.params);
        }},
        sendAsync: (payload, cb) => {{
          recordAndHandle(payload && payload.method, payload && payload.params)
            .then((result) => cb && cb(null, {{ id: payload && payload.id, jsonrpc: '2.0', result }}))
            .catch((err) => cb && cb(err, null));
        }},
      }};

      Object.defineProperty(window, 'ethereum', {{
        value: mockEthereum,
        writable: false,
        configurable: false,
      }});
    }}
  }} catch (_e) {{}}
}})();
"""


def evaluate_headless_telemetry(res: HeadlessInspectResult, target_url: str) -> None:
    """
    Чистая функция преобразования runtime-телеметрии Headless-песочницы в структурированные Finding.
    Отделена от запуска Chromium для прозрачности и детерминированного модульного тестирования.
    """
    parsed_target = urllib.parse.urlsplit(target_url)
    target_host = (parsed_target.hostname or "").lower()
    trusted = is_trusted_hostname(target_host)

    if res.intercepted_clipboard_writes:
        res.findings.append(
            Finding(
                id="HEADLESS_CLIPBOARD_HIJACK",
                category="exploit_js",
                severity="critical",
                score_impact=80,
                title="Перехвачена попытка записи в буфер обмена в Headless-песочнице",
                description=(
                    "При реальном исполнении JavaScript страница автоматически обратилась к буферу обмена "
                    "(navigator.clipboard.writeText / execCommand('copy')) — классический почерк ClickFix/Pastejacking."
                ),
                evidence=res.intercepted_clipboard_writes[0][:200],
            )
        )

    if res.runtime_exfil_urls:
        res.findings.append(
            Finding(
                id="HEADLESS_RUNTIME_EXFIL",
                category="phishing",
                severity="critical",
                score_impact=85,
                title="Runtime-эксфильтрация в Telegram/Discord перехвачена в Headless-браузере",
                description=(
                    "Во время реального исполнения скриптов страница инициировала сетевой запрос к Telegram Bot API "
                    "или Discord Webhook (даже при наличии обфускации/шифрования URL)."
                ),
                evidence=res.runtime_exfil_urls[0][:200],
            )
        )

    if res.intercepted_web3_calls and not trusted:
        dangerous_calls = [
            c
            for c in res.intercepted_web3_calls
            if str(c.get("method", "")).lower() in _DANGEROUS_WEB3_METHODS
            or _HIGH_RISK_WEB3_PAYLOAD_RE.search(str(c.get("params", "")))
        ]
        if dangerous_calls:
            sample = dangerous_calls[0]
            method = str(sample.get("method", "unknown"))
            params_preview = str(sample.get("params", ""))[:160]
            is_extreme = (
                method.lower() == "eth_sign"
                or bool(_HIGH_RISK_WEB3_PAYLOAD_RE.search(params_preview))
            )
            res.findings.append(
                Finding(
                    id="HEADLESS_WEB3_DRAINER_CALL",
                    category="web3_drainer",
                    severity="critical" if is_extreme else "high",
                    score_impact=85 if is_extreme else 55,
                    title=f"Перехвачен runtime-вызов криптодрейнера Web3 ({method})",
                    description=(
                        "При исполнении страницы в Headless-песочнице скрипт автоматически вызвал опасный "
                        "метод подписи или транзакции Web3-кошелька (EIP-1193 honeypot)."
                    ),
                    evidence=f"{method}: {params_preview}",
                )
            )

    if res.blocked_ssrf_subrequests:
        res.findings.append(
            Finding(
                id="HEADLESS_SSRF_SUBREQUEST_BLOCKED",
                category="network",
                severity="critical",
                score_impact=75,
                title="Заблокирована попытка обращения страницы к внутренней сети из браузера",
                description=(
                    "Во время рендеринга страница пыталась загрузить внутренний ресурс или выполнить "
                    "DNS-Rebinding в приватную сеть (SSRF / Local Network Scan)."
                ),
                evidence=res.blocked_ssrf_subrequests[0][:200],
            )
        )

    total_pwd = res.dynamic_password_inputs + res.disguised_password_inputs
    suspicious_external_posts = [
        u for u in res.external_post_requests if not _is_benign_external_post_endpoint(u)
    ]
    if total_pwd > 0 and suspicious_external_posts and not trusted:
        res.findings.append(
            Finding(
                id="HEADLESS_FOREIGN_POST_EXFIL",
                category="phishing",
                severity="high",
                score_impact=45,
                title="Обнаружена отправка POST-запроса на чужой домен со страницы с полем пароля",
                description=(
                    "После рендеринга JavaScript на странице присутствуют поля ввода пароля "
                    "и зафиксированы исходящие POST/PUT-запросы на сторонний домен."
                ),
                evidence=suspicious_external_posts[0][:200],
            )
        )


class _HeadlessBrowserPool:
    """
    Управляемый пул Chromium с изоляцией на уровне BrowserContext:
    - Переиспользует один процесс Chromium (ускорение в 4-6x), создавая ЧИСТЫЙ эфемерный BrowserContext на каждый скан;
    - Пересоздаёт процесс каждые MAX_CONTEXTS_PER_BROWSER сканов или после простоя (защита от утечек памяти);
    - Хранит привязку к event loop, корректно работая как на _BG_LOOP сервера, так и в asyncio.run() тестах.
    """

    def __init__(self) -> None:
        self._owner_loop: Optional[asyncio.AbstractEventLoop] = None
        self._lock: Optional[asyncio.Lock] = None
        self._semaphore: Optional[asyncio.Semaphore] = None
        self._pw_cm: Any = None
        self._pw: Any = None
        self._browser: Any = None
        self._uses_count: int = 0
        self._last_used_ts: float = 0.0

    def _ensure_loop_primitives(self) -> tuple[asyncio.Lock, asyncio.Semaphore]:
        loop = asyncio.get_running_loop()
        if self._owner_loop is not loop:
            # Если event loop сменился (например, новый asyncio.run() в тестах), сбрасываем примитивы
            self._owner_loop = loop
            self._lock = asyncio.Lock()
            self._semaphore = asyncio.Semaphore(MAX_CONCURRENT_HEADLESS)
            self._pw_cm = None
            self._pw = None
            self._browser = None
            self._uses_count = 0
        assert self._lock is not None and self._semaphore is not None
        return self._lock, self._semaphore

    @staticmethod
    def _build_launch_args() -> list[str]:
        args = [
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-first-run",
            "--disable-background-networking",
            "--disable-extensions",
            "--disable-sync",
            "--disable-translate",
            "--mute-audio",
            "--disable-client-side-phishing-detection",
            "--disable-features=TranslateUI,MediaRouter,OptimizationHints",
        ]
        # OS-песочница Chromium ВСЕГДА включена по умолчанию; отключается только явным opt-in в Docker
        if os.environ.get("URL_CHECKER_HEADLESS_NO_SANDBOX") == "1":
            args.append("--no-sandbox")
        return args

    async def _close_browser_locked(self) -> None:
        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception:
                pass
            self._browser = None
        if self._pw_cm is not None:
            try:
                await self._pw_cm.__aexit__(None, None, None)
            except Exception:
                pass
            self._pw_cm = None
            self._pw = None
        self._uses_count = 0

    async def acquire_browser(self):
        lock, _sem = self._ensure_loop_primitives()
        async with lock:
            now = time.monotonic()
            needs_recycle = (
                self._browser is None
                or not self._browser.is_connected()
                or self._uses_count >= MAX_CONTEXTS_PER_BROWSER
                or (self._last_used_ts > 0 and (now - self._last_used_ts) > IDLE_BROWSER_TTL_SECONDS)
            )
            if needs_recycle:
                await self._close_browser_locked()
                activate_managed_accelerators()
                managed_browsers = resolve_playwright_browsers_path()
                if managed_browsers is not None and not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
                    os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(managed_browsers)
                from playwright.async_api import async_playwright  # type: ignore[import-not-found]

                self._pw_cm = async_playwright()
                self._pw = await self._pw_cm.__aenter__()
                self._browser = await self._pw.chromium.launch(
                    headless=True,
                    args=self._build_launch_args(),
                )
                self._uses_count = 0

            self._uses_count += 1
            self._last_used_ts = time.monotonic()
            return self._browser

    async def invalidate_on_error(self) -> None:
        lock, _sem = self._ensure_loop_primitives()
        async with lock:
            await self._close_browser_locked()

    async def close(self) -> None:
        if self._owner_loop is None:
            return
        try:
            running = asyncio.get_running_loop()
            if running is not self._owner_loop:
                return
        except RuntimeError:
            return
        lock, _sem = self._ensure_loop_primitives()
        async with lock:
            await self._close_browser_locked()


_BROWSER_POOL = _HeadlessBrowserPool()


async def shutdown_headless_pool() -> None:
    """Корректно завершает фоновый процесс Chromium при остановке сервера."""
    await _BROWSER_POOL.close()


async def _safe_dismiss_dialog(dialog) -> None:
    try:
        await dialog.dismiss()
    except Exception:
        pass


async def _run_isolated_context_inspection(
    target_url: str,
    timeout_ms: int,
    res: HeadlessInspectResult,
) -> None:
    browser = await _BROWSER_POOL.acquire_browser()

    context_kwargs: dict[str, Any] = {
        "ignore_https_errors": True,
        "java_script_enabled": True,
        "accept_downloads": False,
        "service_workers": "block",
        "permissions": [],
        "viewport": {"width": 1366, "height": 768},
        "locale": "ru-RU",
        "user_agent": BROWSER_HEADERS["User-Agent"],
    }
    proxy_url = os.environ.get("URL_CHECKER_HEADLESS_PROXY", "").strip()
    if proxy_url:
        context_kwargs["proxy"] = {"server": proxy_url}

    context = await browser.new_context(**context_kwargs)
    try:
        target_reg_domain = get_registrable_domain(urllib.parse.urlsplit(target_url).hostname or "")
        telemetry_key = f"__uc_{secrets.token_hex(8)}"

        async def _ssrf_route_guard(route) -> None:
            req = route.request
            req_url = req.url
            if req.resource_type in {"media", "font"}:
                await route.abort("blockedbyclient")
                return

            if req_url.startswith(("http://", "https://")):
                try:
                    await async_validate_and_resolve_url(req_url, timeout=2.0)
                except SSRFBlockedError:
                    res.blocked_ssrf_subrequests.append(req_url)
                    await route.abort("blockedbyclient")
                    return
            elif not req_url.startswith(("about:", "data:", "blob:")):
                res.blocked_ssrf_subrequests.append(req_url)
                await route.abort("blockedbyclient")
                return

            await route.continue_()

        await context.route("**/*", _ssrf_route_guard)
        page = await context.new_page()

        # Не позволяем alert/confirm/prompt/beforeunload подвесить сканирование
        page.on("dialog", lambda d: asyncio.create_task(_safe_dismiss_dialog(d)))

        await page.add_init_script(_build_runtime_hooks_script(telemetry_key))

        def _on_request(req) -> None:
            url_str = req.url or ""
            if _TELEGRAM_BOT_RE.search(url_str) or _DISCORD_WEBHOOK_RE.search(url_str) or _SLACK_WEBHOOK_RE.search(url_str):
                if url_str not in res.runtime_exfil_urls:
                    res.runtime_exfil_urls.append(url_str)

            if req.method in {"POST", "PUT"} and url_str.startswith(("http://", "https://")):
                req_host = urllib.parse.urlsplit(url_str).hostname or ""
                req_reg = get_registrable_domain(req_host)
                if req_reg and req_reg != target_reg_domain and url_str not in res.external_post_requests:
                    res.external_post_requests.append(url_str)

        async def _verify_response_ip(resp) -> None:
            try:
                srv = await resp.server_addr()
                if not srv or not srv.get("ipAddress"):
                    return
                resp_ip = str(srv["ipAddress"])
                resp_parsed = urllib.parse.urlsplit(resp.url)
                if _is_safe_demo_loopback(resp_parsed):
                    return
                if is_forbidden_ip_str(resp_ip):
                    marker = f"{resp.url} -> {resp_ip}"
                    if marker not in res.blocked_ssrf_subrequests:
                        res.blocked_ssrf_subrequests.append(marker)
            except Exception:
                pass

        page.on("request", _on_request)
        page.on("response", lambda resp: asyncio.create_task(_verify_response_ip(resp)))

        await page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
        await page.wait_for_timeout(700)

        res.executed = True
        raw_content = await page.content()
        res.rendered_html = raw_content[:MAX_HEADLESS_HTML_CHARS]

        snapshot = await page.evaluate(
            """(key) => {
              const tel = window[key] || { clipboard: [], web3: [] };
              const scripts = Array.from(document.querySelectorAll('script'))
                .map((s) => (s.textContent || '').trim())
                .filter((t) => t.length > 0)
                .slice(0, 40)
                .map((t) => t.slice(0, 50000));
              const pwdCount = document.querySelectorAll("input[type='password']").length;
              let disguisedCount = 0;
              for (const inp of document.querySelectorAll("input:not([type='password']):not([type='hidden'])")) {
                try {
                  const cs = window.getComputedStyle(inp);
                  const wts = cs.getPropertyValue('-webkit-text-security') || '';
                  if (wts && wts !== 'none') disguisedCount += 1;
                } catch (_e) {}
              }
              const canvasDataUrls = [];
              for (const cv of document.querySelectorAll('canvas')) {
                if (canvasDataUrls.length >= 3) break;
                try {
                  if (cv.hasAttribute('hidden') || cv.getAttribute('aria-hidden') === 'true') continue;
                  const cs = window.getComputedStyle(cv);
                  if (cs.display === 'none' || cs.visibility === 'hidden' || Number(cs.opacity) === 0) continue;
                  const rect = cv.getBoundingClientRect();
                  const w = Number(rect.width || 0);
                  const h = Number(rect.height || 0);
                  if (!(w >= 64 && w <= 600 && h >= 64 && h <= 600)) continue;
                  const ratio = w / h;
                  if (ratio < 0.8 || ratio > 1.25) continue;
                  const bufW = Number(cv.width || w);
                  const bufH = Number(cv.height || h);
                  if (!(bufW >= 21 && bufW <= 600 && bufH >= 21 && bufH <= 600)) continue;
                  const dataUrl = cv.toDataURL('image/png');
                  if (typeof dataUrl === 'string' && dataUrl.startsWith('data:image/png;base64,') && dataUrl.length <= 350000) {
                    canvasDataUrls.push(dataUrl);
                  }
                } catch (_e) {}
              }
              return {
                clipboard: Array.isArray(tel.clipboard) ? tel.clipboard : [],
                web3: Array.isArray(tel.web3) ? tel.web3 : [],
                scripts,
                pwdCount,
                disguisedCount,
                canvasDataUrls,
              };
            }""",
            telemetry_key,
        )

        if isinstance(snapshot, dict):
            res.intercepted_clipboard_writes = [str(c) for c in snapshot.get("clipboard", [])]
            res.intercepted_web3_calls = [
                c for c in snapshot.get("web3", []) if isinstance(c, dict)
            ]
            res.dynamic_scripts = [str(s) for s in snapshot.get("scripts", []) if s]
            res.dynamic_password_inputs = int(snapshot.get("pwdCount", 0))
            res.disguised_password_inputs = int(snapshot.get("disguisedCount", 0))
            res.canvas_data_urls = [
                str(u)
                for u in snapshot.get("canvasDataUrls", [])
                if isinstance(u, str) and u.startswith("data:image/png;base64,") and len(u) <= 350_000
            ][:3]

        evaluate_headless_telemetry(res, target_url)
    finally:
        try:
            await context.close()
        except Exception:
            pass


async def inspect_with_headless_browser(target_url: str, timeout_ms: int = 6000) -> HeadlessInspectResult:
    """
    Второй этап глубокой проверки (опциональный, защищённый от SSRF, утечек и OOM):
    - Использует переиспользуемый процесс Chromium с новым изолированным BrowserContext на каждый скан;
    - Валидирует КАЖДЫЙ сетевой подзапрос через неблокирующий aiodns/SSRF guard + проверку server_addr() IP;
    - Блокирует Service Workers, автозагрузки (accept_downloads=False), диалоги и медиа/шрифты;
    - Перехватывает runtime-вызовы clipboard (ClickFix), window.ethereum (Web3-дрейнеры),
      эксфильтрацию в Telegram/Discord и скрытые -webkit-text-security поля.
    """
    res = HeadlessInspectResult()
    try:
        await async_validate_and_resolve_url(target_url, timeout=2.5)
    except Exception as ssrf_exc:
        res.error = str(ssrf_exc)
        return res

    if not is_playwright_available():
        res.error = "Playwright не установлен (используется статический деобфускатор)"
        return res

    _lock, sem = _BROWSER_POOL._ensure_loop_primitives()
    hard_timeout_sec = max(3.0, (timeout_ms / 1000.0) + 3.0)

    try:
        async with sem:
            await asyncio.wait_for(
                _run_isolated_context_inspection(target_url, timeout_ms, res),
                timeout=hard_timeout_sec,
            )
    except asyncio.TimeoutError:
        res.error = f"Headless execution timed out after {hard_timeout_sec:.1f}s"
        await _BROWSER_POOL.invalidate_on_error()
    except Exception as exc:
        res.error = f"Headless execution note: {exc}"
        await _BROWSER_POOL.invalidate_on_error()

    return res
