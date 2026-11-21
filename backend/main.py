"""
Тонкий фасад обратной совместимости для `backend.main`.

Основная логика разделена по доменным модулям:
- `backend.demos` — встроенные демо-страницы и их CSP;
- `backend.scanner.engine` / `backend.scanner.checks` — конвейер сканирования;
- `backend.app_service` — единый транспортно-независимый фасад `ScannerService`;
- `backend.server.security` / `backend.server.http_server` / `backend.server.async_bridge` — HTTP-сервер и защита API.
"""

from __future__ import annotations

from backend.app_service import ScannerService, default_scanner_service
from backend.demos import (
    ALLOWED_SSRF_DEMO_TARGETS,
    DEMO_PAGES,
    DEMO_SAFE_CSP,
    DEMO_SANDBOX_CSP,
    get_demo_csp,
    get_demo_scenarios_list,
    resolve_demo_html,
)
from backend.fetcher import safe_fetch_page
from backend.headless import inspect_with_headless_browser
from backend.models import ScanReport, ScanRequest
from backend.scanner.checks import build_scan_checks as _build_scan_checks, status_from_findings as _status_from_findings
from backend.scanner.engine import (
    MAX_CONCURRENT_SCANS,
    SCAN_SEMAPHORE,
    execute_scan as _engine_execute_scan,
    get_default_storage,
    merge_headless_result as _merge_headless_result,
    normalize_url as _normalize_url,
    run_content_analyzers as _run_content_analyzers,
)
from backend.server.async_bridge import run_async_task
from backend.server.http_server import (
    BASE_DIR,
    WEB_DIR,
    BoundedThreadPoolHTTPServer,
    UrlCheckerHTTPRequestHandler,
    run_builtin_server,
)
from backend.server.security import (
    ALLOWED_CLIENT_IDS,
    ALLOWED_HOSTS,
    ALLOWED_LOCAL_ORIGINS,
    DASHBOARD_CSP,
    DATA_DIR,
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    TOKEN_FILE,
    _AuthBruteForceGuard,
    _SessionStore,
    _load_or_create_api_token,
    _write_token_atomic,
    auth_brute_force_guard,
    extract_session_cookie,
    get_api_token,
    is_allowed_host,
    is_allowed_origin,
    rotate_api_token as _security_rotate_api_token,
    session_store,
    verify_api_request_security,
)

API_TOKEN = get_api_token()
storage = get_default_storage()


def rotate_api_token() -> str:
    global API_TOKEN
    API_TOKEN = _security_rotate_api_token()
    return API_TOKEN


async def execute_scan(req: ScanRequest, hop_fetcher=None) -> ScanReport:
    """Совместимая обёртка: пробрасывает `safe_fetch_page` и `inspect_with_headless_browser` этого модуля."""
    return await _engine_execute_scan(
        req,
        hop_fetcher=hop_fetcher,
        storage=storage,
        page_fetcher=safe_fetch_page,
        headless_inspector=inspect_with_headless_browser,
    )


__all__ = [
    "ALLOWED_CLIENT_IDS",
    "ALLOWED_HOSTS",
    "ALLOWED_LOCAL_ORIGINS",
    "ALLOWED_SSRF_DEMO_TARGETS",
    "API_TOKEN",
    "BASE_DIR",
    "BoundedThreadPoolHTTPServer",
    "DASHBOARD_CSP",
    "DEMO_PAGES",
    "DEMO_SAFE_CSP",
    "DEMO_SANDBOX_CSP",
    "MAX_CONCURRENT_SCANS",
    "SCAN_SEMAPHORE",
    "SESSION_COOKIE_NAME",
    "SESSION_TTL_SECONDS",
    "ScannerService",
    "TOKEN_FILE",
    "UrlCheckerHTTPRequestHandler",
    "WEB_DIR",
    "_AuthBruteForceGuard",
    "_SessionStore",
    "_build_scan_checks",
    "_load_or_create_api_token",
    "_merge_headless_result",
    "_normalize_url",
    "_run_content_analyzers",
    "_status_from_findings",
    "_write_token_atomic",
    "auth_brute_force_guard",
    "default_scanner_service",
    "execute_scan",
    "extract_session_cookie",
    "get_api_token",
    "get_demo_csp",
    "get_demo_scenarios_list",
    "inspect_with_headless_browser",
    "is_allowed_host",
    "is_allowed_origin",
    "resolve_demo_html",
    "rotate_api_token",
    "run_async_task",
    "run_builtin_server",
    "safe_fetch_page",
    "session_store",
    "storage",
    "verify_api_request_security",
]
