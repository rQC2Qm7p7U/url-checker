from __future__ import annotations

import hmac
import http.cookies
import os
import secrets
import threading
import time
from collections import deque
from typing import Optional

from backend.common.atomic_io import atomic_write_text
from backend.storage import DATA_DIR, ensure_private_data_dir

TOKEN_FILE = DATA_DIR / "scanner_token.txt"

ALLOWED_LOCAL_ORIGINS = {
    "http://127.0.0.1:8000",
    "http://localhost:8000",
}

ALLOWED_HOSTS = {
    "127.0.0.1:8000",
    "localhost:8000",
    "127.0.0.1",
    "localhost",
}

ALLOWED_CLIENT_IDS = {
    "web-dashboard",
    "chrome-extension-mv3",
}

SESSION_COOKIE_NAME = "url_checker_session"
SESSION_TTL_SECONDS = 12 * 3600  # 12 часов

DASHBOARD_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def _write_token_atomic(token: str) -> None:
    """Атомарно записывает токен с правами 0600 с момента создания (исключает гонку CWE-377 TOCTOU)."""
    atomic_write_text(TOKEN_FILE, token, mode=0o600)


def _load_or_create_api_token() -> str:
    env_tok = os.environ.get("URL_CHECKER_API_TOKEN", "").strip()
    if env_tok:
        return env_tok
    ensure_private_data_dir(DATA_DIR)
    if TOKEN_FILE.is_file():
        existing = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            try:
                os.chmod(TOKEN_FILE, 0o600)
            except OSError:
                pass
            return existing
    new_token = secrets.token_hex(24)
    _write_token_atomic(new_token)
    return new_token


_TOKEN_LOCK = threading.Lock()
_API_TOKEN: Optional[str] = None


def get_api_token() -> str:
    """Лениво загружает или создаёт API_TOKEN (не создаёт файл при импорте в Native Messaging режиме)."""
    global _API_TOKEN
    if _API_TOKEN is None:
        with _TOKEN_LOCK:
            if _API_TOKEN is None:
                _API_TOKEN = _load_or_create_api_token()
    return _API_TOKEN


class _SessionStore:
    """Хранилище серверных HttpOnly-сессий веб-панели (токен не хранится в localStorage)."""

    def __init__(self, max_sessions: int = 100) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}
        self._max_sessions = max_sessions

    def create(self) -> str:
        sid = secrets.token_urlsafe(32)
        exp = time.time() + SESSION_TTL_SECONDS
        with self._lock:
            self._prune_locked()
            if len(self._sessions) >= self._max_sessions:
                oldest = min(self._sessions, key=self._sessions.get)  # type: ignore[arg-type]
                self._sessions.pop(oldest, None)
            self._sessions[sid] = exp
        return sid

    def is_valid(self, sid: Optional[str]) -> bool:
        if not sid:
            return False
        now = time.time()
        with self._lock:
            exp = self._sessions.get(sid)
            if exp is None or exp < now:
                self._sessions.pop(sid, None)
                return False
            return True

    def revoke(self, sid: Optional[str]) -> None:
        if not sid:
            return
        with self._lock:
            self._sessions.pop(sid, None)

    def clear_all(self) -> None:
        with self._lock:
            self._sessions.clear()

    def _prune_locked(self) -> None:
        now = time.time()
        expired = [k for k, v in self._sessions.items() if v < now]
        for k in expired:
            self._sessions.pop(k, None)


class _AuthBruteForceGuard:
    """Ограничивает число неудачных попыток авторизации (с лимитом отслеживаемых IP против утечки памяти)."""

    def __init__(
        self,
        max_failures: int = 10,
        window_seconds: int = 60,
        lockout_seconds: int = 60,
        max_tracked_ips: int = 1000,
    ) -> None:
        self._lock = threading.Lock()
        self._max_failures = max_failures
        self._window = window_seconds
        self._lockout = lockout_seconds
        self._max_tracked_ips = max_tracked_ips
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    def _evict_if_full_locked(self, now: float) -> None:
        if len(self._failures) >= self._max_tracked_ips:
            stale = [ip for ip, dq in self._failures.items() if not dq or (now - dq[-1]) > self._window]
            for ip in stale:
                self._failures.pop(ip, None)
            while len(self._failures) >= self._max_tracked_ips:
                self._failures.pop(next(iter(self._failures)), None)
        if len(self._locked_until) >= self._max_tracked_ips:
            expired = [ip for ip, until in self._locked_until.items() if until <= now]
            for ip in expired:
                self._locked_until.pop(ip, None)
            while len(self._locked_until) >= self._max_tracked_ips:
                self._locked_until.pop(next(iter(self._locked_until)), None)

    def is_locked_out(self, client_ip: str) -> bool:
        now = time.time()
        with self._lock:
            until = self._locked_until.get(client_ip, 0.0)
            if until > now:
                return True
            if until:
                self._locked_until.pop(client_ip, None)
            return False

    def record_failure(self, client_ip: str) -> None:
        now = time.time()
        with self._lock:
            self._evict_if_full_locked(now)
            q = self._failures.setdefault(client_ip, deque())
            q.append(now)
            while q and (now - q[0]) > self._window:
                q.popleft()
            if len(q) >= self._max_failures:
                self._locked_until[client_ip] = now + self._lockout
                q.clear()

    def reset(self, client_ip: str) -> None:
        with self._lock:
            self._failures.pop(client_ip, None)
            self._locked_until.pop(client_ip, None)


session_store = _SessionStore()
auth_brute_force_guard = _AuthBruteForceGuard()


def rotate_api_token() -> str:
    """Атомарно перевыпускает API_TOKEN (chmod 0600) и сбрасывает все старые сессии."""
    global _API_TOKEN
    new_token = secrets.token_hex(24)
    _write_token_atomic(new_token)
    with _TOKEN_LOCK:
        _API_TOKEN = new_token
    session_store.clear_all()
    return new_token


def extract_session_cookie(cookie_header: Optional[str]) -> Optional[str]:
    if not cookie_header:
        return None
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(cookie_header)
        morsel = jar.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else None
    except Exception:
        return None


def is_allowed_host(host_header: Optional[str]) -> bool:
    """Защита от DNS Rebinding: проверяет, что заголовок Host строго локальный."""
    if not host_header:
        return False
    return host_header.strip().lower() in ALLOWED_HOSTS


def is_allowed_origin(origin: Optional[str]) -> bool:
    """
    Разрешает только веб-панель (http://127.0.0.1:8000, http://localhost:8000)
    и браузерные расширения (chrome-extension://, moz-extension://).
    Origin: null и любые внешние домены блокируются.
    """
    if not origin:
        return True
    orig = origin.strip()
    if orig.lower() == "null":
        return False
    return (
        orig in ALLOWED_LOCAL_ORIGINS
        or orig.startswith("chrome-extension://")
        or orig.startswith("moz-extension://")
    )


def verify_api_request_security(
    path: str,
    method: str,
    host_header: Optional[str],
    origin_header: Optional[str],
    sec_fetch_site: Optional[str],
    client_header: Optional[str],
    token_header: Optional[str],
    cookie_header: Optional[str] = None,
    client_ip: str = "127.0.0.1",
) -> tuple[bool, int, str]:
    """
    Многоуровневая защита локального API (v3.2):
    1. Проверка заголовка Host (защита от DNS Rebinding).
    2. Проверка заголовка Origin (блокировка Origin: null и внешних сайтов).
    3. Проверка Sec-Fetch-Site (блокировка cross-site запросов от обычных веб-страниц).
    4. Защита от подбора токена (brute-force lockout -> 429).
    5. Авторизация по X-Scanner-Token (расширение/CLI) ИЛИ HttpOnly SameSite=Strict cookie (веб-панель).
    """
    if not is_allowed_host(host_header):
        return False, 403, "Заголовок Host заблокирован защитой от DNS Rebinding."

    if not is_allowed_origin(origin_header):
        return False, 403, f"Origin '{origin_header}' заблокирован политикой безопасности."

    is_extension_origin = bool(
        origin_header
        and (
            origin_header.startswith("chrome-extension://")
            or origin_header.startswith("moz-extension://")
        )
    )

    sec_site_low = (sec_fetch_site or "").lower()
    if sec_site_low in {"cross-site", "same-site"} and not is_extension_origin:
        return (
            False,
            403,
            f"Запросы с Sec-Fetch-Site='{sec_fetch_site}' (включая другие локальные порты) запрещены.",
        )

    if path == "/api/v1/auth-bootstrap":
        if os.environ.get("URL_CHECKER_DISABLE_BOOTSTRAP", "1") == "1":
            return (
                False,
                403,
                "Автоматическая выдача токена отключена по умолчанию (URL_CHECKER_DISABLE_BOOTSTRAP=1). "
                "Используйте токен из консоли или файла data/scanner_token.txt.",
            )
        if client_header not in ALLOWED_CLIENT_IDS:
            return False, 403, "Отсутствует обязательный заголовок X-Scanner-Client."
        return True, 200, "OK"

    if path in {"/api/v1/auth/login", "/api/v1/auth/logout"}:
        if client_header != "web-dashboard":
            return False, 403, "Запросы login/logout требуют заголовок X-Scanner-Client: web-dashboard."
        return True, 200, "OK"

    if path == "/api/v1/auth/status":
        return True, 200, "OK"

    protected_api = (
        path == "/api/v1/scan"
        or path == "/api/v1/unshorten"
        or path == "/api/v1/history"
        or path == "/api/v1/metrics"
        or path == "/api/v1/auth/rotate-token"
        or path == "/api/v1/user-rules"
        or path.startswith("/api/v1/user-rules/")
        or (path.startswith("/api/v1/scan/") and method != "OPTIONS")
    )
    if protected_api:
        if auth_brute_force_guard.is_locked_out(client_ip):
            return False, 429, "Слишком много неудачных попыток авторизации. Повторите через 60 секунд."

        api_token = get_api_token()
        has_valid_token = bool(token_header and hmac.compare_digest(token_header.strip(), api_token))
        session_id = extract_session_cookie(cookie_header)
        # Авторизация через HttpOnly cookie требует обязательного кастомного заголовка X-Scanner-Client
        # (защита от CSRF и атак с соседних локальных портов RFC 6265bis)
        has_valid_cookie = (
            session_store.is_valid(session_id)
            and client_header == "web-dashboard"
            and not is_extension_origin
        )

        if not (has_valid_token or has_valid_cookie):
            auth_brute_force_guard.record_failure(client_ip)
            return False, 401, "Недействительный или отсутствующий токен X-Scanner-Token (либо неактивная сессия)."

        auth_brute_force_guard.reset(client_ip)

    return True, 200, "OK"
