from __future__ import annotations

import hmac
import json
import mimetypes
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Optional

from backend.app_service import default_scanner_service
from backend.demos import ALLOWED_SSRF_DEMO_TARGETS, get_demo_csp, resolve_demo_html
from backend.headless import shutdown_headless_pool
from backend.metrics import metrics_registry
from backend.models import ScanRequest
from backend.scanner.engine import SCAN_SEMAPHORE
from backend.server.async_bridge import run_async_task
from backend.user_rules import MAX_IMPORT_BYTES
from backend.server.security import (
    DASHBOARD_CSP,
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    auth_brute_force_guard,
    extract_session_cookie,
    get_api_token,
    is_allowed_host,
    is_allowed_origin,
    rotate_api_token,
    session_store,
    verify_api_request_security,
)

BASE_DIR = Path(__file__).resolve().parent.parent.parent
WEB_DIR = BASE_DIR / "web_dashboard"


class UrlCheckerHTTPRequestHandler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        super().setup()
        # Защита от Slowloris DoS: ограничиваем время чтения медленных сокетов
        self.connection.settimeout(10.0)

    def log_message(self, format_str: str, *args) -> None:
        return

    def _send_common_security_headers(
        self,
        include_csp: bool = False,
        custom_csp: Optional[str] = None,
    ) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if custom_csp:
            self.send_header("Content-Security-Policy", custom_csp)
        elif include_csp:
            self.send_header("Content-Security-Policy", DASHBOARD_CSP)

    def _send_no_store_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")

    def _send_cors_headers(self) -> None:
        origin = self.headers.get("Origin")
        if origin and is_allowed_origin(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, X-Scanner-Client, X-Scanner-Token",
            )
            self.send_header("Vary", "Origin")

    def _send_json(self, status_code: int, payload: object) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._send_no_store_headers()
        self._send_common_security_headers(include_csp=False)
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _send_json_with_cookie(self, status_code: int, payload: object, cookie_value: str) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Set-Cookie", cookie_value)
        self._send_no_store_headers()
        self._send_common_security_headers(include_csp=False)
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, status_code: int, html: str, csp_policy: Optional[str] = None) -> None:
        raw = html.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._send_no_store_headers()
        self._send_common_security_headers(include_csp=False, custom_csp=csp_policy)
        self.end_headers()
        self.wfile.write(raw)

    def _enforce_security(self, path: str, method: str) -> bool:
        if not is_allowed_host(self.headers.get("Host")):
            self._send_json(403, {"detail": "Заголовок Host заблокирован защитой от DNS Rebinding."})
            return False

        if not path.startswith("/api/"):
            return True

        client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        ok, code, msg = verify_api_request_security(
            path=path,
            method=method,
            host_header=self.headers.get("Host"),
            origin_header=self.headers.get("Origin"),
            sec_fetch_site=self.headers.get("Sec-Fetch-Site"),
            client_header=self.headers.get("X-Scanner-Client"),
            token_header=self.headers.get("X-Scanner-Token"),
            cookie_header=self.headers.get("Cookie"),
            client_ip=client_ip,
        )
        if not ok:
            self._send_json(code, {"detail": msg})
            return False
        return True

    def do_OPTIONS(self) -> None:
        if not is_allowed_host(self.headers.get("Host")) or not is_allowed_origin(self.headers.get("Origin")):
            self._send_json(403, {"detail": "CORS preflight rejected."})
            return
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def _serve_static_dashboard(self, path: str) -> None:
        rel_path = "index.html" if path in {"", "/"} else path.lstrip("/")
        target_file = (WEB_DIR / rel_path).resolve()
        # Безопасная проверка Path Traversal через is_relative_to (вместо уязвимого str.startswith)
        if not target_file.is_relative_to(WEB_DIR.resolve()) or not target_file.is_file():
            self._send_json(404, {"detail": "Ресурс не найден"})
            return

        mime, _ = mimetypes.guess_type(str(target_file))
        content = target_file.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self._send_common_security_headers(include_csp=(rel_path.endswith(".html")))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if not self._enforce_security(path, "GET"):
            return

        if path == "/api/v1/health":
            self._send_json(200, default_scanner_service.get_health())
            return

        if path == "/api/v1/auth/status":
            sid = extract_session_cookie(self.headers.get("Cookie"))
            self._send_json(200, {"authenticated": session_store.is_valid(sid)})
            return

        if path == "/api/v1/auth-bootstrap":
            self._send_json(200, {"token": get_api_token()})
            return

        if path == "/api/v1/metrics":
            self._send_json(200, default_scanner_service.get_metrics())
            return

        if path == "/api/v1/demos":
            self._send_json(200, default_scanner_service.list_demos())
            return

        if path == "/api/v1/user-rules":
            self._send_json(200, default_scanner_service.get_user_rules())
            return

        if path == "/api/v1/user-rules/export":
            self._send_json(200, default_scanner_service.export_user_rules())
            return

        if path == "/api/v1/history":
            qs = urllib.parse.parse_qs(parsed.query)
            raw_limit = qs.get("limit", ["25"])[0]
            try:
                limit = int(raw_limit)
            except ValueError:
                self._send_json(400, {"detail": "Параметр 'limit' должен быть целым числом."})
                return
            self._send_json(200, default_scanner_service.list_history(limit=limit))
            return

        if path.startswith("/api/v1/scan/"):
            scan_id = urllib.parse.unquote(path.removeprefix("/api/v1/scan/"))
            rep_dict = default_scanner_service.get_scan_by_id(scan_id)
            if not rep_dict:
                self._send_json(404, {"detail": "Отчет о сканировании не найден"})
            else:
                self._send_json(200, rep_dict)
            return

        if path.rstrip("/") == "/demo/ssrf-redirect":
            qs = urllib.parse.parse_qs(parsed.query)
            requested_loc = qs.get(
                "target",
                ["http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
            )[0]
            # Защита от Open Redirect и CRLF Injection: разрешены только фиксированные тестовые цели
            if "\r" in requested_loc or "\n" in requested_loc or requested_loc not in ALLOWED_SSRF_DEMO_TARGETS:
                self._send_json(400, {"detail": "Недопустимая цель для /demo/ssrf-redirect."})
                return
            self.send_response(302)
            self.send_header("Location", requested_loc)
            self.send_header("Content-Length", "0")
            self._send_no_store_headers()
            self.end_headers()
            return

        demo_html = resolve_demo_html(path)
        if demo_html is not None:
            self._send_html(200, demo_html, csp_policy=get_demo_csp(path))
            return

        self._serve_static_dashboard(path)

    def _handle_auth_login(self) -> None:
        client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        if auth_brute_force_guard.is_locked_out(client_ip):
            self._send_json(429, {"detail": "Слишком много неудачных попыток входа. Повторите через 60 секунд."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(min(max(length, 0), 4096))
            payload = json.loads(raw_body.decode("utf-8"))
            candidate = str(payload.get("token", "")).strip() if isinstance(payload, dict) else ""
        except Exception:
            self._send_json(400, {"detail": "Некорректный JSON-запрос авторизации."})
            return

        if not candidate or not hmac.compare_digest(candidate, get_api_token()):
            auth_brute_force_guard.record_failure(client_ip)
            self._send_json(401, {"detail": "Неверный код сопряжения (X-Scanner-Token)."})
            return

        auth_brute_force_guard.reset(client_ip)
        sid = session_store.create()
        cookie_hdr = f"{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECONDS}"
        self._send_json_with_cookie(200, {"authenticated": True}, cookie_hdr)

    def _handle_scan_post(self) -> None:
        # Читаем и валидируем JSON ДО захвата SCAN_SEMAPHORE (защита от Slowloris-исчерпания слотов)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"detail": "Некорректный заголовок Content-Length."})
            return

        if length <= 0 or length > 5 * 1024 * 1024:
            self._send_json(400, {"detail": "Недопустимый размер тела запроса."})
            return

        try:
            raw_body = self.rfile.read(length)
        except TimeoutError:
            self._send_json(408, {"detail": "Превышено время чтения тела запроса."})
            return
        except OSError:
            self._send_json(400, {"detail": "Ошибка чтения тела запроса."})
            return

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"detail": "Тело запроса должно быть валидным JSON."})
            return

        if not isinstance(payload, dict):
            self._send_json(400, {"detail": "JSON-запрос должен быть объектом."})
            return

        url_val = str(payload.get("url", "")).strip()
        if not url_val or len(url_val) > 4096:
            self._send_json(422, {"detail": "Поле 'url' обязательно и не должно превышать 4096 символов."})
            return

        rendered_html = payload.get("rendered_html")
        if rendered_html is not None and not isinstance(rendered_html, str):
            self._send_json(400, {"detail": "Поле 'rendered_html' должно быть строкой."})
            return

        if not SCAN_SEMAPHORE.acquire(blocking=False):
            metrics_registry.record_rate_limit()
            self._send_json(
                429,
                {"detail": "Превышен лимит одновременных сканирований. Повторите запрос через несколько секунд."},
            )
            return

        try:
            # simulated_domain_age_days намеренно НЕ принимается из HTTP-запроса (защита от отравления кэша)
            req = ScanRequest(
                url=url_val,
                rendered_html=rendered_html,
                scan_external_scripts=bool(payload.get("scan_external_scripts", True)),
                force_rescan=bool(payload.get("force_rescan", False)),
                enable_reputation=bool(payload.get("enable_reputation", False)),
                enable_headless=bool(payload.get("enable_headless", False)),
                skip_network_fetch=bool(payload.get("skip_network_fetch", False)),
            )
            scan_timeout = 20.0 if req.enable_headless else 15.0
            report = run_async_task(default_scanner_service.run_scan(req), timeout=scan_timeout)
            self._send_json(200, report.model_dump())
        except TimeoutError:
            self._send_json(504, {"detail": "Превышено время ожидания завершения сканирования."})
        except Exception:
            self._send_json(500, {"detail": "Внутренняя ошибка при обработке запроса сканирования."})
        finally:
            SCAN_SEMAPHORE.release()

    def _read_json_body(self, max_bytes: int) -> Optional[dict]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"detail": "Некорректный заголовок Content-Length."})
            return None

        if length <= 0:
            self._send_json(400, {"detail": "Пустое тело запроса."})
            return None
        if length > max_bytes:
            self._send_json(413, {"detail": f"Размер тела запроса превышает лимит {max_bytes // 1024} КБ."})
            return None

        try:
            raw_body = self.rfile.read(length)
        except TimeoutError:
            self._send_json(408, {"detail": "Превышено время чтения тела запроса."})
            return None
        except OSError:
            self._send_json(400, {"detail": "Ошибка чтения тела запроса."})
            return None

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"detail": "Тело запроса должно быть валидным JSON."})
            return None

        if not isinstance(payload, dict):
            self._send_json(400, {"detail": "JSON-запрос должен быть объектом."})
            return None
        return payload

    def _handle_unshorten_post(self) -> None:
        payload = self._read_json_body(16 * 1024)
        if payload is None:
            return
        url_val = str(payload.get("url", "")).strip()
        if not url_val or len(url_val) > 4096:
            self._send_json(422, {"detail": "Поле 'url' обязательно и не должно превышать 4096 символов."})
            return

        if not SCAN_SEMAPHORE.acquire(blocking=False):
            metrics_registry.record_rate_limit()
            self._send_json(
                429,
                {"detail": "Превышен лимит одновременных запросов. Повторите попытку через несколько секунд."},
            )
            return

        try:
            protect_one_time = bool(payload.get("protect_one_time", True))
            result = run_async_task(
                default_scanner_service.unshorten_url(url_val, protect_one_time=protect_one_time),
                timeout=10.0,
            )
            self._send_json(200, result)
        except TimeoutError:
            self._send_json(504, {"detail": "Превышено время ожидания раскрытия ссылки."})
        except Exception:
            self._send_json(500, {"detail": "Внутренняя ошибка при раскрытии короткой ссылки."})
        finally:
            SCAN_SEMAPHORE.release()

    def _handle_user_rules_save(self) -> None:
        payload = self._read_json_body(MAX_IMPORT_BYTES)
        if payload is None:
            return
        try:
            saved = default_scanner_service.save_user_rules(payload)
            self._send_json(200, saved)
        except ValueError as exc:
            self._send_json(400, {"detail": str(exc)})

    def _handle_user_rules_import(self, query_string: str) -> None:
        payload = self._read_json_body(MAX_IMPORT_BYTES)
        if payload is None:
            return
        qs = urllib.parse.parse_qs(query_string)
        mode = str(payload.get("mode") or qs.get("mode", ["merge"])[0]).strip().lower()
        rules_payload = payload.get("rules") if "rules" in payload else payload
        try:
            result = default_scanner_service.import_user_rules(rules_payload, mode=mode)
            self._send_json(200, result)
        except ValueError as exc:
            self._send_json(400, {"detail": str(exc)})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if not self._enforce_security(parsed.path, "POST"):
            return

        if parsed.path == "/api/v1/auth/login":
            self._handle_auth_login()
            return

        if parsed.path == "/api/v1/auth/logout":
            sid = extract_session_cookie(self.headers.get("Cookie"))
            session_store.revoke(sid)
            clear_cookie = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            self._send_json_with_cookie(200, {"authenticated": False}, clear_cookie)
            return

        if parsed.path == "/api/v1/auth/rotate-token":
            new_tok = rotate_api_token()
            new_sid = session_store.create()
            cookie_hdr = f"{SESSION_COOKIE_NAME}={new_sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECONDS}"
            self._send_json_with_cookie(200, {"token": new_tok, "rotated": True}, cookie_hdr)
            return

        if parsed.path == "/api/v1/scan":
            self._handle_scan_post()
            return

        if parsed.path == "/api/v1/unshorten":
            self._handle_unshorten_post()
            return

        if parsed.path == "/api/v1/user-rules":
            self._handle_user_rules_save()
            return

        if parsed.path == "/api/v1/user-rules/import":
            self._handle_user_rules_import(parsed.query)
            return

        self._send_json(404, {"detail": "Эндпоинт не найден"})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if not self._enforce_security(parsed.path, "DELETE"):
            return

        if parsed.path == "/api/v1/history":
            self._send_json(200, default_scanner_service.clear_history())
            return

        self._send_json(404, {"detail": "Эндпоинт не найден"})


class BoundedThreadPoolHTTPServer(HTTPServer):
    """HTTP-сервер с ограниченным пулом потоков (защита от исчерпания потоков ОС при TCP-флуде)."""

    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, RequestHandlerClass, max_workers: int = 32) -> None:
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="urlchecker-http")
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address) -> None:
        self._pool.submit(self._handle_in_worker, request, client_address)

    def _handle_in_worker(self, request, client_address) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def server_close(self) -> None:
        try:
            self._pool.shutdown(wait=False, cancel_futures=True)
        finally:
            super().server_close()


def run_builtin_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    server = BoundedThreadPoolHTTPServer((host, port), UrlCheckerHTTPRequestHandler, max_workers=32)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            run_async_task(shutdown_headless_pool(), timeout=5.0)
        except Exception:
            pass
        server.server_close()
