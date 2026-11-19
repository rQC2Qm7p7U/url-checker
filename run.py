from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

from backend.fetcher import is_aiodns_available
from backend.headless import is_playwright_available
from backend.main import API_TOKEN, TOKEN_FILE, run_builtin_server
from backend.storage import DATA_DIR, ensure_private_data_dir
from backend.version import APP_VERSION

PID_FILE = DATA_DIR / "server.pid"
LOG_FILE = DATA_DIR / "server.log"


def _copy_token_to_clipboard(token: str) -> bool:
    if sys.platform != "darwin":
        return False
    try:
        subprocess.run(
            ["pbcopy"],
            input=token.encode("utf-8"),
            check=True,
            timeout=2.0,
        )
        return True
    except Exception:
        return False


def _print_banner(copied: bool = False) -> None:
    dns_mode = "aiodns (c-ares non-blocking)" if is_aiodns_available() else "stdlib fallback (isolated DNS pool)"
    hl_mode = "Playwright Chromium Pool (активен)" if is_playwright_available() else "не установлен (статический режим)"
    print("=" * 72, flush=True)
    print(f"🛡️  URL Checker (v{APP_VERSION} Hardened) запущен на http://127.0.0.1:8000", flush=True)
    print(f"🔑 Код сопряжения (X-Scanner-Token): {API_TOKEN}", flush=True)
    if copied:
        print("📋 Код сопряжения автоматически скопирован в буфер обмена (Cmd + V)!", flush=True)
    print(f"📄 Файл токена (chmod 0600):         {TOKEN_FILE}", flush=True)
    print(f"🌐 DNS-резолвер:                     {dns_mode}", flush=True)
    print(f"🧪 2-й этап (Headless-песочница):    {hl_mode}", flush=True)
    print("ℹ️  По умолчанию URL_CHECKER_DISABLE_BOOTSTRAP=1 (введите код сопряжения в веб-панели/расширении)", flush=True)
    print("=" * 72, flush=True)


def _start_background() -> None:
    ensure_private_data_dir(DATA_DIR)
    if PID_FILE.is_file():
        try:
            old_pid = int(PID_FILE.read_text(encoding="utf-8").strip())
            os.kill(old_pid, 0)
            copied = _copy_token_to_clipboard(API_TOKEN)
            print(f"ℹ️  Сервер уже запущен в фоне (PID {old_pid}) на http://127.0.0.1:8000")
            print(f"🔑 Код сопряжения (X-Scanner-Token): {API_TOKEN}")
            if copied:
                print("📋 Код сопряжения скопирован в буфер обмена (Cmd + V).")
            return
        except (ValueError, OSError):
            PID_FILE.unlink(missing_ok=True)

    log_fd = os.open(str(LOG_FILE), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        proc = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__)],
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=log_fd,
            start_new_session=True,
            close_fds=True,
        )
    finally:
        os.close(log_fd)

    time.sleep(0.4)
    if proc.poll() is not None:
        print(f"⚠️  Не удалось запустить сервер в фоне. Проверьте лог: {LOG_FILE}")
        sys.exit(1)

    pid_fd = os.open(str(PID_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(pid_fd, "w", encoding="utf-8") as fp:
        fp.write(str(proc.pid))

    copied = _copy_token_to_clipboard(API_TOKEN)
    _print_banner(copied=copied)
    print(f"🚀 Сервер отвязан от терминала и работает в фоне (PID {proc.pid}).")
    print(f"🛑 Для остановки выполните: python3 run.py --stop", flush=True)


def _stop_background() -> None:
    if not PID_FILE.is_file():
        print("ℹ️  Фоновый сервер не запущен (файл PID не найден).")
        return
    try:
        pid = int(PID_FILE.read_text(encoding="utf-8").strip())
        os.kill(pid, signal.SIGTERM)
        print(f"🛑 Фоновый сервер (PID {pid}) остановлен.")
    except (ValueError, OSError) as exc:
        print(f"ℹ️  Процесс уже завершён ({exc}).")
    finally:
        PID_FILE.unlink(missing_ok=True)


if __name__ == "__main__":
    if "--bg" in sys.argv:
        _start_background()
    elif "--stop" in sys.argv:
        _stop_background()
    else:
        _print_banner(copied=False)
        run_builtin_server(host="127.0.0.1", port=8000)
