from __future__ import annotations

import importlib
import importlib.util
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from backend import storage as _storage

ALLOWED_INSTALL_TARGETS = {"all", "aiodns", "playwright"}
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PERCENT_RE = re.compile(r"\b(\d{1,3})%")
_QUARANTINE_CLEARED_DIRS: set[str] = set()


def _clear_macos_quarantine(target_dir: Path) -> None:
    """
    На macOS процессы, запущенные из Chrome (Native Messaging Host), автоматически помечают
    скачанные файлы атрибутом com.apple.quarantine, из-за чего Gatekeeper блокирует .so/.dylib
    и бинарники Chromium/Node. Снимаем карантин с изолированного каталога ускорителей приложения.
    """
    if sys.platform != "darwin" or not target_dir.exists():
        return
    try:
        subprocess.run(
            ["xattr", "-dr", "com.apple.quarantine", str(target_dir)],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
    except Exception:
        pass


@dataclass(frozen=True)
class AcceleratorsPaths:
    root_dir: Path
    site_packages_dir: Path
    browsers_dir: Path
    default_playwright_cache: Path


def _get_default_playwright_cache() -> Path:
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library/Caches/ms-playwright"
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            return Path(local_app_data) / "ms-playwright"
        return home / "AppData/Local/ms-playwright"
    xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg_cache:
        return Path(xdg_cache).expanduser() / "ms-playwright"
    return home / ".cache/ms-playwright"


def get_accelerators_paths() -> AcceleratorsPaths:
    """Возвращает изолированные пути установки ускорителей внутри каталога данных приложения."""
    root = _storage.DATA_DIR / "accelerators"
    return AcceleratorsPaths(
        root_dir=root,
        site_packages_dir=root / "site-packages",
        browsers_dir=root / "browsers",
        default_playwright_cache=_get_default_playwright_cache(),
    )


def activate_managed_accelerators() -> None:
    """Подключает локальный site-packages приложения в sys.path (если существует) без перезапуска процесса."""
    paths = get_accelerators_paths()
    sp = paths.site_packages_dir
    if sp.is_dir():
        root_key = str(paths.root_dir)
        if (
            sys.platform == "darwin"
            and root_key not in _QUARANTINE_CLEARED_DIRS
            and not accelerator_installer.is_in_progress()
        ):
            _clear_macos_quarantine(paths.root_dir)
            _QUARANTINE_CLEARED_DIRS.add(root_key)
        sp_str = str(sp)
        if sp_str not in sys.path:
            sys.path.insert(0, sp_str)
            importlib.invalidate_caches()


def _dir_has_chromium(base_dir: Path) -> bool:
    """Проверяет, есть ли в каталоге установленный бинарник Chromium (или chromium_headless_shell)."""
    if not base_dir.is_dir():
        return False
    try:
        for entry in base_dir.iterdir():
            if not entry.is_dir():
                continue
            name = entry.name.lower()
            if name.startswith("chromium-") or name.startswith("chromium_headless_shell-"):
                try:
                    if any(entry.iterdir()):
                        return True
                except OSError:
                    continue
    except OSError:
        return False
    return False


def resolve_playwright_browsers_path() -> Optional[Path]:
    """
    Возвращает путь для PLAYWRIGHT_BROWSERS_PATH, если используется управляемый каталог приложения.
    Если пользователь явно задал PLAYWRIGHT_BROWSERS_PATH или установил Chromium в системный кэш вручную,
    возвращает None (Playwright использует стандартный путь).
    """
    explicit = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if explicit and explicit != "0":
        return None
    paths = get_accelerators_paths()
    if _dir_has_chromium(paths.browsers_dir):
        return paths.browsers_dir
    return None


def has_chromium_binary() -> tuple[bool, Optional[str], Optional[str]]:
    """
    Ищет установленный Chromium для Playwright.
    Возвращает (installed, source: 'managed'|'system'|None, location_str|None).
    """
    paths = get_accelerators_paths()

    explicit = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if explicit and explicit != "0":
        exp_path = Path(explicit).expanduser()
        if _dir_has_chromium(exp_path):
            source = "managed" if _is_path_inside(exp_path, paths.root_dir) else "system"
            return True, source, str(exp_path)

    if _dir_has_chromium(paths.browsers_dir):
        return True, "managed", str(paths.browsers_dir)

    if _dir_has_chromium(paths.default_playwright_cache):
        return True, "system", str(paths.default_playwright_cache)

    return False, None, None


def _is_path_inside(candidate: Path, parent: Path) -> bool:
    try:
        return candidate.resolve().is_relative_to(parent.resolve())
    except OSError:
        return False


def _detect_package_location(module_name: str) -> tuple[bool, Optional[str], Optional[str]]:
    """Проверяет наличие Python-пакета и определяет, установлен он в папке приложения или в системе."""
    activate_managed_accelerators()
    spec = importlib.util.find_spec(module_name)
    if spec is None:
        return False, None, None

    origin = spec.origin
    if not origin and spec.submodule_search_locations:
        origin = next(iter(spec.submodule_search_locations), None)
    if not origin:
        return True, "system", None

    origin_path = Path(origin)
    paths = get_accelerators_paths()
    source = "managed" if _is_path_inside(origin_path, paths.site_packages_dir) else "system"
    return True, source, str(origin_path.parent)


def _format_manual_commands(python_bin: str) -> dict[str, str]:
    py = shlex.quote(python_bin) if " " in python_bin else python_bin
    return {
        "all": f"{py} -m pip install aiodns playwright && {py} -m playwright install chromium",
        "aiodns": f"{py} -m pip install aiodns",
        "playwright": f"{py} -m pip install playwright && {py} -m playwright install chromium",
    }


def _sanitize_log_line(line: str) -> str:
    clean = _ANSI_ESCAPE_RE.sub("", line).replace("\r", "").strip()
    return clean[:300]


class AcceleratorInstaller:
    """Фоновый установщик aiodns и Playwright Chromium в изолированный каталог приложения."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._active_proc: Optional[subprocess.Popen[str]] = None
        self._in_progress: bool = False
        self._target: Optional[str] = None
        self._stage: str = "idle"
        self._stage_label: str = ""
        self._percent: int = 0
        self._started_at: float = 0.0
        self._finished_at: float = 0.0
        self._error: Optional[str] = None
        self._log_tail: deque[str] = deque(maxlen=40)

    def _set_state(
        self,
        *,
        stage: Optional[str] = None,
        stage_label: Optional[str] = None,
        percent: Optional[int] = None,
        error: Optional[str] = None,
        clear_error: bool = False,
    ) -> None:
        with self._lock:
            if stage is not None:
                self._stage = stage
            if stage_label is not None:
                self._stage_label = stage_label
            if percent is not None:
                self._percent = max(0, min(100, int(percent)))
            if clear_error:
                self._error = None
            elif error is not None:
                self._error = error

    def _append_log(self, line: str) -> None:
        clean = _sanitize_log_line(line)
        if not clean:
            return
        with self._lock:
            if self._log_tail and self._log_tail[-1] == clean:
                return
            self._log_tail.append(clean)

    def is_in_progress(self) -> bool:
        with self._lock:
            return self._in_progress

    def install_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "in_progress": self._in_progress,
                "target": self._target,
                "stage": self._stage,
                "stage_label": self._stage_label,
                "percent": self._percent,
                "started_at": self._started_at,
                "finished_at": self._finished_at,
                "error": self._error,
                "log_tail": list(self._log_tail),
            }

    def start_install(self, target: str = "all") -> tuple[bool, dict[str, Any]]:
        clean_target = (target or "all").strip().lower()
        if clean_target not in ALLOWED_INSTALL_TARGETS:
            raise ValueError(f"Недопустимая цель установки: '{target}'. Допустимо: all, aiodns, playwright.")

        already_running = False
        with self._lock:
            if self._in_progress:
                already_running = True
            else:
                self._in_progress = True
                self._target = clean_target
                self._stage = "preparing"
                self._stage_label = "Подготовка каталога установки..."
                self._percent = 5
                self._started_at = time.time()
                self._finished_at = 0.0
                self._error = None
                self._log_tail.clear()
                self._cancel_event.clear()

        if already_running:
            return False, get_accelerators_status()

        thread = threading.Thread(
            target=self._run_install_worker,
            args=(clean_target,),
            name="urlchecker-accel-installer",
            daemon=True,
        )
        thread.start()
        return True, get_accelerators_status()

    def cancel_install(self) -> tuple[bool, dict[str, Any]]:
        proc: Optional[subprocess.Popen[str]] = None
        was_running = False
        with self._lock:
            if self._in_progress:
                was_running = True
                self._cancel_event.set()
                proc = self._active_proc
                self._stage = "cancelling"
                self._stage_label = "Отмена установки..."

        if not was_running:
            return False, get_accelerators_status()

        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
            except OSError:
                pass

        return True, get_accelerators_status()

    def _run_subprocess(
        self,
        cmd: list[str],
        env: dict[str, str],
        *,
        percent_start: int,
        percent_end: int,
        progress_prefix: Optional[str] = None,
    ) -> int:
        if self._cancel_event.is_set():
            return -15

        self._append_log(f"$ {' '.join(cmd)}")
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        with self._lock:
            self._active_proc = proc

        try:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                if self._cancel_event.is_set():
                    break
                line = _sanitize_log_line(raw_line)
                if not line:
                    continue
                self._append_log(line)

                match = _PERCENT_RE.search(line)
                if match:
                    try:
                        sub_pct = max(0, min(100, int(match.group(1))))
                        mapped = percent_start + int((percent_end - percent_start) * (sub_pct / 100.0))
                        label = f"{progress_prefix} ({sub_pct}%)" if progress_prefix else None
                        self._set_state(percent=mapped, stage_label=label)
                    except ValueError:
                        pass
                elif "installing collected packages" in line.lower():
                    mid = percent_start + int((percent_end - percent_start) * 0.65)
                    self._set_state(percent=mid)
            rc = proc.wait()
            return rc
        finally:
            with self._lock:
                if self._active_proc is proc:
                    self._active_proc = None

    def _run_install_worker(self, target: str) -> None:
        from backend.fetcher import is_aiodns_available, reload_aiodns
        from backend.headless import is_playwright_available

        try:
            paths = get_accelerators_paths()
            paths.site_packages_dir.mkdir(parents=True, exist_ok=True)
            paths.browsers_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(paths.root_dir, 0o700)
            except OSError:
                pass

            want_aiodns = target in {"all", "aiodns"} and not is_aiodns_available()
            pw_pkg_ok, _, _ = _detect_package_location("playwright")
            chromium_ok, _, _ = has_chromium_binary()
            want_pw_pkg = target in {"all", "playwright"} and not pw_pkg_ok
            want_chromium = target in {"all", "playwright"} and not chromium_ok

            if not want_aiodns and not want_pw_pkg and not want_chromium:
                self._set_state(
                    stage="done",
                    stage_label="Все выбранные компоненты уже установлены и активны.",
                    percent=100,
                    clear_error=True,
                )
                return

            env = os.environ.copy()
            existing_pypath = env.get("PYTHONPATH", "").strip()
            sp_str = str(paths.site_packages_dir)
            env["PYTHONPATH"] = f"{sp_str}{os.pathsep}{existing_pypath}" if existing_pypath else sp_str
            env["PLAYWRIGHT_BROWSERS_PATH"] = str(paths.browsers_dir)
            env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
            env["PYTHONUNBUFFERED"] = "1"

            # Проверка наличия pip перед установкой Python-пакетов
            if want_aiodns or want_pw_pkg:
                if importlib.util.find_spec("pip") is None:
                    raise RuntimeError(
                        f"Модуль pip не найден в Python ({sys.executable}). "
                        "Установите pip или воспользуйтесь ручной установкой."
                    )

            # 1. Установка aiodns
            if want_aiodns:
                self._set_state(
                    stage="installing_aiodns",
                    stage_label="Установка быстрого DNS (aiodns)...",
                    percent=12,
                )
                rc = self._run_subprocess(
                    [
                        sys.executable,
                        "-m",
                        "pip",
                        "install",
                        "--no-input",
                        "--upgrade",
                        "--target",
                        sp_str,
                        "aiodns",
                    ],
                    env,
                    percent_start=12,
                    percent_end=30 if (want_pw_pkg or want_chromium) else 90,
                )
                if self._cancel_event.is_set():
                    self._set_state(stage="cancelled", stage_label="Установка отменена пользователем.")
                    return
                if rc != 0:
                    raise RuntimeError(
                        "Не удалось установить пакет aiodns (см. подробный журнал установки)."
                    )
                _clear_macos_quarantine(paths.site_packages_dir)

            # 2. Установка Python-пакета playwright
            if want_pw_pkg:
                self._set_state(
                    stage="installing_playwright",
                    stage_label="Установка библиотеки Playwright...",
                    percent=35 if want_aiodns else 15,
                )
                rc = self._run_subprocess(
                    [
                        sys.executable,
                        "-m",
                        "pip",
                        "install",
                        "--no-input",
                        "--upgrade",
                        "--target",
                        sp_str,
                        "playwright",
                    ],
                    env,
                    percent_start=35 if want_aiodns else 15,
                    percent_end=50 if want_chromium else 90,
                )
                if self._cancel_event.is_set():
                    self._set_state(stage="cancelled", stage_label="Установка отменена пользователем.")
                    return
                if rc != 0:
                    raise RuntimeError(
                        "Не удалось установить пакет playwright (см. подробный журнал установки)."
                    )
                _clear_macos_quarantine(paths.site_packages_dir)

            # 3. Загрузка изолированного браузера Chromium
            if want_chromium:
                self._set_state(
                    stage="downloading_chromium",
                    stage_label="Загрузка изолированного Chromium (~180–250 МБ)...",
                    percent=52 if (want_aiodns or want_pw_pkg) else 15,
                )
                rc = self._run_subprocess(
                    [sys.executable, "-m", "playwright", "install", "chromium"],
                    env,
                    percent_start=52 if (want_aiodns or want_pw_pkg) else 15,
                    percent_end=94,
                    progress_prefix="Загрузка изолированного Chromium",
                )
                if self._cancel_event.is_set():
                    self._set_state(stage="cancelled", stage_label="Установка отменена пользователем.")
                    return
                if rc != 0:
                    raise RuntimeError(
                        "Не удалось загрузить браузер Chromium для Playwright (см. подробный журнал установки)."
                    )
                _clear_macos_quarantine(paths.browsers_dir)

            # 4. Мгновенная активация без перезапуска процесса
            self._set_state(
                stage="activating",
                stage_label="Активация установленных ускорителей...",
                percent=96,
            )
            _clear_macos_quarantine(paths.root_dir)
            _QUARANTINE_CLEARED_DIRS.add(str(paths.root_dir))
            activate_managed_accelerators()
            reload_aiodns()

            aiodns_now = is_aiodns_available()
            pw_now = is_playwright_available()
            if target in {"all", "aiodns"} and not aiodns_now:
                raise RuntimeError("Пакет aiodns установлен, но не прошёл проверку импорта.")
            if target in {"all", "playwright"} and not pw_now:
                raise RuntimeError("Playwright Chromium установлен, но не обнаружен после проверки.")

            self._set_state(
                stage="done",
                stage_label="Готово! Ускорители установлены и сразу активированы.",
                percent=100,
                clear_error=True,
            )
        except Exception as exc:
            if self._cancel_event.is_set():
                self._set_state(stage="cancelled", stage_label="Установка отменена пользователем.")
            else:
                self._append_log(f"ERROR: {exc}")
                self._set_state(
                    stage="error",
                    stage_label="Ошибка установки",
                    error=str(exc)[:300],
                )
        finally:
            with self._lock:
                self._in_progress = False
                self._finished_at = time.time()


accelerator_installer = AcceleratorInstaller()


def get_accelerators_status() -> dict[str, Any]:
    """Возвращает полную информацию о состоянии, путях, командах и прогрессе установки ускорителей."""
    from backend.fetcher import is_aiodns_available

    activate_managed_accelerators()
    paths = get_accelerators_paths()

    aiodns_installed = is_aiodns_available()
    _, aiodns_source, aiodns_loc = _detect_package_location("aiodns")
    if not aiodns_installed:
        aiodns_source = None
        aiodns_loc = None

    pw_pkg_installed, pw_pkg_source, pw_pkg_loc = _detect_package_location("playwright")
    chromium_installed, chromium_source, chromium_loc = has_chromium_binary()
    pw_ready = bool(pw_pkg_installed and chromium_installed)

    return {
        "aiodns": {
            "installed": aiodns_installed,
            "source": aiodns_source,
            "location": aiodns_loc,
        },
        "playwright": {
            "package_installed": pw_pkg_installed,
            "chromium_installed": chromium_installed,
            "installed": pw_ready,
            "source": chromium_source or pw_pkg_source,
            "package_location": pw_pkg_loc,
            "browsers_location": chromium_loc,
        },
        "paths": {
            "python_executable": sys.executable,
            "accelerators_dir": str(paths.root_dir),
            "site_packages_dir": str(paths.site_packages_dir),
            "browsers_dir": str(paths.browsers_dir),
            "default_playwright_cache": str(paths.default_playwright_cache),
        },
        "manual_commands": _format_manual_commands(sys.executable),
        "install": accelerator_installer.install_status(),
    }
