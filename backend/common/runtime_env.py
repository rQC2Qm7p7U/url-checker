from __future__ import annotations

import importlib
import os
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from backend import storage as _storage

_QUARANTINE_CLEARED_DIRS: set[str] = set()
_INSTALL_IN_PROGRESS_LOCK = threading.Lock()
_INSTALL_IN_PROGRESS = False


def set_accelerator_install_in_progress(active: bool) -> None:
    """Помечает, выполняется ли сейчас установка ускорителей (используется для подавления xattr во время распаковки)."""
    global _INSTALL_IN_PROGRESS
    with _INSTALL_IN_PROGRESS_LOCK:
        _INSTALL_IN_PROGRESS = bool(active)


def is_accelerator_install_in_progress() -> bool:
    with _INSTALL_IN_PROGRESS_LOCK:
        return _INSTALL_IN_PROGRESS


def clear_macos_quarantine(target_dir: Path) -> None:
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
            and not is_accelerator_install_in_progress()
        ):
            clear_macos_quarantine(paths.root_dir)
            _QUARANTINE_CLEARED_DIRS.add(root_key)
        sp_str = str(sp)
        if sp_str not in sys.path:
            sys.path.insert(0, sp_str)
            importlib.invalidate_caches()


def is_path_inside(candidate: Path, parent: Path) -> bool:
    try:
        return candidate.resolve().is_relative_to(parent.resolve())
    except OSError:
        return False


def dir_has_chromium(base_dir: Path) -> bool:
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
    if dir_has_chromium(paths.browsers_dir):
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
        if dir_has_chromium(exp_path):
            source = "managed" if is_path_inside(exp_path, paths.root_dir) else "system"
            return True, source, str(exp_path)

    if dir_has_chromium(paths.browsers_dir):
        return True, "managed", str(paths.browsers_dir)

    if dir_has_chromium(paths.default_playwright_cache):
        return True, "system", str(paths.default_playwright_cache)

    return False, None, None
