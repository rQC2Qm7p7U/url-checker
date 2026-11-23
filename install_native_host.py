from __future__ import annotations

import argparse
import importlib
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

HOST_NAME = "com.urlchecker.scanner"
HOST_DESCRIPTION = "URL Checker Deep Phishing & Exploit Scanner (Native Messaging Host)"
PROJECT_DIR = Path(__file__).resolve().parent
EXTENSION_DIR = (PROJECT_DIR / "chrome_extension").resolve()
EXPECTED_EXTENSION_NAME = "URL Checker — Deep Phishing & Exploit Scanner"

_CHROME_EXT_ID_RE = re.compile(r"^[a-p]{32}$")
_ORIGIN_RE = re.compile(r"^chrome-extension://([a-p]{32})/$")
_MIN_PYTHON = (3, 11)

# Windows Registry keys for Chromium-based browsers (HKCU)
_WINDOWS_REG_KEYS = (
    r"Software\Google\Chrome\NativeMessagingHosts",
    r"Software\Chromium\NativeMessagingHosts",
    r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    r"Software\Microsoft\Edge\NativeMessagingHosts",
)


def _atomic_write_text_fallback(target_path: Path, content: str, *, mode: int = 0o644) -> None:
    """Атомарная запись файла (используется как fallback, если backend.common.atomic_io недоступен)."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.parent / f".{target_path.name}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(str(tmp_path), flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(content)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(str(tmp_path), str(target_path))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    if os.name != "nt":
        try:
            os.chmod(target_path, mode)
        except OSError:
            pass


def _write_text_atomically(
    target_path: Path,
    content: str,
    *,
    mode: int = 0o644,
    private_parent_dir: bool = False,
) -> None:
    """Атомарно записывает файл через backend.common.atomic_io с fallback для автономного запуска."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if private_parent_dir and os.name != "nt":
        try:
            os.chmod(target_path.parent, 0o700)
        except OSError:
            pass

    try:
        from backend.common.atomic_io import atomic_write_text

        atomic_write_text(
            target_path,
            content,
            mode=mode,
            ensure_dir=private_parent_dir,
        )
        if os.name != "nt":
            try:
                os.chmod(target_path, mode)
            except OSError:
                pass
        return
    except Exception:
        _atomic_write_text_fallback(target_path, content, mode=mode)


def is_valid_extension_id(ext_id: str) -> bool:
    return bool(_CHROME_EXT_ID_RE.match((ext_id or "").strip().lower()))


def _get_windows_local_app_data() -> Path:
    env_val = os.environ.get("LOCALAPPDATA", "").strip()
    if env_val:
        return Path(env_val)
    return Path.home() / "AppData/Local"


def get_browser_native_host_dirs() -> list[Path]:
    home = Path.home()
    if sys.platform == "darwin":
        candidates = [
            home / "Library/Application Support/Google/Chrome/NativeMessagingHosts",
            home / "Library/Application Support/Chromium/NativeMessagingHosts",
            home / "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            home / "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
        ]
        # Google Chrome регистрируем всегда; остальные браузеры — если их профиль существует
        result = [candidates[0]]
        for p in candidates[1:]:
            if p.parent.is_dir():
                result.append(p)
        return result

    if sys.platform == "win32":
        # На Windows манифест хранится в %LOCALAPPDATA%\URLChecker, а пути к нему прописываются в HKCU
        return [_get_windows_local_app_data() / "URLChecker"]

    # Linux fallback
    candidates = [
        home / ".config/google-chrome/NativeMessagingHosts",
        home / ".config/chromium/NativeMessagingHosts",
        home / ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        home / ".config/microsoft-edge/NativeMessagingHosts",
    ]
    result = [candidates[0]]
    for p in candidates[1:]:
        if p.parent.is_dir():
            result.append(p)
    return result


def get_browser_profile_roots() -> list[Path]:
    """Возвращает корневые каталоги профилей всех поддерживаемых Chromium-браузеров."""
    if sys.platform == "win32":
        local_app = _get_windows_local_app_data()
        candidates = [
            local_app / "Google/Chrome/User Data",
            local_app / "Chromium/User Data",
            local_app / "BraveSoftware/Brave-Browser/User Data",
            local_app / "Microsoft/Edge/User Data",
        ]
        return [p for p in candidates if p.is_dir()]

    roots: list[Path] = []
    seen: set[Path] = set()
    for host_dir in get_browser_native_host_dirs():
        root = host_dir.parent
        if root not in seen and root.is_dir():
            seen.add(root)
            roots.append(root)
    return roots


def get_launcher_path() -> Path:
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library/Application Support/URLChecker/native_host.sh"
    if sys.platform == "win32":
        return _get_windows_local_app_data() / "URLChecker/native_host.bat"
    return home / ".local/share/url_checker/native_host.sh"


def detect_installed_extension_id(
    browser_roots: Optional[list[Path]] = None,
    extension_dir: Optional[Path] = None,
) -> Optional[str]:
    """
    Пытается автоматически найти ID расширения URL Checker во всех профилях
    поддерживаемых Chromium-браузеров (Chrome, Chromium, Brave, Microsoft Edge).
    Приоритет: распакованное расширение по пути EXTENSION_DIR → CWS по EXPECTED_EXTENSION_NAME.
    """
    roots = browser_roots if browser_roots is not None else get_browser_profile_roots()
    target_dir = (extension_dir or EXTENSION_DIR).resolve()
    cws_match: Optional[str] = None

    for browser_root in roots:
        if not browser_root.is_dir():
            continue
        profile_dirs = [browser_root / "Default", *sorted(browser_root.glob("Profile *"))]
        for prof in profile_dirs:
            if not prof.is_dir():
                continue
            for pref_name in ("Secure Preferences", "Preferences"):
                pref_file = prof / pref_name
                if not pref_file.is_file():
                    continue
                try:
                    data = json.loads(pref_file.read_text(encoding="utf-8", errors="ignore"))
                    settings = data.get("extensions", {}).get("settings", {})
                    if not isinstance(settings, dict):
                        continue
                    for ext_id, meta in settings.items():
                        if not isinstance(meta, dict) or not is_valid_extension_id(ext_id):
                            continue
                        ext_path = str(meta.get("path", "")).strip()
                        if ext_path:
                            try:
                                if Path(ext_path).resolve() == target_dir:
                                    return ext_id.lower()
                            except OSError:
                                pass
                        manifest_name = str((meta.get("manifest") or {}).get("name", ""))
                        if not cws_match and manifest_name == EXPECTED_EXTENSION_NAME:
                            cws_match = ext_id.lower()
                except Exception:
                    continue
    return cws_match


def build_native_manifest(extension_id: str, launcher_path: Path) -> dict[str, object]:
    ext_clean = extension_id.strip().lower()
    if not is_valid_extension_id(ext_clean):
        raise ValueError(
            "Некорректный ID расширения Chrome (ожидается ровно 32 строчных латинских символа от 'a' до 'p')."
        )
    return {
        "name": HOST_NAME,
        "description": HOST_DESCRIPTION,
        "path": str(launcher_path),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{ext_clean}/"],
    }


def write_launcher_script(launcher_path: Path, python_bin: str, project_dir: Path) -> None:
    if sys.platform == "win32" or launcher_path.suffix.lower() == ".bat":
        proj_str = str(project_dir).replace('"', "")
        py_str = str(python_bin).replace('"', "")
        script_content = (
            "@echo off\r\n"
            f'cd /d "{proj_str}" || exit /b 1\r\n'
            f'"{py_str}" -B -m backend.native_host\r\n'
        )
        _write_text_atomically(launcher_path, script_content, mode=0o755, private_parent_dir=True)
        return

    script_content = (
        "#!/bin/sh\n"
        f"cd {shlex.quote(str(project_dir))} || exit 1\n"
        f"exec {shlex.quote(str(python_bin))} -B -m backend.native_host\n"
    )
    _write_text_atomically(launcher_path, script_content, mode=0o755, private_parent_dir=True)


def _register_windows_registry(manifest_file: Path) -> list[str]:
    """Записывает путь к манифесту Native Messaging в реестр Windows (HKCU)."""
    if sys.platform != "win32":
        return []
    import winreg

    registered: list[str] = []
    # Всегда регистрируем для Google Chrome; для остальных — если есть родительская ветка/профиль
    for idx, base_key in enumerate(_WINDOWS_REG_KEYS):
        full_key = f"{base_key}\\{HOST_NAME}"
        try:
            if idx > 0:
                parent_branch = base_key.rsplit("\\", 1)[0]
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, parent_branch):
                    pass
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, full_key) as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest_file))
            registered.append(f"HKCU\\{full_key}")
        except OSError:
            continue
    return registered


def _unregister_windows_registry() -> list[str]:
    """Удаляет ключи Native Messaging из реестра Windows (HKCU)."""
    if sys.platform != "win32":
        return []
    import winreg

    removed: list[str] = []
    for base_key in _WINDOWS_REG_KEYS:
        full_key = f"{base_key}\\{HOST_NAME}"
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, full_key)
            removed.append(f"HKCU\\{full_key}")
        except OSError:
            continue
    return removed


def install_native_host(extension_id: str) -> list[Path]:
    launcher_path = get_launcher_path()
    manifest = build_native_manifest(extension_id, launcher_path)
    write_launcher_script(launcher_path, sys.executable, PROJECT_DIR)

    written: list[Path] = []
    manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    for host_dir in get_browser_native_host_dirs():
        manifest_file = host_dir / f"{HOST_NAME}.json"
        _write_text_atomically(
            manifest_file,
            manifest_text,
            mode=0o644,
            private_parent_dir=(sys.platform == "win32"),
        )
        written.append(manifest_file)

    if sys.platform == "win32" and written:
        _register_windows_registry(written[0])

    return written


def uninstall_native_host() -> None:
    removed_any = False
    for host_dir in get_browser_native_host_dirs():
        manifest_file = host_dir / f"{HOST_NAME}.json"
        if manifest_file.is_file():
            manifest_file.unlink()
            print(f"🗑️  Удалён манифест: {manifest_file}")
            removed_any = True
    for reg_key in _unregister_windows_registry():
        print(f"🗑️  Удалён ключ реестра: {reg_key}")
        removed_any = True
    launcher_path = get_launcher_path()
    if launcher_path.is_file():
        launcher_path.unlink()
        print(f"🗑️  Удалён лаунчер:  {launcher_path}")
        removed_any = True
    if not removed_any:
        print("ℹ️  Native Messaging Host не был установлен.")


# ---------------------------------------------------------------------------
# Самодиагностика (--doctor)
# ---------------------------------------------------------------------------


def _make_check(
    check_id: str,
    title: str,
    status: str,
    summary: str,
    *,
    details: Optional[dict[str, Any]] = None,
    recommendation: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "summary": summary,
        "details": details or {},
        "recommendation": recommendation,
    }


def _check_python_runtime() -> dict[str, Any]:
    ver_tuple = sys.version_info[:3]
    ver_str = platform.python_version()
    py_exe = sys.executable
    version_ok = sys.version_info >= _MIN_PYTHON

    import_ok = False
    import_error: Optional[str] = None
    saved_stdout = sys.stdout
    saved_stdin = sys.stdin
    try:
        if not hasattr(sys.stdout, "buffer") and getattr(sys, "__stdout__", None) is not None:
            sys.stdout = sys.__stdout__
        if not hasattr(sys.stdin, "buffer") and getattr(sys, "__stdin__", None) is not None:
            sys.stdin = sys.__stdin__
        importlib.import_module("backend.native_host")
        import_ok = True
    except Exception as exc:
        import_error = str(exc)
    finally:
        sys.stdout = saved_stdout
        sys.stdin = saved_stdin

    details = {
        "python_version": ver_str,
        "python_executable": py_exe,
        "min_required": f"{_MIN_PYTHON[0]}.{_MIN_PYTHON[1]}+",
        "native_host_importable": import_ok,
        "import_error": import_error,
    }
    if not version_ok:
        return _make_check(
            "python_runtime",
            "Python Runtime",
            "fail",
            f"Python {ver_str} ниже минимальной версии 3.11 ({py_exe}).",
            details=details,
            recommendation="Установите Python 3.11+ и перезапустите install_native_host.py",
        )
    if not import_ok:
        return _make_check(
            "python_runtime",
            "Python Runtime",
            "fail",
            f"Python {ver_str} найден, но не удалось импортировать backend.native_host: {import_error}",
            details=details,
            recommendation="Убедитесь, что команда запущена из корня проекта и зависимости установлены.",
        )
    return _make_check(
        "python_runtime",
        "Python Runtime",
        "ok",
        f"Python {ver_str} ({py_exe}), backend.native_host импортируется.",
        details=details,
    )


def _parse_launcher_paths(content: str, is_windows: bool) -> tuple[Optional[str], Optional[str]]:
    """Извлекает пути project_dir и python_bin из текста лаунчера (если они там заданы)."""
    project_dir: Optional[str] = None
    python_bin: Optional[str] = None

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.lower().startswith("@echo"):
            continue
        if is_windows:
            m_cd = re.match(r'^cd\s+/d\s+"([^"]+)"', line, re.IGNORECASE)
            if m_cd:
                project_dir = m_cd.group(1)
                continue
            m_py = re.match(r'^"([^"]+)"\s+.*backend\.native_host', line, re.IGNORECASE)
            if m_py:
                python_bin = m_py.group(1)
                continue
        else:
            try:
                tokens = shlex.split(line)
            except ValueError:
                continue
            if not tokens:
                continue
            if tokens[0] == "cd" and len(tokens) >= 2:
                project_dir = tokens[1]
            elif tokens[0] == "exec" and len(tokens) >= 2:
                python_bin = tokens[1]
    return project_dir, python_bin


def _check_launcher(launcher_path: Path) -> dict[str, Any]:
    is_windows = sys.platform == "win32" or launcher_path.suffix.lower() == ".bat"
    details: dict[str, Any] = {"path": str(launcher_path)}

    if not launcher_path.is_file():
        return _make_check(
            "launcher",
            "Лаунчер",
            "fail",
            f"Файл лаунчера не найден: {launcher_path}",
            details=details,
            recommendation="Переустановите лаунчер: python3 install_native_host.py",
        )

    if os.name != "nt" and not os.access(launcher_path, os.X_OK):
        return _make_check(
            "launcher",
            "Лаунчер",
            "fail",
            f"У лаунчера нет прав на выполнение (+x): {launcher_path}",
            details=details,
            recommendation=f"Выполните chmod +x {shlex.quote(str(launcher_path))} или перезапустите install_native_host.py",
        )

    try:
        content = launcher_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return _make_check(
            "launcher",
            "Лаунчер",
            "fail",
            f"Не удалось прочитать лаунчер: {exc}",
            details=details,
            recommendation="Переустановите лаунчер: python3 install_native_host.py",
        )

    proj_dir, py_bin = _parse_launcher_paths(content, is_windows=is_windows)
    details["project_dir"] = proj_dir
    details["python_bin"] = py_bin

    missing: list[str] = []
    if proj_dir and not Path(proj_dir).is_dir():
        missing.append(f"project_dir не существует: {proj_dir}")
    if py_bin:
        py_exists = Path(py_bin).is_file() or bool(shutil.which(py_bin))
        if not py_exists:
            missing.append(f"python_bin не найден: {py_bin}")

    if missing:
        return _make_check(
            "launcher",
            "Лаунчер",
            "fail",
            f"Лаунчер ссылается на несуществующие пути: {'; '.join(missing)}",
            details=details,
            recommendation="Переустановите лаунчер: python3 install_native_host.py",
        )

    return _make_check(
        "launcher",
        "Лаунчер",
        "ok",
        f"Лаунчер готов и исполняем: {launcher_path}",
        details=details,
    )


def _check_manifests(
    manifest_dirs: list[Path],
    launcher_path: Path,
    expected_extension_id: Optional[str] = None,
) -> dict[str, Any]:
    expected_clean = (expected_extension_id or "").strip().lower() or None
    if expected_clean and not is_valid_extension_id(expected_clean):
        return _make_check(
            "manifests",
            "Манифесты браузеров",
            "fail",
            f"Передан некорректный ID расширения: '{expected_clean}' (ожидается 32 символа a-p).",
            details={"expected_extension_id": expected_clean},
            recommendation="Укажите корректный 32-символьный ID из chrome://extensions/.",
        )

    checked: list[dict[str, Any]] = []
    errors: list[str] = []
    valid_count = 0

    try:
        expected_launcher_resolved = launcher_path.resolve()
    except OSError:
        expected_launcher_resolved = launcher_path

    for host_dir in manifest_dirs:
        manifest_file = host_dir / f"{HOST_NAME}.json"
        entry: dict[str, Any] = {"path": str(manifest_file), "exists": manifest_file.is_file()}
        if not manifest_file.is_file():
            entry["status"] = "missing"
            checked.append(entry)
            continue

        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
        except Exception as exc:
            entry["status"] = "invalid_json"
            entry["error"] = str(exc)
            checked.append(entry)
            errors.append(f"{manifest_file}: невалидный JSON ({exc})")
            continue

        file_errors: list[str] = []
        if not isinstance(data, dict):
            file_errors.append("корневой элемент не является JSON-объектом")
            data = {}
        if data.get("name") != HOST_NAME:
            file_errors.append(f"name={data.get('name')!r}, ожидалось {HOST_NAME!r}")
        if data.get("type") != "stdio":
            file_errors.append(f"type={data.get('type')!r}, ожидалось 'stdio'")

        manifest_launcher = str(data.get("path", "")).strip()
        if not manifest_launcher:
            file_errors.append("поле 'path' пустое")
        else:
            try:
                path_matches = Path(manifest_launcher).resolve() == expected_launcher_resolved
            except OSError:
                path_matches = manifest_launcher == str(launcher_path)
            if not path_matches:
                file_errors.append(f"path={manifest_launcher!r} не совпадает с лаунчером {str(launcher_path)!r}")

        origins = data.get("allowed_origins")
        origin_ids: list[str] = []
        if not isinstance(origins, list) or not origins:
            file_errors.append("allowed_origins пуст или не является списком")
        else:
            for origin in origins:
                m = _ORIGIN_RE.match(str(origin).strip())
                if not m:
                    file_errors.append(f"некорректный origin: {origin!r}")
                else:
                    origin_ids.append(m.group(1))
            if expected_clean and expected_clean not in origin_ids:
                file_errors.append(
                    f"ID {expected_clean} отсутствует в allowed_origins ({', '.join(origin_ids) or 'пусто'})"
                )

        entry["allowed_extension_ids"] = origin_ids
        if file_errors:
            entry["status"] = "invalid"
            entry["errors"] = file_errors
            errors.append(f"{manifest_file}: {'; '.join(file_errors)}")
        else:
            entry["status"] = "ok"
            valid_count += 1
        checked.append(entry)

    details = {
        "expected_extension_id": expected_clean,
        "manifests": checked,
        "valid_count": valid_count,
    }
    rec = (
        f"Перезапустите install_native_host.py {expected_clean}"
        if expected_clean
        else "Перезапустите install_native_host.py <ID_РАСШИРЕНИЯ>"
    )

    if errors:
        return _make_check(
            "manifests",
            "Манифесты браузеров",
            "fail",
            f"Найдены ошибки в манифестах: {'; '.join(errors)}",
            details=details,
            recommendation=rec,
        )

    if valid_count == 0:
        return _make_check(
            "manifests",
            "Манифесты браузеров",
            "fail",
            f"Манифест {HOST_NAME}.json не найден ни в одном каталоге браузеров.",
            details=details,
            recommendation=rec,
        )

    return _make_check(
        "manifests",
        "Манифесты браузеров",
        "ok",
        f"Проверено манифестов: {valid_count} (валидны"
        + (f", ID {expected_clean} подтверждён" if expected_clean else "")
        + ").",
        details=details,
    )


def _check_data_dir(
    data_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    if data_dir is None or db_path is None:
        try:
            from backend.storage import DATA_DIR as storage_data_dir
            from backend.storage import DB_PATH as storage_db_path

            data_dir = data_dir or storage_data_dir
            db_path = db_path or storage_db_path
        except Exception as exc:
            return _make_check(
                "data_dir",
                "Каталог данных (DATA_DIR)",
                "fail",
                f"Не удалось определить DATA_DIR из backend.storage: {exc}",
                recommendation="Проверьте целостность модуля backend/storage.py",
            )

    details: dict[str, Any] = {
        "data_dir": str(data_dir),
        "db_path": str(db_path),
        "db_exists": db_path.is_file(),
    }

    if not data_dir.is_dir():
        return _make_check(
            "data_dir",
            "Каталог данных (DATA_DIR)",
            "fail",
            f"Каталог данных не существует: {data_dir}",
            details=details,
            recommendation="Проверьте права на DATA_DIR или запустите Native Host один раз для инициализации.",
        )

    # Проверка записи
    probe_file = data_dir / f".doctor_write_probe_{os.getpid()}_{secrets.token_hex(4)}"
    try:
        probe_file.write_text("ok", encoding="utf-8")
        probe_file.unlink(missing_ok=True)
        details["writable"] = True
    except OSError as exc:
        details["writable"] = False
        return _make_check(
            "data_dir",
            "Каталог данных (DATA_DIR)",
            "fail",
            f"Каталог данных недоступен для записи ({data_dir}): {exc}",
            details=details,
            recommendation="Проверьте права доступа на DATA_DIR.",
        )

    db_note = "scans_history.db найден" if db_path.is_file() else "scans_history.db ещё не создан"
    if os.name != "nt":
        mode = data_dir.stat().st_mode & 0o777
        details["mode"] = oct(mode)
        if mode != 0o700:
            return _make_check(
                "data_dir",
                "Каталог данных (DATA_DIR)",
                "warn",
                f"Каталог доступен для записи ({db_note}), но права {oct(mode)} шире рекомендуемых 0o700.",
                details=details,
                recommendation=f"Ограничьте права: chmod 700 {shlex.quote(str(data_dir))}",
            )

    return _make_check(
        "data_dir",
        "Каталог данных (DATA_DIR)",
        "ok",
        f"Каталог готов ({data_dir}, {db_note}).",
        details=details,
    )


def _check_accelerators() -> dict[str, Any]:
    try:
        from backend.accelerators import get_accelerators_status

        acc = get_accelerators_status()
    except Exception as exc:
        return _make_check(
            "accelerators",
            "Ускорители (aiodns / Playwright)",
            "warn",
            f"Не удалось проверить статус ускорителей: {exc}",
            recommendation="Установите в настройках расширения или через pip install -r requirements.txt",
        )

    aiodns_ok = bool((acc.get("aiodns") or {}).get("installed"))
    pw_info = acc.get("playwright") or {}
    pw_pkg = bool(pw_info.get("package_installed"))
    pw_chromium = bool(pw_info.get("chromium_installed"))
    pw_ok = bool(pw_info.get("installed"))

    details = {
        "aiodns_installed": aiodns_ok,
        "playwright_package_installed": pw_pkg,
        "playwright_chromium_installed": pw_chromium,
        "playwright_ready": pw_ok,
    }
    if aiodns_ok and pw_ok:
        return _make_check(
            "accelerators",
            "Ускорители (aiodns / Playwright)",
            "ok",
            "aiodns и Playwright Chromium установлены и готовы.",
            details=details,
        )

    missing_parts: list[str] = []
    if not aiodns_ok:
        missing_parts.append("aiodns")
    if not pw_pkg:
        missing_parts.append("playwright")
    elif not pw_chromium:
        missing_parts.append("Playwright Chromium")

    return _make_check(
        "accelerators",
        "Ускорители (aiodns / Playwright)",
        "warn",
        f"Не установлены опциональные ускорители: {', '.join(missing_parts)}.",
        details=details,
        recommendation="Установите в настройках расширения или через pip install -r requirements.txt",
    )


def _check_stdio_handshake(launcher_path: Path, timeout_sec: float = 5.0) -> dict[str, Any]:
    details: dict[str, Any] = {"launcher": str(launcher_path), "timeout_sec": timeout_sec}
    if not launcher_path.is_file():
        return _make_check(
            "handshake",
            "End-to-End Stdio Handshake",
            "fail",
            "Пропущено: файл лаунчера не существует.",
            details=details,
            recommendation="Переустановите лаунчер: python3 install_native_host.py",
        )
    if os.name != "nt" and not os.access(launcher_path, os.X_OK):
        return _make_check(
            "handshake",
            "End-to-End Stdio Handshake",
            "fail",
            "Пропущено: лаунчер не имеет прав +x.",
            details=details,
            recommendation="Переустановите лаунчер: python3 install_native_host.py",
        )

    req_body = json.dumps({"id": "doctor", "action": "health", "payload": {}}, ensure_ascii=False).encode("utf-8")
    frame = struct.pack("<I", len(req_body)) + req_body

    cmd = ["cmd", "/c", str(launcher_path)] if sys.platform == "win32" else [str(launcher_path)]
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stdout_bytes, stderr_bytes = proc.communicate(input=frame, timeout=timeout_sec)
        returncode = proc.returncode
    except subprocess.TimeoutExpired:
        if proc is not None:
            proc.kill()
            _, stderr_bytes = proc.communicate()
        else:
            stderr_bytes = b""
        stderr_tail = stderr_bytes.decode("utf-8", errors="replace").strip()[-500:]
        details["stderr_tail"] = stderr_tail
        return _make_check(
            "handshake",
            "End-to-End Stdio Handshake",
            "fail",
            f"Таймаут ({timeout_sec:.0f}с) ожидания ответа от Native Host.",
            details=details,
            recommendation="Проверьте, не зависает ли запуск Python или импорт модулей.",
        )
    except OSError as exc:
        return _make_check(
            "handshake",
            "End-to-End Stdio Handshake",
            "fail",
            f"Не удалось запустить лаунчер: {exc}",
            details=details,
            recommendation="Проверьте права и shebang лаунчера.",
        )

    stderr_tail = stderr_bytes.decode("utf-8", errors="replace").strip()[-500:]
    details["returncode"] = returncode
    details["stderr_tail"] = stderr_tail

    if len(stdout_bytes) < 4:
        extra = f" stderr: {stderr_tail}" if stderr_tail else ""
        return _make_check(
            "handshake",
            "End-to-End Stdio Handshake",
            "fail",
            f"Native Host завершился без ответа (exit={returncode}).{extra}",
            details=details,
            recommendation="Проверьте вывод stderr выше — именно эта ошибка вызывает 'Native host has exited' в Chrome.",
        )

    resp_len = struct.unpack("<I", stdout_bytes[:4])[0]
    resp_raw = stdout_bytes[4 : 4 + resp_len]
    if len(resp_raw) < resp_len:
        return _make_check(
            "handshake",
            "End-to-End Stdio Handshake",
            "fail",
            f"Неполный кадр ответа Native Messaging (ожидалось {resp_len} байт, получено {len(resp_raw)}).",
            details=details,
            recommendation="Убедитесь, что при импорте модулей ничего не пишется в stdout.",
        )

    try:
        resp_obj = json.loads(resp_raw.decode("utf-8"))
    except Exception as exc:
        return _make_check(
            "handshake",
            "End-to-End Stdio Handshake",
            "fail",
            f"Не удалось распарсить JSON-ответ Native Host: {exc}",
            details=details,
            recommendation="Проверьте, нет ли постороннего print() в stdout при запуске.",
        )

    if not isinstance(resp_obj, dict) or resp_obj.get("ok") is not True:
        err_msg = resp_obj.get("error") if isinstance(resp_obj, dict) else repr(resp_obj)
        details["response"] = resp_obj
        return _make_check(
            "handshake",
            "End-to-End Stdio Handshake",
            "fail",
            f"Native Host вернул ошибку на health: {err_msg}",
            details=details,
            recommendation="Проверьте stderr и состояние локального окружения.",
        )

    health_data = resp_obj.get("data") if isinstance(resp_obj.get("data"), dict) else {}
    details["engine_version"] = health_data.get("version")
    details["mode"] = health_data.get("mode")
    return _make_check(
        "handshake",
        "End-to-End Stdio Handshake",
        "ok",
        f"Протокол Native Messaging работает (health ok, version={health_data.get('version', 'unknown')}).",
        details=details,
    )


def run_doctor(
    *,
    expected_extension_id: Optional[str] = None,
    launcher_path: Optional[Path] = None,
    manifest_dirs: Optional[list[Path]] = None,
    data_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    resolved_launcher = launcher_path or get_launcher_path()
    resolved_dirs = manifest_dirs if manifest_dirs is not None else get_browser_native_host_dirs()

    checks = [
        _check_python_runtime(),
        _check_launcher(resolved_launcher),
        _check_manifests(resolved_dirs, resolved_launcher, expected_extension_id=expected_extension_id),
        _check_data_dir(data_dir=data_dir, db_path=db_path),
        _check_accelerators(),
        _check_stdio_handshake(resolved_launcher, timeout_sec=timeout_sec),
    ]
    has_fail = any(c["status"] == "fail" for c in checks)
    return {
        "ok": not has_fail,
        "exit_code": 1 if has_fail else 0,
        "platform": sys.platform,
        "python_executable": sys.executable,
        "python_version": platform.python_version(),
        "checks": checks,
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    icons = {"ok": "✅", "warn": "⚠️", "fail": "❌"}
    lines = [
        "=" * 72,
        "🩺 URL Checker Native Host Doctor",
        "=" * 72,
    ]
    for idx, chk in enumerate(report.get("checks", []), start=1):
        status = chk.get("status", "fail")
        icon = icons.get(status, "❓")
        lines.append(f"[{idx}] {icon} {chk.get('title', chk.get('id'))} ({status.upper()}): {chk.get('summary', '')}")
        rec = chk.get("recommendation")
        if rec and status != "ok":
            lines.append(f"    → Рекомендация: {rec}")
    lines.append("-" * 72)
    if report.get("ok"):
        lines.append("✅ Диагностика пройдена: Deep Engine (Native Messaging Host) готов к работе.")
    else:
        lines.append("❌ Обнаружены критические проблемы. Исправьте пункты FAIL и повторите --doctor.")
    lines.append("=" * 72)
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Установка, удаление и диагностика Chrome Native Messaging Host для URL Checker.",
    )
    parser.add_argument(
        "extension_id",
        nargs="?",
        default="",
        help="32-символьный ID расширения Chrome (опционально: автопоиск в профилях браузеров).",
    )
    parser.add_argument(
        "--extension-id",
        dest="extension_id_opt",
        default="",
        help="Явное указание 32-символьного ID расширения Chrome (алиас позиционного аргумента).",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="Запустить самодиагностику Native Messaging Host (включая E2E stdio handshake).",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Вывести отчёт --doctor в формате JSON.",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="Удалить манифесты и лаунчер Native Messaging Host.",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Не запрашивать ввод через input(); завершиться с кодом 1, если ID расширения не найден.",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    explicit_ext_id = (args.extension_id_opt or args.extension_id or "").strip().lower()

    if args.uninstall:
        uninstall_native_host()
        return 0

    if args.doctor:
        report = run_doctor(expected_extension_id=explicit_ext_id or None)
        if args.as_json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(format_doctor_report(report))
        return int(report["exit_code"])

    ext_id = explicit_ext_id
    if not ext_id:
        detected = detect_installed_extension_id()
        if detected:
            print(f"🔍 Автоматически найден ID расширения URL Checker в браузере: {detected}")
            ext_id = detected
        elif args.non_interactive:
            print(
                "❌ Не удалось автоматически найти ID расширения URL Checker "
                "(запущено с --non-interactive). Передайте ID аргументом."
            )
            return 1
        else:
            print("Откройте chrome://extensions/ и скопируйте 32-символьный ID расширения URL Checker.")
            ext_id = input("Введите ID расширения Chrome: ").strip().lower()

    if not is_valid_extension_id(ext_id):
        print(
            "❌ Ошибка: ID расширения должен состоять из 32 строчных букв (a-p), например: abcdefghijklmnopqrstuvwxyzabcdef"
        )
        return 1

    written_files = install_native_host(ext_id)
    print("=" * 72)
    print("✅ Chrome Native Messaging Host успешно установлен!")
    print(f"🧩 ID расширения: {ext_id}")
    print(f"🐍 Python:        {sys.executable}")
    print(f"🚀 Лаунчер:       {get_launcher_path()}")
    for f in written_files:
        print(f"📄 Манифест:      {f}")
    print("-" * 72)
    print("Теперь сервер запускать вручную НЕ нужно — просто откройте расширение в Chrome!")
    print("(Если расширение было открыто, нажмите кнопку 🔄 на chrome://extensions/)")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
