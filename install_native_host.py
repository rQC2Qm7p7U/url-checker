from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Optional

HOST_NAME = "com.urlchecker.scanner"
HOST_DESCRIPTION = "URL Checker Deep Phishing & Exploit Scanner (Native Messaging Host)"
PROJECT_DIR = Path(__file__).resolve().parent
EXTENSION_DIR = (PROJECT_DIR / "chrome_extension").resolve()

_CHROME_EXT_ID_RE = re.compile(r"^[a-p]{32}$")


def is_valid_extension_id(ext_id: str) -> bool:
    return bool(_CHROME_EXT_ID_RE.match((ext_id or "").strip().lower()))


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

    # Linux fallback
    candidates = [
        home / ".config/google-chrome/NativeMessagingHosts",
        home / ".config/chromium/NativeMessagingHosts",
        home / ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
    ]
    result = [candidates[0]]
    for p in candidates[1:]:
        if p.parent.is_dir():
            result.append(p)
    return result


def get_launcher_path() -> Path:
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library/Application Support/URLChecker/native_host.sh"
    return home / ".local/share/url_checker/native_host.sh"


EXPECTED_EXTENSION_NAME = "URL Checker — Deep Phishing & Exploit Scanner"


def detect_installed_extension_id() -> Optional[str]:
    """Пытается автоматически найти ID расширения URL Checker в профилях Chrome (распакованного или из CWS)."""
    home = Path.home()
    chrome_root = (
        home / "Library/Application Support/Google/Chrome"
        if sys.platform == "darwin"
        else home / ".config/google-chrome"
    )
    if not chrome_root.is_dir():
        return None

    target_path_str = str(EXTENSION_DIR)
    profile_dirs = [chrome_root / "Default", *sorted(chrome_root.glob("Profile *"))]
    cws_match: Optional[str] = None
    for prof in profile_dirs:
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
                    ext_path = str(meta.get("path", ""))
                    if ext_path and Path(ext_path).resolve() == Path(target_path_str):
                        return ext_id.lower()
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
    launcher_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(launcher_path.parent, 0o700)
    except OSError:
        pass

    script_content = (
        "#!/bin/sh\n"
        f"cd {shlex.quote(str(project_dir))} || exit 1\n"
        f"exec {shlex.quote(str(python_bin))} -B -m backend.native_host\n"
    )
    launcher_path.write_text(script_content, encoding="utf-8")
    os.chmod(launcher_path, 0o755)


def install_native_host(extension_id: str) -> list[Path]:
    launcher_path = get_launcher_path()
    manifest = build_native_manifest(extension_id, launcher_path)
    write_launcher_script(launcher_path, sys.executable, PROJECT_DIR)

    written: list[Path] = []
    for host_dir in get_browser_native_host_dirs():
        host_dir.mkdir(parents=True, exist_ok=True)
        manifest_file = host_dir / f"{HOST_NAME}.json"
        manifest_file.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.chmod(manifest_file, 0o644)
        written.append(manifest_file)
    return written


def uninstall_native_host() -> None:
    removed_any = False
    for host_dir in get_browser_native_host_dirs():
        manifest_file = host_dir / f"{HOST_NAME}.json"
        if manifest_file.is_file():
            manifest_file.unlink()
            print(f"🗑️  Удалён манифест: {manifest_file}")
            removed_any = True
    launcher_path = get_launcher_path()
    if launcher_path.is_file():
        launcher_path.unlink()
        print(f"🗑️  Удалён лаунчер:  {launcher_path}")
        removed_any = True
    if not removed_any:
        print("ℹ️  Native Messaging Host не был установлен.")


def main() -> None:
    if "--uninstall" in sys.argv:
        uninstall_native_host()
        return

    ext_id = ""
    positional = [a for a in sys.argv[1:] if not a.startswith("-")]
    if positional:
        ext_id = positional[0].strip().lower()
    else:
        detected = detect_installed_extension_id()
        if detected:
            print(f"🔍 Автоматически найден ID расширения URL Checker в Chrome: {detected}")
            ext_id = detected
        else:
            print("Откройте chrome://extensions/ и скопируйте 32-символьный ID расширения URL Checker.")
            ext_id = input("Введите ID расширения Chrome: ").strip().lower()

    if not is_valid_extension_id(ext_id):
        print(
            "❌ Ошибка: ID расширения должен состоять из 32 строчных букв (a-p), например: abcdefghijklmnopqrstuvwxyzabcdef"
        )
        sys.exit(1)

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


if __name__ == "__main__":
    main()
