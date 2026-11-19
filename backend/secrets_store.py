from __future__ import annotations

import json
import os
import secrets
import threading
from pathlib import Path
from typing import Optional

from backend.storage import DATA_DIR, ensure_private_data_dir

# Белый список поддерживаемых ключей интеграций: key_id -> ENV_VAR_NAME
SUPPORTED_API_KEYS: dict[str, str] = {
    "virustotal_api_key": "VIRUSTOTAL_API_KEY",
    "google_safe_browsing_key": "GOOGLE_SAFE_BROWSING_KEY",
    "urlscan_api_key": "URLSCAN_API_KEY",
    "urlhaus_auth_key": "URLHAUS_AUTH_KEY",
}


def _mask_secret(value: str) -> str:
    clean = (value or "").strip()
    if not clean:
        return ""
    if len(clean) <= 6:
        return "••••"
    return f"••••{clean[-4:]}"


class ApiSecretsStore:
    """
    Локальное хранилище опциональных API-ключей (api_keys.json с правами 0600 в приватном DATA_DIR).
    Никогда не возвращает открытые ключи обратно в UI — только статус и маску последних 4 символов.
    """

    def __init__(self, file_path: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self.file_path = file_path or (DATA_DIR / "api_keys.json")
        self._keys: dict[str, str] = {}
        self.load()

    def load(self) -> None:
        loaded: dict[str, str] = {}
        if self.file_path.is_file():
            try:
                raw = json.loads(self.file_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for k in SUPPORTED_API_KEYS:
                        v = str(raw.get(k, "")).strip()
                        if v:
                            loaded[k] = v
            except Exception:
                pass
        with self._lock:
            self._keys = loaded

    def _save_atomic_locked(self) -> None:
        ensure_private_data_dir(self.file_path.parent)
        tmp_path = self.file_path.parent / f".api_keys.{secrets.token_hex(6)}.tmp"
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fp:
                fp.write(json.dumps(self._keys, ensure_ascii=False, indent=2) + "\n")
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(str(tmp_path), str(self.file_path))
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def get_key(self, key_id: str) -> str:
        env_name = SUPPORTED_API_KEYS.get(key_id)
        if not env_name:
            return ""
        env_val = os.environ.get(env_name, "").strip()
        if env_val:
            return env_val
        with self._lock:
            return self._keys.get(key_id, "")

    def set_key(self, key_id: str, value: str) -> None:
        if key_id not in SUPPORTED_API_KEYS:
            raise ValueError(f"Неподдерживаемый ключ: '{key_id}'")
        clean = (value or "").strip()
        if not clean or len(clean) > 256 or any(ord(c) < 32 for c in clean):
            raise ValueError("Некорректный формат API-ключа.")
        with self._lock:
            self._keys[key_id] = clean
            self._save_atomic_locked()

    def delete_key(self, key_id: str) -> None:
        if key_id not in SUPPORTED_API_KEYS:
            raise ValueError(f"Неподдерживаемый ключ: '{key_id}'")
        with self._lock:
            if key_id in self._keys:
                self._keys.pop(key_id, None)
                self._save_atomic_locked()

    def status(self) -> dict[str, dict[str, object]]:
        out: dict[str, dict[str, object]] = {}
        with self._lock:
            file_snapshot = dict(self._keys)
        for key_id, env_name in SUPPORTED_API_KEYS.items():
            env_val = os.environ.get(env_name, "").strip()
            file_val = file_snapshot.get(key_id, "")
            if env_val:
                out[key_id] = {"configured": True, "masked": _mask_secret(env_val), "source": "env"}
            elif file_val:
                out[key_id] = {"configured": True, "masked": _mask_secret(file_val), "source": "file"}
            else:
                out[key_id] = {"configured": False, "masked": "", "source": "none"}
        return out


api_secrets = ApiSecretsStore()
