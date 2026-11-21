from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from backend.storage import ensure_private_data_dir


def atomic_write_text(
    target_path: Path,
    content: str,
    *,
    mode: int = 0o600,
    ensure_dir: bool = True,
) -> None:
    """
    Атомарно записывает текстовый файл с правами `mode` с момента создания
    (исключает гонку CWE-377 TOCTOU и частичные записи при сбое).
    """
    if ensure_dir:
        ensure_private_data_dir(target_path.parent)
    tmp_path = target_path.parent / f".{target_path.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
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


def atomic_write_json(
    target_path: Path,
    payload: Any,
    *,
    mode: int = 0o600,
    ensure_dir: bool = True,
    indent: int = 2,
) -> None:
    """Атомарно сериализует JSON-объект в файл с правами `mode`."""
    serialized = json.dumps(payload, ensure_ascii=False, indent=indent) + "\n"
    atomic_write_text(target_path, serialized, mode=mode, ensure_dir=ensure_dir)
