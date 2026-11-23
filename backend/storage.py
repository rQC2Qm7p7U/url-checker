from __future__ import annotations

import atexit
import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.parse
import weakref
from pathlib import Path
from typing import Optional

from backend.models import ScanReport

_PROJECT_DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _resolve_default_data_dir() -> Path:
    """
    Хранит приватные данные (историю SQLite, токен, аудит-лог и фиды) вне папки проекта:
    - macOS: ~/Library/Application Support/URLChecker/data (0700)
    - Linux: ~/.local/share/url_checker/data (0700)
    - Переопределяется через URL_CHECKER_DATA_DIR; при недоступности домашнего каталога (sandbox)
      аккуратно откатывается на локальную папку data/.
    """
    env_dir = os.environ.get("URL_CHECKER_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()

    preferred = (
        Path.home() / "Library/Application Support/URLChecker/data"
        if sys.platform == "darwin"
        else Path.home() / ".local/share/url_checker/data"
    )
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        os.chmod(preferred, 0o700)
        return preferred
    except OSError:
        return _PROJECT_DATA_DIR


DATA_DIR = _resolve_default_data_dir()
DB_PATH = DATA_DIR / "scans_history.db"
CACHE_TTL_SECONDS = 300          # 5 минут кэша для идентичных запросов
MAX_HISTORY_ROWS = 500           # Лимит записей в БД (ротация старых сканов)
RETENTION_SECONDS = 7 * 86400    # Хранить историю не более 7 дней


def ensure_private_data_dir(directory: Path = DATA_DIR) -> None:
    """Создаёт каталог данных с правами 0700 (доступ только текущему пользователю ОС)."""
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass


def canonicalize_url(raw_url: str) -> str:
    """
    Канонизирует URL для ключа кэша:
    - Приводит схему и хост к нижнему регистру;
    - Убирает стандартные порты (:80 для http, :443 для https).
    """
    u = (raw_url or "").strip()
    if not u:
        return u
    parsed = urllib.parse.urlsplit(u)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return u

    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        port = None

    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    # Сохраняем IPv6 в квадратных скобках
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = f"{host_fmt}:{port}" if port else host_fmt
    if parsed.username:
        userinfo = parsed.username
        if parsed.password:
            userinfo += f":{parsed.password}"
        netloc = f"{userinfo}@{netloc}"

    path = parsed.path or "/"
    return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))


def build_cache_key(
    normalized_url: str,
    rendered_html: Optional[str] = None,
    scan_external_scripts: bool = True,
    enable_reputation: bool = False,
    enable_headless: bool = False,
    rules_fingerprint: str = "",
) -> str:
    """
    Формирует канонический ключ кэша с учётом профиля глубины сканирования (ext/rep/hl),
    отпечатка пользовательских правил (rules) и короткого SHA-256 дайджеста DOM-дерева.
    """
    canon = canonicalize_url(normalized_url)
    flags = f"ext={int(scan_external_scripts)},rep={int(enable_reputation)},hl={int(enable_headless)}"
    if rules_fingerprint:
        flags = f"{flags},rules={rules_fingerprint}"
    if not rendered_html:
        return f"{canon}#cfg:{flags}"
    digest = hashlib.sha256(rendered_html.encode("utf-8", errors="ignore")).hexdigest()[:16]
    return f"{canon}#cfg:{flags}|dom:{digest}"


class ScanStorage:
    def __init__(self, db_path: Path = DB_PATH, max_rows: int = MAX_HISTORY_ROWS) -> None:
        self.db_path = db_path
        self.max_rows = max_rows
        self._local = threading.local()
        self._write_lock = threading.Lock()
        self._conns_lock = threading.Lock()
        self._conns: list[sqlite3.Connection] = []
        ensure_private_data_dir(self.db_path.parent)
        self._init_db()
        ref = weakref.ref(self)
        atexit.register(self._atexit_close, ref)

    @staticmethod
    def _atexit_close(ref: "weakref.ReferenceType[ScanStorage]") -> None:
        instance = ref()
        if instance is not None:
            instance.close()

    def close(self) -> None:
        """Закрывает все открытые соединения SQLite, связанные с этим экземпляром."""
        with self._conns_lock:
            conns = list(self._conns)
            self._conns.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass
        if getattr(self._local, "conn", None) is not None:
            self._local.conn = None

    def __enter__(self) -> "ScanStorage":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _get_conn(self) -> sqlite3.Connection:
        conn: Optional[sqlite3.Connection] = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            self._local.conn = conn
            with self._conns_lock:
                self._conns.append(conn)
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
        return conn

    def _init_db(self) -> None:
        with self._write_lock:
            conn = self._get_conn()
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    target_url TEXT NOT NULL,
                    normalized_url TEXT NOT NULL,
                    final_url TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    created_epoch REAL NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_normalized_epoch ON scans(normalized_url, created_epoch DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_created_epoch ON scans(created_epoch DESC)"
            )
            conn.commit()

    def _rotate_if_needed(self, conn: sqlite3.Connection, now_epoch: float) -> None:
        conn.execute(
            "DELETE FROM scans WHERE created_epoch < ?",
            (now_epoch - RETENTION_SECONDS,),
        )
        conn.execute(
            """
            DELETE FROM scans
            WHERE scan_id IN (
                SELECT scan_id FROM scans
                ORDER BY created_epoch DESC
                LIMIT -1 OFFSET ?
            )
            """,
            (self.max_rows,),
        )

    def save_report(self, cache_key: str, report: ScanReport) -> None:
        payload = report.model_dump_json()
        now_epoch = time.time()
        with self._write_lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (scan_id, target_url, normalized_url, final_url, risk_score, verdict, created_epoch, report_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.scan_id,
                    report.target_url,
                    cache_key,
                    report.final_url,
                    report.risk_score,
                    report.verdict,
                    now_epoch,
                    payload,
                ),
            )
            self._rotate_if_needed(conn, now_epoch)
            conn.commit()

    def get_cached_report(self, cache_key: str, ttl_seconds: int = CACHE_TTL_SECONDS) -> Optional[ScanReport]:
        """
        Возвращает свежий отчёт из кэша.
        Отчёты со статусом UNKNOWN (временные ошибки сети/DNS) из кэша НЕ отдаются,
        чтобы сбой сети не «залипал» на 5 минут.
        """
        cutoff = time.time() - ttl_seconds
        conn = self._get_conn()
        row = conn.execute(
            """
            SELECT report_json FROM scans
            WHERE normalized_url = ? AND created_epoch >= ? AND verdict != 'UNKNOWN'
            ORDER BY created_epoch DESC LIMIT 1
            """,
            (cache_key, cutoff),
        ).fetchone()
        if not row:
            return None
        data = json.loads(row["report_json"])
        report = ScanReport.from_dict(data)
        report.cached = True
        return report

    def get_by_id(self, scan_id: str) -> Optional[ScanReport]:
        conn = self._get_conn()
        row = conn.execute(
            "SELECT report_json FROM scans WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
        if not row:
            return None
        return ScanReport.from_dict(json.loads(row["report_json"]))

    def list_history(self, limit: int = 25) -> list[ScanReport]:
        safe_limit = max(1, min(int(limit), 100))
        conn = self._get_conn()
        rows = conn.execute(
            "SELECT report_json FROM scans ORDER BY created_epoch DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
        return [ScanReport.from_dict(json.loads(r["report_json"])) for r in rows]

    def clear_history(self) -> int:
        with self._write_lock:
            conn = self._get_conn()
            cur = conn.execute("DELETE FROM scans")
            conn.commit()
            return cur.rowcount
