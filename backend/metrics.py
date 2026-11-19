from __future__ import annotations

import datetime
import json
import os
import threading
from collections import Counter
from pathlib import Path
from typing import Any

from backend.models import ScanReport
from backend.storage import DATA_DIR, ensure_private_data_dir

AUDIT_LOG_PATH = DATA_DIR / "scanner_audit.log"
MAX_AUDIT_LOG_BYTES = 5 * 1024 * 1024  # Ротация лога при достижении 5 МБ


class ScannerMetrics:
    """
    Потокобезопасный сборщик метрик наблюдаемости и аудит-журнала (без сохранения HTML или URL-параметров)
    с автоматической ротацией файла журнала по размеру.
    """

    def __init__(self, log_path: Path = AUDIT_LOG_PATH, max_log_bytes: int = MAX_AUDIT_LOG_BYTES) -> None:
        self._lock = threading.Lock()
        self.log_path = log_path
        self.max_log_bytes = max_log_bytes
        self.total_scans: int = 0
        self.cached_hits: int = 0
        self.fetch_errors: int = 0
        self.rate_limited_drops: int = 0
        self.total_duration_ms: int = 0
        self.verdict_counts: Counter[str] = Counter()
        self.finding_counts: Counter[str] = Counter()

    def _rotate_log_if_needed(self) -> None:
        if self.log_path.is_file() and self.log_path.stat().st_size >= self.max_log_bytes:
            backup = self.log_path.with_suffix(".log.1")
            if backup.exists():
                backup.unlink()
            self.log_path.rename(backup)

    def record_scan(self, report: ScanReport) -> None:
        with self._lock:
            self.total_scans += 1
            if report.cached:
                self.cached_hits += 1
            if report.network.fetch_error:
                self.fetch_errors += 1
            self.total_duration_ms += report.duration_ms
            self.verdict_counts[report.verdict] += 1
            for f in report.findings:
                self.finding_counts[f.id] += 1

            try:
                ensure_private_data_dir(self.log_path.parent)
                self._rotate_log_if_needed()
                audit_entry = {
                    "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "scan_id": report.scan_id,
                    "verdict": report.verdict,
                    "risk_score": report.risk_score,
                    "duration_ms": report.duration_ms,
                    "cached": report.cached,
                    "fetch_error": bool(report.network.fetch_error),
                    "finding_ids": [f.id for f in report.findings],
                }
                fd = os.open(str(self.log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fp:
                    fp.write(json.dumps(audit_entry, ensure_ascii=False) + "\n")
                try:
                    os.chmod(self.log_path, 0o600)
                except OSError:
                    pass
            except Exception:
                pass

    def record_rate_limit(self) -> None:
        with self._lock:
            self.rate_limited_drops += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            avg_ms = int(self.total_duration_ms / self.total_scans) if self.total_scans > 0 else 0
            return {
                "total_scans": self.total_scans,
                "cached_hits": self.cached_hits,
                "fetch_errors": self.fetch_errors,
                "rate_limited_drops": self.rate_limited_drops,
                "avg_duration_ms": avg_ms,
                "verdicts": dict(self.verdict_counts),
                "top_findings": dict(self.finding_counts.most_common(25)),
            }


metrics_registry = ScannerMetrics()
