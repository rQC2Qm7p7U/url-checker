from __future__ import annotations

import asyncio
import platform
from typing import Any, Callable, Optional

from backend import reputation as _reputation
from backend.accelerators import accelerator_installer, get_accelerators_status
from backend.demos import get_demo_scenarios_list
from backend.fetcher import is_aiodns_available, reload_aiodns
from backend.headless import is_playwright_available
from backend.intel_feeds import intel_feeds
from backend.metrics import metrics_registry
from backend.models import ScanReport, ScanRequest
from backend.scanner.engine import execute_scan as _engine_execute_scan, get_default_storage
from backend.secrets_store import api_secrets
from backend.storage import ScanStorage
from backend.user_rules import user_rules
from backend.version import APP_VERSION


def _enrich_api_keys_status(raw_status: dict[str, Any]) -> dict[str, Any]:
    st = dict(raw_status)
    if "virustotal_api_key" in st:
        st["virustotal_api_key"] = {**st["virustotal_api_key"], "quota": _reputation.vt_quota.status()}
    if "urlscan_api_key" in st:
        st["urlscan_api_key"] = {**st["urlscan_api_key"], "quota": _reputation.urlscan_quota.status()}
    return st


class ScannerService:
    """
    Единый транспортно-независимый фасад приложения.
    Используется обоими адаптерами (HTTP API и Chrome Native Messaging), устраняя дублирование
    бизнес-логики, валидации и обогащения квотами.
    """

    def __init__(
        self,
        *,
        storage: Optional[ScanStorage] = None,
        scan_runner: Optional[Callable] = None,
    ) -> None:
        self._storage = storage
        self._scan_runner = scan_runner

    @property
    def storage(self) -> ScanStorage:
        return self._storage or get_default_storage()

    def get_health(self, *, mode: Optional[str] = None, refresh_aiodns: bool = False) -> dict[str, Any]:
        intel_feeds.maybe_schedule_background_refresh()
        if refresh_aiodns and not accelerator_installer.is_in_progress():
            reload_aiodns()
        payload: dict[str, Any] = {
            "status": "ok",
            "version": APP_VERSION,
            "service": "URL Checker Deep Scanner",
            "capabilities": {
                "python_version": platform.python_version(),
                "aiodns": is_aiodns_available(),
                "playwright": is_playwright_available(),
                "feeds": intel_feeds.status(),
                "accelerators": get_accelerators_status(),
            },
        }
        if mode:
            payload["mode"] = mode
        return payload

    def get_accelerators_status(self) -> dict[str, Any]:
        if not accelerator_installer.is_in_progress():
            reload_aiodns()
        return get_accelerators_status()

    def install_accelerators(self, target: str = "all") -> dict[str, Any]:
        started, acc_status = accelerator_installer.start_install(target=str(target or "all").strip().lower())
        return {"started": started, "accelerators": acc_status}

    def cancel_accelerators_install(self) -> dict[str, Any]:
        cancelled, acc_status = accelerator_installer.cancel_install()
        return {"cancelled": cancelled, "accelerators": acc_status}

    def get_dnr_blocklist(self, max_domains: Any = 2000) -> dict[str, Any]:
        try:
            bounded = max(1, min(5000, int(max_domains)))
        except (TypeError, ValueError):
            bounded = 2000
        return {"domains": intel_feeds.export_dnr_blocklist(max_domains=bounded)}

    def refresh_feeds(self, force: bool = True) -> dict[str, Any]:
        started = intel_feeds.maybe_schedule_background_refresh(force=force)
        return {"started": started, "feeds": intel_feeds.status()}

    def get_api_keys_status(self) -> dict[str, Any]:
        return _enrich_api_keys_status(api_secrets.status())

    def set_api_key(self, key_id: str, value: str) -> dict[str, Any]:
        clean_id = str(key_id or "").strip()
        api_secrets.set_key(clean_id, str(value or "").strip())
        if clean_id == "urlhaus_auth_key":
            intel_feeds.maybe_schedule_background_refresh(force=False)
        return _enrich_api_keys_status(api_secrets.status())

    def delete_api_key(self, key_id: str) -> dict[str, Any]:
        api_secrets.delete_key(str(key_id or "").strip())
        return _enrich_api_keys_status(api_secrets.status())

    async def test_api_key(self, key_id: str) -> tuple[bool, dict[str, Any] | str]:
        clean_id = str(key_id or "").strip()
        verifiers = {
            "google_safe_browsing_key": _reputation.verify_google_safe_browsing_key,
            "virustotal_api_key": _reputation.verify_virustotal_key,
            "urlscan_api_key": _reputation.verify_urlscan_key,
        }
        verifier = verifiers.get(clean_id)
        if verifier is None:
            return False, f"Проверка для '{clean_id}' не поддерживается."
        key_val = api_secrets.get_key(clean_id)
        ok_flag, detail = await asyncio.to_thread(verifier, key_val)
        return True, {"valid": ok_flag, "message": detail}

    def list_demos(self) -> list[dict[str, Any]]:
        return [d.model_dump() for d in get_demo_scenarios_list()]

    def get_metrics(self) -> dict[str, Any]:
        return metrics_registry.snapshot()

    def list_history(self, limit: int = 25) -> list[dict[str, Any]]:
        bounded = max(1, min(100, int(limit)))
        return [r.model_dump() for r in self.storage.list_history(limit=bounded)]

    def clear_history(self) -> dict[str, int]:
        return {"deleted": self.storage.clear_history()}

    def get_scan_by_id(self, scan_id: str) -> Optional[dict[str, Any]]:
        rep = self.storage.get_by_id(scan_id)
        return rep.model_dump() if rep else None

    def get_user_rules(self) -> dict[str, Any]:
        return user_rules.get_rules()

    def save_user_rules(self, payload: dict[str, Any]) -> dict[str, Any]:
        return user_rules.save_rules(payload)

    def import_user_rules(
        self,
        payload: dict[str, Any] | bytes | str,
        mode: str = "merge",
    ) -> dict[str, Any]:
        return user_rules.import_rules(payload, mode=mode)

    def export_user_rules(self) -> dict[str, Any]:
        return user_rules.export_rules()

    async def run_scan(self, req: ScanRequest) -> ScanReport:
        runner = self._scan_runner or _engine_execute_scan
        return await runner(req)


default_scanner_service = ScannerService()
