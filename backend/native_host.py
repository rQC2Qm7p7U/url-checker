from __future__ import annotations

import asyncio
import json
import struct
import sys
from typing import Any, BinaryIO, Optional

# Сохраняем исходные бинарные потоки до любых импортов и перенаправляем sys.stdout -> sys.stderr,
# чтобы случайный print() в сторонних библиотеках не повредил бинарный протокол Native Messaging.
_ORIG_STDIN: BinaryIO = sys.stdin.buffer
_ORIG_STDOUT: BinaryIO = sys.stdout.buffer

MAX_NATIVE_INCOMING_BYTES = 5 * 1024 * 1024  # 5 MB (Chrome limit: 64 MB)
MAX_NATIVE_OUTGOING_BYTES = 950 * 1024       # < 1 MB (Chrome limit: 1 MB)
NATIVE_HOST_NAME = "com.urlchecker.scanner"


def read_native_message(in_stream: BinaryIO) -> Optional[dict[str, Any]]:
    """Читает одно сообщение протокола Chrome Native Messaging (<I length + UTF-8 JSON)."""
    raw_length = in_stream.read(4)
    if not raw_length or len(raw_length) < 4:
        return None
    msg_len = struct.unpack("<I", raw_length)[0]
    if msg_len == 0 or msg_len > MAX_NATIVE_INCOMING_BYTES:
        raise ValueError(f"Недопустимый размер Native Messaging сообщения: {msg_len} байт.")
    raw_body = in_stream.read(msg_len)
    if len(raw_body) < msg_len:
        return None
    parsed = json.loads(raw_body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Сообщение Native Messaging должно быть JSON-объектом.")
    return parsed


def write_native_message(out_stream: BinaryIO, payload: dict[str, Any]) -> None:
    """Отправляет одно сообщение протокола Chrome Native Messaging (<I length + UTF-8 JSON)."""
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_NATIVE_OUTGOING_BYTES:
        # Защита от превышения 1 МБ лимита Chrome Native Messaging host->extension
        fallback = {
            "id": payload.get("id"),
            "ok": False,
            "error": "Размер ответа превысил лимит Chrome Native Messaging (1 МБ).",
        }
        encoded = json.dumps(fallback, ensure_ascii=False).encode("utf-8")
    out_stream.write(struct.pack("<I", len(encoded)))
    out_stream.write(encoded)
    out_stream.flush()


async def handle_native_request(msg: dict[str, Any]) -> dict[str, Any]:
    """
    Обрабатывает RPC-команды от расширения Chrome MV3 без открытия локального TCP-порта:
    - health, scan, get_scan, history, clear_history, metrics, demos.
    """
    from backend.accelerators import accelerator_installer, get_accelerators_status
    from backend.fetcher import is_aiodns_available, reload_aiodns
    from backend.headless import is_playwright_available
    from backend.intel_feeds import intel_feeds
    from backend.main import execute_scan, get_demo_scenarios_list, storage
    from backend.metrics import metrics_registry
    from backend.models import ScanRequest
    from backend.secrets_store import api_secrets
    from backend.version import APP_VERSION

    req_id = msg.get("id")
    action = str(msg.get("action", "")).strip()
    payload = msg.get("payload")
    if not isinstance(payload, dict):
        payload = {}

    try:
        if action == "health":
            intel_feeds.maybe_schedule_background_refresh()
            if not accelerator_installer.is_in_progress():
                reload_aiodns()
            return {
                "id": req_id,
                "ok": True,
                "data": {
                    "status": "ok",
                    "version": APP_VERSION,
                    "mode": "native-messaging",
                    "service": "URL Checker Deep Scanner",
                    "capabilities": {
                        "aiodns": is_aiodns_available(),
                        "playwright": is_playwright_available(),
                        "feeds": intel_feeds.status(),
                        "accelerators": get_accelerators_status(),
                    },
                },
            }

        if action == "get_accelerators_status":
            if not accelerator_installer.is_in_progress():
                reload_aiodns()
            return {
                "id": req_id,
                "ok": True,
                "data": get_accelerators_status(),
            }

        if action == "install_accelerators":
            target = str(payload.get("target", "all")).strip().lower()
            started, acc_status = accelerator_installer.start_install(target=target)
            return {
                "id": req_id,
                "ok": True,
                "data": {"started": started, "accelerators": acc_status},
            }

        if action == "cancel_accelerators_install":
            cancelled, acc_status = accelerator_installer.cancel_install()
            return {
                "id": req_id,
                "ok": True,
                "data": {"cancelled": cancelled, "accelerators": acc_status},
            }

        if action == "dnr_blocklist":
            raw_max = payload.get("max_domains", 2000)
            try:
                max_domains = max(1, min(5000, int(raw_max)))
            except (TypeError, ValueError):
                max_domains = 2000
            return {
                "id": req_id,
                "ok": True,
                "data": {"domains": intel_feeds.export_dnr_blocklist(max_domains=max_domains)},
            }

        if action == "refresh_feeds":
            started = intel_feeds.maybe_schedule_background_refresh(force=True)
            return {
                "id": req_id,
                "ok": True,
                "data": {"started": started, "feeds": intel_feeds.status()},
            }

        if action == "get_api_keys_status":
            from backend.reputation import urlscan_quota, vt_quota

            st = api_secrets.status()
            if "virustotal_api_key" in st:
                st["virustotal_api_key"] = {**st["virustotal_api_key"], "quota": vt_quota.status()}
            if "urlscan_api_key" in st:
                st["urlscan_api_key"] = {**st["urlscan_api_key"], "quota": urlscan_quota.status()}
            return {"id": req_id, "ok": True, "data": st}

        if action == "set_api_key":
            from backend.reputation import urlscan_quota, vt_quota

            key_id = str(payload.get("key_id", "")).strip()
            value = str(payload.get("value", "")).strip()
            api_secrets.set_key(key_id, value)
            if key_id == "urlhaus_auth_key":
                intel_feeds.maybe_schedule_background_refresh(force=False)
            st = api_secrets.status()
            if "virustotal_api_key" in st:
                st["virustotal_api_key"] = {**st["virustotal_api_key"], "quota": vt_quota.status()}
            if "urlscan_api_key" in st:
                st["urlscan_api_key"] = {**st["urlscan_api_key"], "quota": urlscan_quota.status()}
            return {"id": req_id, "ok": True, "data": st}

        if action == "delete_api_key":
            from backend.reputation import urlscan_quota, vt_quota

            key_id = str(payload.get("key_id", "")).strip()
            api_secrets.delete_key(key_id)
            st = api_secrets.status()
            if "virustotal_api_key" in st:
                st["virustotal_api_key"] = {**st["virustotal_api_key"], "quota": vt_quota.status()}
            if "urlscan_api_key" in st:
                st["urlscan_api_key"] = {**st["urlscan_api_key"], "quota": urlscan_quota.status()}
            return {"id": req_id, "ok": True, "data": st}

        if action == "test_api_key":
            key_id = str(payload.get("key_id", "")).strip()
            if key_id == "google_safe_browsing_key":
                from backend.reputation import verify_google_safe_browsing_key

                gsb_key = api_secrets.get_key("google_safe_browsing_key")
                ok_flag, detail = await asyncio.to_thread(verify_google_safe_browsing_key, gsb_key)
                return {"id": req_id, "ok": True, "data": {"valid": ok_flag, "message": detail}}
            if key_id == "virustotal_api_key":
                from backend.reputation import verify_virustotal_key

                vt_key = api_secrets.get_key("virustotal_api_key")
                ok_flag, detail = await asyncio.to_thread(verify_virustotal_key, vt_key)
                return {"id": req_id, "ok": True, "data": {"valid": ok_flag, "message": detail}}
            if key_id == "urlscan_api_key":
                from backend.reputation import verify_urlscan_key

                urlscan_key = api_secrets.get_key("urlscan_api_key")
                ok_flag, detail = await asyncio.to_thread(verify_urlscan_key, urlscan_key)
                return {"id": req_id, "ok": True, "data": {"valid": ok_flag, "message": detail}}
            return {"id": req_id, "ok": False, "error": f"Проверка для '{key_id}' не поддерживается."}

        if action == "demos":
            return {
                "id": req_id,
                "ok": True,
                "data": [d.model_dump() for d in get_demo_scenarios_list()],
            }

        if action == "metrics":
            return {
                "id": req_id,
                "ok": True,
                "data": metrics_registry.snapshot(),
            }

        if action == "history":
            raw_limit = payload.get("limit", 25)
            try:
                limit = max(1, min(100, int(raw_limit)))
            except (TypeError, ValueError):
                limit = 25
            return {
                "id": req_id,
                "ok": True,
                "data": [r.model_dump() for r in storage.list_history(limit=limit)],
            }

        if action == "clear_history":
            deleted = storage.clear_history()
            return {"id": req_id, "ok": True, "data": {"deleted": deleted}}

        if action == "get_scan":
            scan_id = str(payload.get("scan_id", "")).strip()
            if not scan_id:
                return {"id": req_id, "ok": False, "error": "Отсутствует scan_id."}
            rep = storage.get_by_id(scan_id)
            if not rep:
                return {"id": req_id, "ok": False, "error": "Отчет о сканировании не найден."}
            return {"id": req_id, "ok": True, "data": rep.model_dump()}

        if action == "scan":
            url_val = str(payload.get("url", "")).strip()
            if not url_val or len(url_val) > 4096:
                return {
                    "id": req_id,
                    "ok": False,
                    "error": "Поле 'url' обязательно и не должно превышать 4096 символов.",
                }
            rendered_html = payload.get("rendered_html")
            if rendered_html is not None:
                if not isinstance(rendered_html, str):
                    return {"id": req_id, "ok": False, "error": "Поле 'rendered_html' должно быть строкой."}
                rendered_html = rendered_html[:1_500_000]

            enable_headless = bool(payload.get("enable_headless", False))
            scan_timeout = 20.0 if enable_headless else 15.0
            req = ScanRequest(
                url=url_val,
                rendered_html=rendered_html,
                scan_external_scripts=bool(payload.get("scan_external_scripts", True)),
                force_rescan=bool(payload.get("force_rescan", False)),
                enable_reputation=bool(payload.get("enable_reputation", False)),
                enable_headless=enable_headless,
                skip_network_fetch=bool(payload.get("skip_network_fetch", False)),
            )
            report = await asyncio.wait_for(execute_scan(req), timeout=scan_timeout)
            return {"id": req_id, "ok": True, "data": report.model_dump()}

        return {"id": req_id, "ok": False, "error": f"Неизвестное действие Native Host: '{action}'"}
    except asyncio.TimeoutError:
        return {"id": req_id, "ok": False, "error": "Превышено время ожидания завершения сканирования."}
    except Exception as exc:
        return {"id": req_id, "ok": False, "error": f"Ошибка Native Host: {exc}"}


def run_native_messaging_loop(
    in_stream: BinaryIO = _ORIG_STDIN,
    out_stream: BinaryIO = _ORIG_STDOUT,
) -> None:
    """Основной цикл работы Chrome Native Messaging Host (один постоянный event loop до закрытия stdin)."""
    # Изолируем stdout от любых случайных print() в процессе
    sys.stdout = sys.stderr

    from backend.headless import shutdown_headless_pool

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        while True:
            try:
                msg = read_native_message(in_stream)
            except ValueError as val_err:
                write_native_message(out_stream, {"id": None, "ok": False, "error": str(val_err)})
                continue
            except Exception:
                break

            if msg is None:
                break

            resp = loop.run_until_complete(handle_native_request(msg))
            write_native_message(out_stream, resp)
    finally:
        try:
            loop.run_until_complete(shutdown_headless_pool())
        except Exception:
            pass
        loop.close()


if __name__ == "__main__":
    run_native_messaging_loop()
