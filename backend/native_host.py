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
    делегирует все бизнес-операции в единый транспортно-независимый фасад ScannerService.
    """
    from backend.app_service import default_scanner_service
    from backend.models import ScanRequest

    req_id = msg.get("id")
    action = str(msg.get("action", "")).strip()
    payload = msg.get("payload")
    if not isinstance(payload, dict):
        payload = {}

    try:
        if action == "health":
            return {
                "id": req_id,
                "ok": True,
                "data": default_scanner_service.get_health(mode="native-messaging", refresh_aiodns=True),
            }

        if action == "get_accelerators_status":
            return {"id": req_id, "ok": True, "data": default_scanner_service.get_accelerators_status()}

        if action == "install_accelerators":
            target = str(payload.get("target", "all")).strip().lower()
            return {"id": req_id, "ok": True, "data": default_scanner_service.install_accelerators(target=target)}

        if action == "cancel_accelerators_install":
            return {"id": req_id, "ok": True, "data": default_scanner_service.cancel_accelerators_install()}

        if action == "dnr_blocklist":
            return {
                "id": req_id,
                "ok": True,
                "data": default_scanner_service.get_dnr_blocklist(payload.get("max_domains", 3000)),
            }

        if action == "refresh_feeds":
            return {"id": req_id, "ok": True, "data": default_scanner_service.refresh_feeds(force=True)}

        if action == "get_api_keys_status":
            return {"id": req_id, "ok": True, "data": default_scanner_service.get_api_keys_status()}

        if action == "set_api_key":
            data = default_scanner_service.set_api_key(
                str(payload.get("key_id", "")),
                str(payload.get("value", "")),
            )
            return {"id": req_id, "ok": True, "data": data}

        if action == "delete_api_key":
            data = default_scanner_service.delete_api_key(str(payload.get("key_id", "")))
            return {"id": req_id, "ok": True, "data": data}

        if action == "test_api_key":
            ok_supported, result = await default_scanner_service.test_api_key(str(payload.get("key_id", "")))
            if not ok_supported:
                return {"id": req_id, "ok": False, "error": str(result)}
            return {"id": req_id, "ok": True, "data": result}

        if action == "demos":
            return {"id": req_id, "ok": True, "data": default_scanner_service.list_demos()}

        if action == "metrics":
            return {"id": req_id, "ok": True, "data": default_scanner_service.get_metrics()}

        if action == "history":
            try:
                limit = int(payload.get("limit", 25))
            except (TypeError, ValueError):
                limit = 25
            return {"id": req_id, "ok": True, "data": default_scanner_service.list_history(limit=limit)}

        if action == "clear_history":
            return {"id": req_id, "ok": True, "data": default_scanner_service.clear_history()}

        if action == "get_user_rules":
            return {"id": req_id, "ok": True, "data": default_scanner_service.get_user_rules()}

        if action == "save_user_rules":
            return {"id": req_id, "ok": True, "data": default_scanner_service.save_user_rules(payload)}

        if action == "import_user_rules":
            mode = str(payload.get("mode", "merge")).strip().lower()
            rules_payload = payload.get("rules") if "rules" in payload else payload
            return {
                "id": req_id,
                "ok": True,
                "data": default_scanner_service.import_user_rules(rules_payload, mode=mode),
            }

        if action == "export_user_rules":
            return {"id": req_id, "ok": True, "data": default_scanner_service.export_user_rules()}

        if action == "unshorten_url":
            url_val = str(payload.get("url", "")).strip()
            if not url_val or len(url_val) > 4096:
                return {
                    "id": req_id,
                    "ok": False,
                    "error": "Поле 'url' обязательно и не должно превышать 4096 символов.",
                }
            protect_one_time = bool(payload.get("protect_one_time", True))
            data = await asyncio.wait_for(
                default_scanner_service.unshorten_url(url_val, protect_one_time=protect_one_time),
                timeout=10.0,
            )
            return {"id": req_id, "ok": True, "data": data}

        if action == "get_scan":
            scan_id = str(payload.get("scan_id", "")).strip()
            if not scan_id:
                return {"id": req_id, "ok": False, "error": "Отсутствует scan_id."}
            rep_dict = default_scanner_service.get_scan_by_id(scan_id)
            if not rep_dict:
                return {"id": req_id, "ok": False, "error": "Отчет о сканировании не найден."}
            return {"id": req_id, "ok": True, "data": rep_dict}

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
            report = await asyncio.wait_for(default_scanner_service.run_scan(req), timeout=scan_timeout)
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
