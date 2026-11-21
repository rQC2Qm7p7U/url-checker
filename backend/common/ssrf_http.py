from __future__ import annotations

import urllib.request

from backend.fetcher import SSRFBlockedError, validate_and_resolve_url


class SSRFRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Валидирует каждый HTTP-редирект через SSRF-фильтр (опционально требуя только HTTPS)."""

    def __init__(self, *, https_only: bool = False, https_error_message: str = "") -> None:
        super().__init__()
        self.https_only = https_only
        self.https_error_message = https_error_message or "Допускаются только HTTPS-редиректы."

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed, _ip = validate_and_resolve_url(newurl)
        if self.https_only and parsed.scheme.lower() != "https":
            raise SSRFBlockedError(self.https_error_message)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_ssrf_safe_opener(*, https_only: bool = False, https_error_message: str = "") -> urllib.request.OpenerDirector:
    """Создаёт urllib OpenerDirector с обязательной проверкой SSRF на каждом редиректе."""
    return urllib.request.build_opener(
        SSRFRedirectHandler(https_only=https_only, https_error_message=https_error_message)
    )
