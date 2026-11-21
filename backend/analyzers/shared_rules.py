from __future__ import annotations

import re
import urllib.parse

from backend.analyzers.url_analyzer import get_registrable_domain

# Сторонние конструкторы форм и webhook-приёмники — легитимны для контактных форм,
# но в паре с полем пароля или seed-фразой являются гарантированной эксфильтрацией.
THIRD_PARTY_EXFIL_WEBHOOK_RE = re.compile(
    r"""(?:https?://(?:docs\.google\.com/forms/(?:u/\d+/)?d/e/[^'"`\s]+/formResponse|webhook\.site/[A-Za-z0-9-]+|[a-z0-9-]+\.m\.pipedream\.net|api\.emailjs\.com/api/v1\.0/email/send|api\.web3forms\.com/submit|getform\.io/f/[A-Za-z0-9_-]+|usebasin\.com/f/[A-Za-z0-9_-]+|submit-form\.com/[A-Za-z0-9_-]+|formsubmit\.co/[^'"`\s]+|formspree\.io/f/[A-Za-z0-9_-]+))""",
    re.IGNORECASE,
)

# Официальные облачные IAM / Auth-провайдеры (строго по HTTPS), на которые легитимные SPA
# штатно отправляют учетные данные через fetch/XHR или форму входа.
TRUSTED_AUTH_PROVIDER_REG_DOMAINS = frozenset(
    {
        "auth0.com",
        "okta.com",
        "oktapreview.com",
        "amazoncognito.com",
        "onelogin.com",
        "pingidentity.com",
        "pingone.com",
        "b2clogin.com",
        "microsoftonline.com",
        "clerk.accounts.dev",
        "clerk.com",
    }
)

TRUSTED_AUTH_API_HOSTS = frozenset(
    {
        "identitytoolkit.googleapis.com",
        "securetoken.googleapis.com",
        "accounts.google.com",
        "appleid.apple.com",
        "api.clerk.com",
        "api.clerk.dev",
        "api.stripe.com",
    }
)

AWS_COGNITO_HOST_RE = re.compile(r"^cognito-idp\.[a-z0-9-]+\.amazonaws\.com$", re.IGNORECASE)


def is_trusted_auth_endpoint(raw_url: str) -> bool:
    """Возвращает True для официальных HTTPS IAM/Auth-эндпоинтов (Auth0, Okta, Cognito, Firebase Auth, Supabase Auth)."""
    parsed = urllib.parse.urlsplit((raw_url or "").strip())
    if parsed.scheme.lower() != "https":
        return False
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return False
    if host in TRUSTED_AUTH_API_HOSTS:
        return True
    if AWS_COGNITO_HOST_RE.match(host):
        return True
    reg = get_registrable_domain(host)
    if reg in TRUSTED_AUTH_PROVIDER_REG_DOMAINS:
        return True
    # Для Supabase разрешаем только официальный GoTrue Auth API (/auth/v1/*), а не произвольные таблицы/функции
    if reg == "supabase.co" and parsed.path.startswith("/auth/v1/"):
        return True
    return False
