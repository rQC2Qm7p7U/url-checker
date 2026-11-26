from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from backend.common.domain_utils import (
    DDNS_AND_CLOUD_BUCKET_HOSTS,
    USER_CONTENT_AND_TUNNEL_HOSTS,
    get_registrable_domain,
)
from backend.intel_feeds import intel_feeds
from backend.models import Finding
from backend.user_rules import URL_SHORTENER_DOMAINS, user_rules

_BRANDS_JSON_PATH = Path(__file__).resolve().parent.parent / "brands.json"
_CACHED_BRANDS_CFG: Optional[tuple[dict[str, set[str]], set[str], set[str]]] = None

_DEFAULT_HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        ".zip", ".mov", ".top", ".xyz", ".click", ".tk", ".ml", ".ga",
        ".cf", ".gq", ".icu", ".buzz", ".monster", ".rest", ".fit", ".loan",
        ".work", ".support", ".cam", ".cfd", ".sbs", ".quest", ".beauty",
    }
)

_CONFUSABLE_NON_ASCII: frozenset[str] = frozenset(
    "авезіїйкмнорстухѕјӏԁԛԝαβεικνορτυχ"
)


def _get_default_brands_cfg() -> tuple[dict[str, set[str]], set[str], set[str]]:
    global _CACHED_BRANDS_CFG
    if _CACHED_BRANDS_CFG is None:
        brands_map: dict[str, set[str]] = {}
        exact_hosts: set[str] = set()
        revoked_set: set[str] = set()
        if _BRANDS_JSON_PATH.is_file():
            try:
                raw = json.loads(_BRANDS_JSON_PATH.read_text(encoding="utf-8"))
                brands_map = {
                    str(k).lower(): {str(d).lower() for d in v}
                    for k, v in (raw.get("brands") or {}).items()
                    if isinstance(v, list)
                }
                exact_hosts = {str(h).lower().strip(".") for h in (raw.get("exact_trusted_hosts") or [])}
                raw_rev = raw.get("revoked_domains") or {}
                if isinstance(raw_rev, dict):
                    revoked_set = {str(d).lower().strip(".") for d in raw_rev.keys() if str(d).strip()}
            except Exception:
                pass
        _CACHED_BRANDS_CFG = (brands_map, exact_hosts, revoked_set)
    base_brands, exact_hosts, revoked_set = _CACHED_BRANDS_CFG
    merged: dict[str, set[str]] = {k: set(v) for k, v in base_brands.items()}
    try:
        for b_key, b_doms in user_rules.get_custom_brands().items():
            merged.setdefault(b_key, set()).update(b_doms)
    except Exception:
        pass
    return merged, exact_hosts, revoked_set


def _default_detect_idn_suspicious(decoded_labels: list[str]) -> str:
    if not decoded_labels:
        return ""
    tld_is_ascii = all(ord(c) < 128 for c in decoded_labels[-1].lower())
    for lbl in decoded_labels:
        low = lbl.lower()
        scripts: set[str] = set()
        for ch in low:
            if "a" <= ch <= "z":
                scripts.add("LATIN")
            elif ch.isdigit() or ch in {"-", "_"}:
                continue
            else:
                nm = unicodedata.name(ch, "")
                if "LATIN" in nm:
                    scripts.add("LATIN")
                elif "CYRILLIC" in nm:
                    scripts.add("CYRILLIC")
                elif "GREEK" in nm:
                    scripts.add("GREEK")
                else:
                    scripts.add("OTHER")
        if len(scripts) > 1:
            return f"mixed-script:{lbl}"
        non_ascii = [ch for ch in low if ord(ch) > 127 and ch.isalpha()]
        if non_ascii and tld_is_ascii and all(ch in _CONFUSABLE_NON_ASCII for ch in non_ascii):
            return f"confusable:{lbl}"
    return ""

# Проверенные крупные SaaS/OAuth-интеграторы (единый оффлайн-список для Deep Engine и Lite/Hover Shield)
KNOWN_REPUTABLE_OAUTH_APP_DOMAINS: frozenset[str] = frozenset(
    {
        "notion.so",
        "notion.com",
        "figma.com",
        "zoom.us",
        "zoom.com",
        "calendly.com",
        "zapier.com",
        "make.com",
        "linear.app",
        "atlassian.com",
        "trello.com",
        "bitbucket.org",
        "canva.com",
        "miro.com",
        "airtable.com",
        "loom.com",
        "hubspot.com",
        "salesforce.com",
        "dropbox.com",
        "box.com",
        "docusign.com",
        "grammarly.com",
        "raycast.com",
        "openai.com",
        "chatgpt.com",
        "claude.ai",
        "anthropic.com",
        "vercel.com",
        "netlify.com",
        "supabase.com",
    }
)

BENIGN_IDENTITY_SCOPES: frozenset[str] = frozenset(
    {
        "openid",
        "email",
        "profile",
        "user.read",
        "userinfo.email",
        "userinfo.profile",
        "read:user",
        "user:email",
        "identify",
    }
)

HIGH_RISK_OAUTH_SCOPES: frozenset[str] = frozenset(
    {
        # Почта и пересылка (BEC)
        "mail.read",
        "mail.readbasic",
        "mail.read.shared",
        "mail.readwrite",
        "mail.readwrite.shared",
        "mail.send",
        "mail.send.shared",
        "mailboxsettings.readwrite",
        "ews.accessasuser.all",
        "wl.imap",
        "gmail.readonly",
        "gmail.modify",
        "gmail.compose",
        "gmail.send",
        "gmail.settings.basic",
        "gmail.settings.sharing",
        "https://mail.google.com/",
        # Диски и документы
        "files.read.all",
        "files.readwrite",
        "files.readwrite.all",
        "sites.readwrite.all",
        "notes.readwrite.all",
        "drive",
        "drive.readonly",
        "drive.file",
        # Каталог, чаты и облако
        "chat.read",
        "chat.readwrite",
        "channelmessage.send",
        "contacts.readwrite",
        "directory.readwrite.all",
        "rolemanagement.readwrite.directory",
        "application.readwrite.all",
        "user.readwrite.all",
        ".default",
        "cloud-platform",
        "admin.directory.user",
        # Код и мессенджеры (GitHub / Slack / Discord)
        "repo",
        "delete_repo",
        "workflow",
        "admin:org",
        "write:packages",
        "admin:public_key",
        "admin:gpg_key",
        "gist",
        "admin",
        "chat:write",
        "channels:history",
        "im:history",
        "files:read",
        "messages.read",
        "webhook.incoming",
    }
)

DISCORD_PERMISSION_ADMINISTRATOR = 0x8

OAUTH_REDACTED_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "login_hint",
        "state",
        "nonce",
        "code_challenge",
        "login_hint_token",
        "id_token_hint",
        "session_state",
        "code",
        "access_token",
        "id_token",
        "refresh_token",
        "client_secret",
    }
)

CHAINED_REDIRECT_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "redirect",
        "redirect_uri",
        "redirect_url",
        "next",
        "continue",
        "return",
        "returnurl",
        "return_to",
        "returnto",
        "url",
        "dest",
        "destination",
        "goto",
        "target",
        "out",
        "q",
        "to",
        "u",
        "ru",
        "forward",
        "redir",
        "wreply",
    }
)

_EXTRA_ROGUE_REDIRECT_HOSTS: frozenset[str] = frozenset(
    {
        "webhook.site",
        "pipedream.net",
        "requestbin.com",
        "beeceptor.com",
        "interact.sh",
        "oastify.com",
        "burpcollaborator.net",
        "canarytokens.com",
        "azurewebsites.net",
        "cloudfront.net",
        "s3.amazonaws.com",
        "blogspot.com",
        "wordpress.com",
        "aka.ms",
    }
)

_SIGNIN_NESTED_URL_HOSTS: frozenset[str] = frozenset(
    {
        "accounts.google.com",
        "login.microsoftonline.com",
        "login.live.com",
        "microsoft.com",
        "www.microsoft.com",
    }
)

_SIGNIN_NESTED_PARAMS: tuple[str, ...] = ("continue", "ru", "return_to", "wctx")

_OAUTH_QUERY_INDICATORS: frozenset[str] = frozenset(
    {
        "client_id",
        "redirect_uri",
        "scope",
        "user_scope",
        "scp",
        "response_type",
        "permissions",
        "appid",
    }
)

_OBFUSCATED_IP_RE = re.compile(
    r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$",
    re.IGNORECASE,
)


@dataclass
class OAuthAnalysisResult:
    is_oauth_flow: bool = False
    provider: str = ""
    redirect_tier: str = ""
    finding: Optional[Finding] = None


def _clean_host(hostname: Optional[str]) -> str:
    return (hostname or "").strip().lower().strip("[]").rstrip(".")


def is_official_oauth_host(hostname: str) -> bool:
    host = _clean_host(hostname)
    if not host:
        return False
    if host in {
        "login.microsoftonline.com",
        "login.live.com",
        "accounts.google.com",
        "github.com",
        "www.github.com",
        "slack.com",
        "discord.com",
        "www.discord.com",
        "discordapp.com",
        "ptb.discord.com",
        "canary.discord.com",
        "appleid.apple.com",
        "oauth.yandex.ru",
        "oauth.yandex.com",
        "id.vk.com",
        "oauth.vk.com",
    }:
        return True
    if host.endswith(".slack.com"):
        return True
    return False


def identify_oauth_provider(url: str) -> str:
    """
    Возвращает идентификатор OAuth-провайдера, если URL является официальным эндпоинтом /authorize,
    иначе пустую строку.
    """
    try:
        parsed = urllib.parse.urlsplit((url or "").strip())
    except Exception:
        return ""
    if parsed.scheme.lower() not in {"https", "http"}:
        return ""
    host = _clean_host(parsed.hostname)
    if not host:
        return ""

    raw_path = urllib.parse.unquote(parsed.path or "/")
    norm_path = re.sub(r"/+", "/", raw_path).lower()
    if len(norm_path) > 1:
        norm_path = norm_path.rstrip("/")

    provider = ""
    if host == "login.microsoftonline.com" and (
        norm_path.endswith("/oauth2/v2.0/authorize") or norm_path.endswith("/oauth2/authorize")
    ):
        provider = "microsoft"
    elif host == "login.live.com" and norm_path == "/oauth20_authorize.srf":
        provider = "microsoft"
    elif host == "accounts.google.com" and (
        norm_path in {"/o/oauth2/v2/auth", "/o/oauth2/auth", "/signin/oauth"}
        or norm_path.startswith(("/signin/oauth/", "/o/oauth2/auth/", "/o/oauth2/v2/auth/"))
    ):
        provider = "google"
    elif host in {"github.com", "www.github.com"} and norm_path == "/login/oauth/authorize":
        provider = "github"
    elif (host == "slack.com" or host.endswith(".slack.com")) and norm_path in {
        "/oauth/v2/authorize",
        "/oauth/authorize",
    }:
        provider = "slack"
    elif host in {
        "discord.com",
        "www.discord.com",
        "discordapp.com",
        "ptb.discord.com",
        "canary.discord.com",
    } and norm_path in {"/oauth2/authorize", "/api/oauth2/authorize"}:
        provider = "discord"
    elif host == "appleid.apple.com" and norm_path == "/auth/authorize":
        provider = "apple"
    elif host in {"oauth.yandex.ru", "oauth.yandex.com"} and norm_path == "/authorize":
        provider = "yandex"
    elif host in {"id.vk.com", "oauth.vk.com"} and norm_path == "/authorize":
        provider = "vk"

    if not provider:
        return ""

    query_keys = {k.lower() for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)}
    if not (query_keys & _OAUTH_QUERY_INDICATORS):
        return ""

    return provider


def _unwrap_mail_or_safelinks_once(url_str: str) -> Optional[str]:
    try:
        parsed = urllib.parse.urlsplit(url_str)
    except Exception:
        return None
    host = _clean_host(parsed.hostname)
    path = parsed.path or "/"
    params = urllib.parse.parse_qs(parsed.query)

    candidates: list[str] = []
    if host in {"www.google.com", "google.com"} and path == "/url":
        candidates.extend(params.get("q", []))
        candidates.extend(params.get("url", []))
    elif host in {"youtube.com", "www.youtube.com", "m.youtube.com"} and path == "/redirect":
        candidates.extend(params.get("q", []))
        candidates.extend(params.get("url", []))
    elif host == "safelinks.protection.outlook.com" or host.endswith(".safelinks.protection.outlook.com"):
        candidates.extend(params.get("url", []))
    elif host in {"vk.com", "m.vk.com", "away.vk.com", "vk.ru"} and path == "/away.php":
        candidates.extend(params.get("to", []))
    elif host in {"l.facebook.com", "lm.facebook.com"} and path == "/l.php":
        candidates.extend(params.get("u", []))
    elif host == "l.instagram.com" and path in {"/", ""}:
        candidates.extend(params.get("u", []))

    for raw in candidates:
        val = (raw or "").strip()
        if val.lower().startswith(("http%3a", "https%3a")):
            val = urllib.parse.unquote(val).strip()
        if val.lower().startswith(("http://", "https://")):
            return val
    return None


def collect_oauth_candidate_urls(
    target_url: str,
    final_url: str,
    redirect_chain: list[str],
) -> list[str]:
    """
    Собирает все уникальные URL из {target_url, *redirect_chain, final_url},
    распаковывая SafeLinks/почтовые редиректоры и параметры continue=/ru= на хостах входа Google/MS.
    """
    queue: list[str] = []
    seen: set[str] = set()

    def _push(u: str) -> None:
        s = (u or "").strip()
        if s and len(seen) < 24 and s not in seen:
            seen.add(s)
            queue.append(s)

    for initial in (target_url, *(redirect_chain or []), final_url):
        _push(initial)

    idx = 0
    while idx < len(queue):
        cur = queue[idx]
        idx += 1

        unwrapped = _unwrap_mail_or_safelinks_once(cur)
        if unwrapped:
            _push(unwrapped)

        try:
            sp = urllib.parse.urlsplit(cur)
        except Exception:
            continue
        host = _clean_host(sp.hostname)
        if host in _SIGNIN_NESTED_URL_HOSTS and sp.query:
            qmap = urllib.parse.parse_qs(sp.query)
            for key, values in qmap.items():
                if key.lower() not in _SIGNIN_NESTED_PARAMS:
                    continue
                for raw_val in values:
                    val = (raw_val or "").strip()
                    if not val:
                        continue
                    # Дополнительный 1 уровень unquote на случай двойного URL-кодирования
                    if val.lower().startswith(("http%3a", "https%3a", "%2f")):
                        val = urllib.parse.unquote(val).strip()
                    if val.lower().startswith(("http://", "https://")):
                        _push(val)
                    elif val.startswith("/"):
                        _push(urllib.parse.urljoin(cur, val))

    return queue


def normalize_oauth_scopes(raw_scope_values: list[str]) -> list[str]:
    """
    Декодирует и нормализует OAuth-скоупы, защищая от обхода через %2E и GUID-префиксы ресурсов
    (например, 00000003-0000-0000-c000-000000000000/Mail.ReadWrite -> mail.readwrite),
    сохраняя https://mail.google.com/ как единый токен.
    """
    normalized: list[str] = []
    seen: set[str] = set()

    for raw in raw_scope_values:
        if not raw:
            continue
        decoded = urllib.parse.unquote(raw)
        if "%" in decoded:
            decoded = urllib.parse.unquote(decoded)
        for token in re.split(r"[\s,+]+", decoded):
            tok = token.strip().lower()
            if not tok:
                continue
            if tok in {
                "https://mail.google.com/",
                "https://mail.google.com",
                "http://mail.google.com/",
                "http://mail.google.com",
            }:
                norm = "https://mail.google.com/"
            else:
                stripped = tok.rstrip("/")
                norm = stripped.rsplit("/", 1)[-1] if "/" in stripped else stripped
            if norm and norm not in seen:
                seen.add(norm)
                normalized.append(norm)

    return normalized


def _is_loopback_host(hostname: str) -> bool:
    host = _clean_host(hostname)
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_loopback
    except ValueError:
        return False


def _is_ip_literal_or_obfuscated(hostname: str) -> bool:
    host = _clean_host(hostname)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(_OBFUSCATED_IP_RE.match(host))


def _is_rogue_hosting_or_shortener(hostname: str) -> bool:
    host = _clean_host(hostname)
    if not host:
        return False
    reg = get_registrable_domain(host)
    if host in URL_SHORTENER_DOMAINS or reg in URL_SHORTENER_DOMAINS:
        return True
    if any(
        host == d or host.endswith("." + d)
        for d in (*USER_CONTENT_AND_TUNNEL_HOSTS, *DDNS_AND_CLOUD_BUCKET_HOSTS, *_EXTRA_ROGUE_REDIRECT_HOSTS)
    ):
        return True
    labels = host.split(".")
    if any(lbl.startswith("ngrok") for lbl in labels):
        return True
    return False


def _has_suspicious_punycode(
    hostname: str,
    detect_idn_fn: Optional[Callable[[list[str]], str]] = None,
) -> bool:
    host = _clean_host(hostname)
    if not host:
        return False
    labels = host.split(".")
    has_puny = any(lbl.startswith("xn--") for lbl in labels)
    if not has_puny and all(ord(c) < 128 for c in host):
        return False
    decoded_labels: list[str] = []
    for lbl in labels:
        if lbl.startswith("xn--"):
            try:
                decoded_labels.append(lbl.encode("ascii").decode("idna"))
            except Exception:
                decoded_labels.append(lbl)
        else:
            decoded_labels.append(lbl)
    checker = detect_idn_fn or _default_detect_idn_suspicious
    return bool(checker(decoded_labels))


def _detect_chained_open_redirect_in_uri(redir_parsed: urllib.parse.SplitResult, redir_host: str) -> str:
    """
    Проверяет, содержит ли сам redirect_uri вложенный редирект (next=, url=, q=, continue= и др.)
    на сторонний или UGC/туннельный домен. Возвращает описание цели или пустую строку.
    """
    if not redir_parsed.query:
        return ""
    redir_reg = get_registrable_domain(redir_host)
    qmap = urllib.parse.parse_qs(redir_parsed.query, keep_blank_values=False)
    for k, values in qmap.items():
        if k.lower() not in CHAINED_REDIRECT_PARAM_NAMES:
            continue
        for raw_v in values:
            v = (raw_v or "").strip()
            if v.lower().startswith(("http%3a", "https%3a", "%2f%2f")):
                v = urllib.parse.unquote(v).strip()
            low_v = v.lower()
            if low_v.startswith(("javascript:", "data:", "vbscript:")):
                return f"{k}={v[:60]}"
            if not low_v.startswith(("http://", "https://", "//")):
                continue
            cand = "https:" + v if low_v.startswith("//") else v
            try:
                nested_sp = urllib.parse.urlsplit(cand)
            except Exception:
                continue
            nested_host = _clean_host(nested_sp.hostname)
            if not nested_host:
                continue
            nested_reg = get_registrable_domain(nested_host)
            if nested_reg != redir_reg or _is_rogue_hosting_or_shortener(nested_host):
                return f"{k}->{nested_host}"
    return ""


def classify_redirect_uri(
    raw_redirect_uri: str,
    provider: str,
    *,
    exact_trusted_hosts: Optional[set[str]] = None,
    effective_brands: Optional[dict[str, set[str]]] = None,
    revoked_domains: Optional[set[str] | dict[str, dict[str, str]]] = None,
    high_risk_tlds: Optional[set[str] | frozenset[str]] = None,
    detect_idn_fn: Optional[Callable[[list[str]], str]] = None,
    is_soft_reputable_fn: Optional[Callable[[str], bool]] = None,
) -> tuple[str, str]:
    """
    Классифицирует redirect_uri в один из трёх эшелонов:
    - 'ROGUE' (Tier A)
    - 'UNVERIFIED' (Tier B)
    - 'REPUTABLE' (Tier C)
    Возвращает (tier, reason_detail).
    """
    redir = (raw_redirect_uri or "").strip()
    if not redir:
        return "UNVERIFIED", "missing_redirect_uri"

    if not redir.lower().startswith(("http://", "https://", "urn:", "//")) and "%3a" in redir.lower():
        redir = urllib.parse.unquote(redir).strip()

    low = redir.lower()
    if low.startswith(("javascript:", "data:", "vbscript:")):
        return "ROGUE", "dangerous_scheme"

    if low.startswith("urn:ietf:wg:oauth:2.0:oob"):
        return "UNVERIFIED", "oob_native_uri"

    try:
        sp = urllib.parse.urlsplit(redir)
    except Exception:
        return "UNVERIFIED", "unparseable_redirect_uri"

    scheme = (sp.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return "UNVERIFIED", f"custom_scheme:{scheme or 'unknown'}"

    if "@" in (sp.netloc or ""):
        return "ROGUE", "userinfo_in_redirect_uri"

    host = _clean_host(sp.hostname)
    if not host:
        return "UNVERIFIED", "empty_redirect_host"

    if _is_loopback_host(host):
        return "UNVERIFIED", f"loopback:{host}"

    norm_path = (sp.path or "/").lower().rstrip("/")
    if host in {"login.microsoftonline.com", "login.live.com"} and norm_path in {
        "/common/oauth2/nativeclient",
        "/oauth20_desktop.srf",
    }:
        return "UNVERIFIED", "nativeclient_oob"

    # 1. Проверка Chained Open Redirect внутри самого redirect_uri (ДО любых списков доверия!)
    chained_hit = _detect_chained_open_redirect_in_uri(sp, host)
    if chained_hit:
        return "ROGUE", f"chained_open_redirect({chained_hit})"

    if effective_brands is None or exact_trusted_hosts is None or revoked_domains is None:
        def_brands, def_exact, def_revoked = _get_default_brands_cfg()
        eff_brands = effective_brands if effective_brands is not None else def_brands
        eff_exact = exact_trusted_hosts if exact_trusted_hosts is not None else def_exact
        eff_revoked = revoked_domains if revoked_domains is not None else def_revoked
    else:
        eff_brands = effective_brands
        eff_exact = exact_trusted_hosts
        eff_revoked = revoked_domains

    eff_tlds = high_risk_tlds if high_risk_tlds is not None else _DEFAULT_HIGH_RISK_TLDS

    # 2. Tier A (ROGUE): blocklist, внешний HTTP, сырые IP, UGC/воркеры/туннели/сокращатели, Punycode, HIGH_RISK_TLDS
    if user_rules.is_blocklisted(host):
        return "ROGUE", f"user_blocklist:{host}"

    if scheme == "http":
        return "ROGUE", f"insecure_external_http:{host}"

    if _is_ip_literal_or_obfuscated(host):
        return "ROGUE", f"raw_ip:{host}"

    if _is_rogue_hosting_or_shortener(host):
        return "ROGUE", f"ugc_or_tunnel:{host}"

    if _has_suspicious_punycode(host, detect_idn_fn=detect_idn_fn):
        return "ROGUE", f"punycode_homograph:{host}"

    if any(host.endswith(tld) for tld in eff_tlds):
        return "ROGUE", f"high_risk_tld:{host}"

    # 3. Tier C (REPUTABLE)
    reg = get_registrable_domain(host)
    if host in eff_revoked or (reg and reg in eff_revoked):
        return "UNVERIFIED", f"revoked_institution:{host}"

    if user_rules.is_allowlisted(host):
        return "REPUTABLE", f"user_allowlist:{host}"

    if host in eff_exact or (reg and reg in eff_exact):
        return "REPUTABLE", f"exact_trusted:{host}"

    provider_domains = eff_brands.get(provider, set())
    if (reg and reg in provider_domains) or host in provider_domains:
        return "REPUTABLE", f"same_provider_brand:{host}"

    if any(host == d or host.endswith("." + d) for d in KNOWN_REPUTABLE_OAUTH_APP_DOMAINS):
        return "REPUTABLE", f"known_oauth_integrator:{host}"

    soft_reputable = (
        is_soft_reputable_fn(host)
        if is_soft_reputable_fn is not None
        else intel_feeds.is_tranco_soft_reputable_domain(host, reg)
    )
    if soft_reputable:
        return "REPUTABLE", f"tranco_reputable:{host}"

    return "UNVERIFIED", f"unverified_https:{host}"


def mask_oauth_url_for_evidence(raw_url: str) -> str:
    """Маскирует PII и секреты OAuth (login_hint, state, nonce, code_challenge и др.) в URL."""
    s = (raw_url or "").strip()
    if not s:
        return ""
    try:
        sp = urllib.parse.urlsplit(s)
    except Exception:
        return s[:220]

    netloc = sp.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]

    def _mask_query(q: str) -> str:
        if not q:
            return ""
        out_parts: list[str] = []
        for seg in q.split("&"):
            if "=" not in seg:
                out_parts.append(seg)
                continue
            k_raw, v_raw = seg.split("=", 1)
            k_clean = urllib.parse.unquote_plus(k_raw).strip().lower()
            if k_clean in OAUTH_REDACTED_QUERY_KEYS:
                out_parts.append(f"{k_raw}=[REDACTED]")
            else:
                out_parts.append(f"{k_raw}={v_raw}")
        return "&".join(out_parts)

    masked_q = _mask_query(sp.query)
    masked_frag = _mask_query(sp.fragment) if "=" in sp.fragment else sp.fragment
    return urllib.parse.urlunsplit((sp.scheme, netloc, sp.path, masked_q, masked_frag))


def _build_oauth_evidence(
    *,
    provider: str,
    high_risk_items: list[str],
    benign_scopes: list[str],
    raw_redirect_uri: str,
    tier: str,
    tier_reason: str,
    redacted_keys_present: list[str],
    has_implicit_token: bool,
) -> str:
    parts: list[str] = [f"provider={provider}"]
    if high_risk_items:
        parts.append(f"scopes={','.join(high_risk_items[:4])}")
    elif benign_scopes:
        parts.append(f"scopes={','.join(benign_scopes[:3])}")
    if has_implicit_token:
        parts.append("response_type=token")
    if raw_redirect_uri:
        safe_redir = mask_oauth_url_for_evidence(raw_redirect_uri)[:110]
        parts.append(f"redirect_uri={safe_redir} [{tier}:{tier_reason}]")
    else:
        parts.append(f"redirect_uri=<none> [{tier}]")
    if redacted_keys_present:
        parts.append(", ".join(f"{k}=[REDACTED]" for k in redacted_keys_present[:4]))
    return " | ".join(parts)[:300]


def _evaluate_single_oauth_url(
    candidate_url: str,
    *,
    exact_trusted_hosts: Optional[set[str]] = None,
    effective_brands: Optional[dict[str, set[str]]] = None,
    revoked_domains: Optional[set[str] | dict[str, dict[str, str]]] = None,
    high_risk_tlds: Optional[set[str] | frozenset[str]] = None,
    detect_idn_fn: Optional[Callable[[list[str]], str]] = None,
    is_soft_reputable_fn: Optional[Callable[[str], bool]] = None,
) -> OAuthAnalysisResult:
    provider = identify_oauth_provider(candidate_url)
    if not provider:
        return OAuthAnalysisResult(is_oauth_flow=False)

    sp = urllib.parse.urlsplit(candidate_url)
    qmap: dict[str, list[str]] = {}
    redacted_keys_present: list[str] = []
    for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True):
        kl = k.strip().lower()
        qmap.setdefault(kl, []).append(v)
        if kl in {"login_hint", "state", "nonce", "code_challenge"} and v and kl not in redacted_keys_present:
            redacted_keys_present.append(kl)

    raw_scopes: list[str] = []
    for sk in ("scope", "user_scope", "scp"):
        raw_scopes.extend(qmap.get(sk, []))
    norm_scopes = normalize_oauth_scopes(raw_scopes)

    high_risk_hits = [s for s in norm_scopes if s in HIGH_RISK_OAUTH_SCOPES]
    if provider == "discord":
        for raw_perm in qmap.get("permissions", []):
            perm_str = raw_perm.strip()
            if perm_str.isdigit():
                try:
                    if (int(perm_str) & DISCORD_PERMISSION_ADMINISTRATOR) != 0:
                        high_risk_hits.append("permissions:administrator")
                        break
                except ValueError:
                    pass

    response_types: set[str] = set()
    for rt in qmap.get("response_type", []):
        for tok in re.split(r"[\s,+]+", urllib.parse.unquote(rt).lower()):
            if tok:
                response_types.add(tok)
    has_implicit_token = "token" in response_types

    raw_redirect_uri = (qmap.get("redirect_uri", [""])[0] or "").strip()
    tier, tier_reason = classify_redirect_uri(
        raw_redirect_uri,
        provider,
        exact_trusted_hosts=exact_trusted_hosts,
        effective_brands=effective_brands,
        revoked_domains=revoked_domains,
        high_risk_tlds=high_risk_tlds,
        detect_idn_fn=detect_idn_fn,
        is_soft_reputable_fn=is_soft_reputable_fn,
    )

    evidence = _build_oauth_evidence(
        provider=provider,
        high_risk_items=high_risk_hits,
        benign_scopes=[s for s in norm_scopes if s in BENIGN_IDENTITY_SCOPES],
        raw_redirect_uri=raw_redirect_uri,
        tier=tier,
        tier_reason=tier_reason,
        redacted_keys_present=redacted_keys_present,
        has_implicit_token=has_implicit_token,
    )

    if high_risk_hits and (tier == "ROGUE" or (has_implicit_token and tier != "REPUTABLE")):
        scope_preview = ", ".join(high_risk_hits[:3])
        finding = Finding(
            id="URL_OAUTH_ILLICIT_CONSENT",
            category="url_spoofing",
            severity="critical",
            score_impact=80,
            title=f"Атака OAuth Illicit Consent Grant ({provider.upper()}: опасные права '{scope_preview}')",
            description=(
                f"Легитимный сервер авторизации {provider.upper()} используется для выманивания опасных прав "
                f"доступа ({scope_preview}) с передачей токена на враждебный или цепочечный адрес ({tier_reason})."
            ),
            evidence=evidence,
        )
        return OAuthAnalysisResult(
            is_oauth_flow=True,
            provider=provider,
            redirect_tier=tier,
            finding=finding,
        )

    if high_risk_hits and tier == "UNVERIFIED":
        scope_preview = ", ".join(high_risk_hits[:3])
        finding = Finding(
            id="URL_OAUTH_HIGH_PRIVILEGE_UNVERIFIED",
            category="url_spoofing",
            severity="high",
            score_impact=55,
            title=f"Запрос привилегированных OAuth-прав ({scope_preview}) неподтверждённым приложением",
            description=(
                f"Приложение запрашивает расширенный доступ к данным аккаунта {provider.upper()} ({scope_preview}) "
                f"с перенаправлением на неподтверждённый внешний адрес ({tier_reason}). Убедитесь, что вы доверяете разработчику."
            ),
            evidence=evidence,
        )
        return OAuthAnalysisResult(
            is_oauth_flow=True,
            provider=provider,
            redirect_tier=tier,
            finding=finding,
        )

    if not high_risk_hits and tier == "ROGUE":
        finding = Finding(
            id="URL_OAUTH_UNTRUSTED_REDIRECT_URI",
            category="url_spoofing",
            severity="medium",
            score_impact=28,
            title=f"Подозрительный адрес возврата (redirect_uri) в OAuth-авторизации {provider.upper()}",
            description=(
                "Запрос базовой OAuth-авторизации перенаправляет пользователя после входа на потенциально опасный "
                f"хостинг, туннель или цепочечный редирект ({tier_reason})."
            ),
            evidence=evidence,
        )
        return OAuthAnalysisResult(
            is_oauth_flow=True,
            provider=provider,
            redirect_tier=tier,
            finding=finding,
        )

    return OAuthAnalysisResult(
        is_oauth_flow=True,
        provider=provider,
        redirect_tier=tier,
        finding=None,
    )


def analyze_oauth_urls(
    target_url: str,
    final_url: str,
    redirect_chain: list[str],
    *,
    exact_trusted_hosts: Optional[set[str]] = None,
    effective_brands: Optional[dict[str, set[str]]] = None,
    revoked_domains: Optional[set[str] | dict[str, dict[str, str]]] = None,
    high_risk_tlds: Optional[set[str] | frozenset[str]] = None,
    detect_idn_fn: Optional[Callable[[list[str]], str]] = None,
    is_soft_reputable_fn: Optional[Callable[[str], bool]] = None,
) -> OAuthAnalysisResult:
    """
    Проверяет все URL в {target_url, final_url, *redirect_chain} (включая распаковку continue=/ru= и SafeLinks)
    на предмет OAuth Consent Phishing и Callback Trampoline.
    """
    candidates = collect_oauth_candidate_urls(target_url, final_url, redirect_chain)
    best: Optional[OAuthAnalysisResult] = None

    for cand in candidates:
        cur = _evaluate_single_oauth_url(
            cand,
            exact_trusted_hosts=exact_trusted_hosts,
            effective_brands=effective_brands,
            revoked_domains=revoked_domains,
            high_risk_tlds=high_risk_tlds,
            detect_idn_fn=detect_idn_fn,
            is_soft_reputable_fn=is_soft_reputable_fn,
        )
        if not cur.is_oauth_flow:
            continue
        if best is None:
            best = cur
        elif cur.finding is not None and (
            best.finding is None or cur.finding.score_impact > best.finding.score_impact
        ):
            best = cur

    return best if best is not None else OAuthAnalysisResult(is_oauth_flow=False)
