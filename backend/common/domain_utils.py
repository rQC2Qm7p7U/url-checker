from __future__ import annotations

import ipaddress

# Многосоставные суффиксы из Public Suffix List (IANA / ICANN + популярные приватные суффиксы)
MULTI_PART_PUBLIC_SUFFIXES: set[str] = {
    "co.uk", "org.uk", "me.uk", "gov.uk", "ac.uk", "net.uk", "plc.uk", "ltd.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "ind.br",
    "com.ru", "net.ru", "org.ru", "pp.ru", "msk.ru", "spb.ru",
    "com.ua", "in.ua", "org.ua", "net.ua", "gov.ua", "edu.ua", "kiev.ua", "kyiv.ua",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "gov.in",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "idv.tw",
    "co.kr", "ne.kr", "or.kr", "re.kr", "pe.kr", "go.kr", "ac.kr",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
    "co.za", "net.za", "org.za", "web.za", "gov.za", "ac.za",
    "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "bel.tr",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
    "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
    "com.pl", "net.pl", "org.pl", "aid.pl", "agro.pl", "waw.pl",
    "com.cy", "com.al", "com.mk", "co.rs", "org.rs",
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
    "com.my", "net.my", "org.my", "gov.my", "edu.my",
    "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
    "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
    "co.th", "in.th", "or.th", "ac.th", "go.th",
    "co.id", "or.id", "ac.id", "go.id", "web.id",
    "com.co", "net.co", "org.co", "gov.co", "edu.co",
    "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe",
    "com.ve", "net.ve", "org.ve", "gob.ve", "edu.ve",
    "com.ng", "net.ng", "org.ng", "gov.ng", "edu.ng",
    "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg",
    "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
    "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae",
    "eu.org", "us.com", "uk.com", "de.com", "ru.com", "sa.com", "za.com",
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "bitbucket.io",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "loca.lt",
    "localtunnel.me",
    "serveo.net",
    "herokuapp.com",
    "onrender.com",
    "fly.dev",
    "railway.app",
    "azurewebsites.net",
    "cloudfront.net",
    "s3.amazonaws.com",
    "blogspot.com",
    "wordpress.com",
    "weebly.com",
    "wixsite.com",
}

USER_CONTENT_AND_TUNNEL_HOSTS = (
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "bitbucket.io",
    "googleapis.com",
    "storage.googleapis.com",
    "firebasestorage.googleapis.com",
    "docs.google.com",
    "sites.google.com",
    "drive.google.com",
    "script.google.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "loca.lt",
    "localtunnel.me",
    "serveo.net",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "onrender.com",
    "fly.dev",
    "railway.app",
    "weebly.com",
    "wixsite.com",
)

# Бесплатные DDNS, публичные объектные бакеты и IPFS-шлюзы
DDNS_AND_CLOUD_BUCKET_HOSTS = (
    "duckdns.org",
    "ddns.net",
    "hopto.org",
    "no-ip.org",
    "zapto.org",
    "r2.dev",
    "ipfs.io",
    "dweb.link",
    "cloudflare-ipfs.com",
    "b-cdn.net",
    "backblazeb2.com",
    "digitaloceanspaces.com",
    "blob.core.windows.net",
    "storage.yandexcloud.net",
)


def get_public_suffix(hostname: str) -> str:
    host = (hostname or "").lower().strip(".")
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) < 2:
        return host

    if len(parts) >= 3:
        last_three = ".".join(parts[-3:])
        if last_three in MULTI_PART_PUBLIC_SUFFIXES:
            return last_three
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES:
        return last_two
    return parts[-1]


def get_registrable_domain(hostname: str) -> str:
    host = (hostname or "").lower().strip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass

    suffix = get_public_suffix(host)
    if not suffix or host == suffix:
        return host

    suffix_parts = suffix.split(".")
    host_parts = host.split(".")
    if len(host_parts) <= len(suffix_parts):
        return host
    return ".".join(host_parts[-(len(suffix_parts) + 1) :])


def get_sld_label(hostname: str) -> str:
    reg = get_registrable_domain(hostname)
    if not reg:
        return ""
    return reg.split(".")[0]
