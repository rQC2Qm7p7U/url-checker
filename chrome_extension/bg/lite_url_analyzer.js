/**
 * Offline Lite URL Analyzer (Zero-Network).
 * Ports core URL heuristics from backend/analyzers/url_analyzer.py to MV3 Service Worker.
 */
(function (root) {
  "use strict";

  const MULTI_PART_PUBLIC_SUFFIXES = new Set([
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
    "github.io", "githubusercontent.com", "gitlab.io", "bitbucket.io",
    "vercel.app", "pages.dev", "workers.dev", "netlify.app", "web.app",
    "firebaseapp.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "loca.lt", "localtunnel.me", "serveo.net", "herokuapp.com",
    "onrender.com", "fly.dev", "railway.app", "azurewebsites.net",
    "cloudfront.net", "s3.amazonaws.com", "blogspot.com",
    "wordpress.com", "weebly.com", "wixsite.com",
  ]);

  const EXCLUDED_UGC_AND_SHORTENERS = new Set([
    "github.io", "githubusercontent.com", "gitlab.io", "bitbucket.io",
    "googleapis.com", "storage.googleapis.com", "firebasestorage.googleapis.com",
    "docs.google.com", "sites.google.com", "drive.google.com", "script.google.com",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "loca.lt",
    "localtunnel.me", "serveo.net", "vercel.app", "pages.dev", "workers.dev",
    "netlify.app", "web.app", "firebaseapp.com", "herokuapp.com",
    "onrender.com", "fly.dev", "railway.app", "weebly.com", "wixsite.com",
    "blogspot.com", "wordpress.com",
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "lnkd.in",
  ]);

  const HIGH_RISK_TLDS = new Set([
    ".zip", ".mov", ".top", ".xyz", ".click", ".tk", ".ml", ".ga",
    ".cf", ".gq", ".icu", ".buzz", ".monster", ".rest", ".fit", ".loan",
    ".work", ".support", ".cam", ".cfd", ".sbs", ".quest", ".beauty",
  ]);

  const OPEN_REDIRECT_PARAMS = new Set([
    "redirect", "redirect_uri", "redirect_url", "next", "return",
    "return_to", "returnto", "url", "goto", "target", "dest", "destination",
    "continue", "forward", "redir",
  ]);

  const CHAINED_REDIRECT_PARAM_NAMES = new Set([
    ...OPEN_REDIRECT_PARAMS,
    "returnurl", "out", "q", "to", "u", "ru", "wreply",
  ]);

  const KNOWN_REPUTABLE_OAUTH_APP_DOMAINS = new Set([
    "notion.so", "notion.com", "figma.com", "zoom.us", "zoom.com",
    "calendly.com", "zapier.com", "make.com", "linear.app",
    "atlassian.com", "trello.com", "bitbucket.org", "canva.com",
    "miro.com", "airtable.com", "loom.com", "hubspot.com",
    "salesforce.com", "dropbox.com", "box.com", "docusign.com",
    "grammarly.com", "raycast.com", "openai.com", "chatgpt.com",
    "claude.ai", "anthropic.com", "vercel.com", "netlify.com", "supabase.com",
  ]);

  const BENIGN_IDENTITY_SCOPES = new Set([
    "openid", "email", "profile", "user.read",
    "userinfo.email", "userinfo.profile", "read:user", "user:email", "identify",
  ]);

  const HIGH_RISK_OAUTH_SCOPES = new Set([
    "mail.read", "mail.readbasic", "mail.read.shared",
    "mail.readwrite", "mail.readwrite.shared",
    "mail.send", "mail.send.shared", "mailboxsettings.readwrite",
    "ews.accessasuser.all", "wl.imap",
    "gmail.readonly", "gmail.modify", "gmail.compose", "gmail.send",
    "gmail.settings.basic", "gmail.settings.sharing", "https://mail.google.com/",
    "files.read.all", "files.readwrite", "files.readwrite.all",
    "sites.readwrite.all", "notes.readwrite.all",
    "drive", "drive.readonly", "drive.file",
    "chat.read", "chat.readwrite", "channelmessage.send", "contacts.readwrite",
    "directory.readwrite.all", "rolemanagement.readwrite.directory",
    "application.readwrite.all", "user.readwrite.all", ".default",
    "cloud-platform", "admin.directory.user",
    "repo", "delete_repo", "workflow", "admin:org", "write:packages",
    "admin:public_key", "admin:gpg_key", "gist",
    "admin", "chat:write", "channels:history", "im:history", "files:read",
    "messages.read", "webhook.incoming",
  ]);

  const CRITICAL_MAIL_OR_ADMIN_SCOPES = new Set([
    "mail.read", "mail.read.shared", "mail.readwrite", "mail.readwrite.shared",
    "mail.send", "mail.send.shared", "mailboxsettings.readwrite",
    "ews.accessasuser.all", "wl.imap",
    "gmail.readonly", "gmail.modify", "gmail.compose", "gmail.send",
    "gmail.settings.basic", "gmail.settings.sharing", "https://mail.google.com/",
    "directory.readwrite.all", "rolemanagement.readwrite.directory",
    "application.readwrite.all", "user.readwrite.all", ".default",
    "cloud-platform", "admin.directory.user",
    "delete_repo", "admin:org", "admin:public_key", "admin:gpg_key", "admin",
    "permissions:administrator",
  ]);

  const OAUTH_REDACTED_QUERY_KEYS = new Set([
    "login_hint", "state", "nonce", "code_challenge", "login_hint_token",
    "id_token_hint", "session_state", "code", "access_token",
    "id_token", "refresh_token", "client_secret",
  ]);

  const EXTRA_ROGUE_REDIRECT_HOSTS = new Set([
    "webhook.site", "pipedream.net", "requestbin.com", "beeceptor.com",
    "interact.sh", "oastify.com", "burpcollaborator.net", "canarytokens.com",
    "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com",
    "duckdns.org", "ddns.net", "hopto.org", "no-ip.org", "zapto.org",
    "r2.dev", "ipfs.io", "dweb.link", "cloudflare-ipfs.com", "b-cdn.net",
    "backblazeb2.com", "digitaloceanspaces.com", "blob.core.windows.net",
    "storage.yandexcloud.net", "aka.ms", "clck.ru", "vk.cc",
  ]);

  const SIGNIN_NESTED_URL_HOSTS = new Set([
    "accounts.google.com", "login.microsoftonline.com",
    "login.live.com", "microsoft.com", "www.microsoft.com",
  ]);

  const OAUTH_QUERY_INDICATORS = new Set([
    "client_id", "redirect_uri", "scope", "user_scope", "scp",
    "response_type", "permissions", "appid",
  ]);

  const CONFUSABLE_MAP = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u043a": "k", "\u043c": "m", "\u0442": "t", "\u0432": "b", "\u043d": "h",
    "\u0501": "d", "\u0261": "g", "\u04cf": "l", "\u04c0": "l", "\u0433": "r",
    "\u043f": "n", "\u0454": "e", "\u04bb": "h", "\u051b": "q", "\u051d": "w",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u03b2": "b", "\u03b7": "n", "\u03bc": "m", "\u03c9": "w",
  };

  function makeFinding(id, category, severity, scoreImpact, title, description, evidence) {
    return {
      id,
      category,
      severity,
      score_impact: Math.max(0, Math.min(100, Math.round(scoreImpact))),
      title,
      description,
      evidence: String(evidence || "").slice(0, 200),
    };
  }

  function normalizeUrl(rawUrl) {
    const trimmed = String(rawUrl || "").trim();
    if (!trimmed) return "";
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
      return trimmed;
    }
    return "https://" + trimmed;
  }

  function extractRawAuthority(urlStr) {
    const schemeIdx = urlStr.indexOf("://");
    if (schemeIdx === -1) return "";
    const rest = urlStr.slice(schemeIdx + 3);
    let end = rest.length;
    for (let i = 0; i < rest.length; i++) {
      const ch = rest[i];
      if (ch === "/" || ch === "?" || ch === "#") {
        end = i;
        break;
      }
    }
    return rest.slice(0, end);
  }

  function stripPortFromHost(hostPort) {
    const s = String(hostPort || "").trim();
    if (!s) return "";
    if (s.startsWith("[")) {
      const endBracket = s.indexOf("]");
      return endBracket !== -1 ? s.slice(1, endBracket).toLowerCase() : s.toLowerCase();
    }
    const colonIdx = s.lastIndexOf(":");
    if (colonIdx !== -1 && /^\d+$/.test(s.slice(colonIdx + 1))) {
      return s.slice(0, colonIdx).toLowerCase();
    }
    return s.toLowerCase();
  }

  function isObfuscatedIpHost(rawHost) {
    const h = String(rawHost || "").trim().toLowerCase().replace(/\.$/, "");
    if (!h || h.includes(":")) return false;
    // Pure decimal integer IP (e.g. 2130706433)
    if (/^\d+$/.test(h)) {
      const num = Number(h);
      return Number.isFinite(num) && num >= 0;
    }
    // Single hex integer (e.g. 0x7f000001)
    if (/^0x[0-9a-f]+$/.test(h)) {
      return true;
    }
    const parts = h.split(".");
    if (parts.length < 2 || parts.length > 4) return false;
    let allNumericOrHex = true;
    let hasObfuscation = parts.length < 4; // shorthand IPv4 like 127.1 or 192.168.1
    for (const part of parts) {
      if (/^0x[0-9a-f]+$/.test(part)) {
        hasObfuscation = true;
      } else if (/^0[0-7]+$/.test(part) && part.length > 1) {
        hasObfuscation = true;
      } else if (!/^\d+$/.test(part)) {
        allNumericOrHex = false;
        break;
      }
    }
    return allNumericOrHex && hasObfuscation;
  }

  function isIpv4Literal(host) {
    const parts = String(host || "").split(".");
    if (parts.length !== 4) return false;
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p)) return false;
      const n = Number(p);
      if (n < 0 || n > 255) return false;
    }
    return true;
  }

  function isIpv6Literal(host) {
    const clean = String(host || "").replace(/^\[|\]$/g, "");
    return clean.includes(":") && /^[0-9a-f:.]+$/i.test(clean);
  }

  function isPrivateOrLocalHost(host) {
    const h = String(host || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!h) return false;
    if (
      h === "localhost" ||
      h.endsWith(".localhost") ||
      h.endsWith(".local") ||
      h.endsWith(".internal") ||
      h.endsWith(".lan")
    ) {
      return true;
    }
    if (isIpv4Literal(h)) {
      const [a, b] = h.split(".").map(Number);
      if (a === 127) return true; // 127.0.0.0/8 loopback
      if (a === 10) return true; // 10.0.0.0/8 RFC 1918
      if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
      if (a === 192 && b === 168) return true; // 192.168.0.0/16
      if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
      if (a === 0) return true; // 0.0.0.0/8
      return false;
    }
    if (isIpv6Literal(h)) {
      if (h === "::1" || h === "::" || h === "0:0:0:0:0:0:0:1") return true;
      if (h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
      return false;
    }
    return false;
  }

  // Compact RFC 3492 Punycode decoder
  function decodePunycodeLabel(label) {
    const lower = String(label || "").toLowerCase();
    if (!lower.startsWith("xn--")) return lower;
    const input = lower.slice(4);
    const base = 36;
    const tMin = 1;
    const tMax = 26;
    const skew = 38;
    const damp = 700;
    const initialBias = 72;
    const initialN = 128;

    const output = [];
    let basicEnd = input.lastIndexOf("-");
    if (basicEnd < 0) basicEnd = 0;
    for (let j = 0; j < basicEnd; j++) {
      const cp = input.charCodeAt(j);
      if (cp >= 0x80) return lower;
      output.push(cp);
    }

    let n = initialN;
    let i = 0;
    let bias = initialBias;
    let index = basicEnd > 0 ? basicEnd + 1 : 0;

    function adapt(delta, numPoints, firstTime) {
      let d = firstTime ? Math.floor(delta / damp) : delta >> 1;
      d += Math.floor(d / numPoints);
      let k = 0;
      while (d > ((base - tMin) * tMax) >> 1) {
        d = Math.floor(d / (base - tMin));
        k += base;
      }
      return k + Math.floor(((base - tMin + 1) * d) / (d + skew));
    }

    function decodeDigit(cp) {
      if (cp >= 48 && cp <= 57) return cp - 22; // 0-9 -> 26-35
      if (cp >= 65 && cp <= 90) return cp - 65; // A-Z -> 0-25
      if (cp >= 97 && cp <= 122) return cp - 97; // a-z -> 0-25
      return base;
    }

    while (index < input.length) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (index >= input.length) return lower;
        const digit = decodeDigit(input.charCodeAt(index++));
        if (digit >= base) return lower;
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const outLen = output.length + 1;
      bias = adapt(i - oldi, outLen, oldi === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      if (n > 0x10ffff) return lower;
      output.splice(i++, 0, n);
    }

    try {
      return String.fromCodePoint(...output);
    } catch (_) {
      return lower;
    }
  }

  function decodePunycodeHost(host) {
    return String(host || "")
      .toLowerCase()
      .split(".")
      .map(decodePunycodeLabel)
      .join(".");
  }

  function toConfusableSkeleton(str) {
    let out = "";
    for (const ch of String(str || "").toLowerCase()) {
      out += CONFUSABLE_MAP[ch] || ch;
    }
    return out;
  }

  function hasMixedScriptOrConfusables(decodedLabel) {
    let hasLatin = false;
    let hasCyrillic = false;
    let hasGreek = false;
    let hasConfusable = false;
    for (const ch of String(decodedLabel || "")) {
      const cp = ch.codePointAt(0);
      if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) {
        hasLatin = true;
      } else if ((cp >= 0x0400 && cp <= 0x04ff) || (cp >= 0x0500 && cp <= 0x052f)) {
        hasCyrillic = true;
      } else if (cp >= 0x0370 && cp <= 0x03ff) {
        hasGreek = true;
      }
      if (CONFUSABLE_MAP[ch.toLowerCase()]) {
        hasConfusable = true;
      }
    }
    const mixed = (hasLatin && (hasCyrillic || hasGreek)) || (hasCyrillic && hasGreek);
    return { mixed, hasCyrillic, hasGreek, hasLatin, hasConfusable };
  }

  function getRegistrableDomain(host) {
    const clean = String(host || "").trim().toLowerCase().replace(/\.$/, "");
    if (!clean || isIpv4Literal(clean) || isIpv6Literal(clean)) return clean;
    const labels = clean.split(".").filter(Boolean);
    if (labels.length <= 2) return labels.join(".");
    const lastTwo = labels.slice(-2).join(".");
    if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3) {
      return labels.slice(-3).join(".");
    }
    return lastTwo;
  }

  function isUgcOrShortener(host) {
    const clean = String(host || "").trim().toLowerCase().replace(/\.$/, "");
    if (!clean) return false;
    if (EXCLUDED_UGC_AND_SHORTENERS.has(clean)) return true;
    const parts = clean.split(".");
    for (let i = 1; i < parts.length; i++) {
      const suffix = parts.slice(i).join(".");
      if (EXCLUDED_UGC_AND_SHORTENERS.has(suffix)) return true;
    }
    return false;
  }

  function normalizeLeetspeak(label) {
    return String(label || "")
      .toLowerCase()
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/3/g, "e")
      .replace(/4/g, "a")
      .replace(/5/g, "s")
      .replace(/7/g, "t")
      .replace(/rn/g, "m")
      .replace(/vv/g, "w");
  }

  function damerauLevenshtein(a, b) {
    const lenA = a.length;
    const lenB = b.length;
    if (lenA === 0) return lenB;
    if (lenB === 0) return lenA;
    if (Math.abs(lenA - lenB) > 2) return Math.abs(lenA - lenB);

    const d = Array.from({ length: lenA + 1 }, () => new Array(lenB + 1).fill(0));
    for (let i = 0; i <= lenA; i++) d[i][0] = i;
    for (let j = 0; j <= lenB; j++) d[0][j] = j;

    for (let i = 1; i <= lenA; i++) {
      for (let j = 1; j <= lenB; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        let val = Math.min(
          d[i - 1][j] + 1,
          d[i][j - 1] + 1,
          d[i - 1][j - 1] + cost
        );
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
          val = Math.min(val, d[i - 2][j - 2] + 1);
        }
        d[i][j] = val;
      }
    }
    return d[lenA][lenB];
  }

  function safeDecodeUriOnce(str) {
    try {
      return decodeURIComponent(str);
    } catch (_) {
      return str;
    }
  }

  function hostMatchesDomainRuleList(host, list) {
    const h = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
    if (!h || !Array.isArray(list)) return false;
    for (const raw of list) {
      const d = String(raw || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
      if (!d) continue;
      if (h === d || h.endsWith("." + d)) return true;
    }
    return false;
  }

  function isLoopbackOnlyHost(host) {
    const h = String(host || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!h) return false;
    if (h === "localhost" || h.endsWith(".localhost")) return true;
    if (isIpv4Literal(h)) {
      return Number(h.split(".")[0]) === 127;
    }
    if (isIpv6Literal(h)) {
      return h === "::1" || h === "0:0:0:0:0:0:0:1";
    }
    return false;
  }

  function isOfficialOauthHost(host) {
    const h = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
    if (!h) return false;
    if (
      h === "login.microsoftonline.com" ||
      h === "login.live.com" ||
      h === "accounts.google.com" ||
      h === "github.com" ||
      h === "www.github.com" ||
      h === "slack.com" ||
      h === "discord.com" ||
      h === "www.discord.com" ||
      h === "discordapp.com" ||
      h === "ptb.discord.com" ||
      h === "canary.discord.com" ||
      h === "appleid.apple.com" ||
      h === "oauth.yandex.ru" ||
      h === "oauth.yandex.com" ||
      h === "id.vk.com" ||
      h === "oauth.vk.com"
    ) {
      return true;
    }
    return h.endsWith(".slack.com");
  }

  function identifyOauthProviderFromParsed(parsed) {
    if (!parsed || (parsed.protocol !== "https:" && parsed.protocol !== "http:")) return "";
    const host = String(parsed.hostname || "").toLowerCase().replace(/\.+$/, "");
    if (!host) return "";
    let normPath = safeDecodeUriOnce(parsed.pathname || "/").replace(/\/+/g, "/").toLowerCase();
    if (normPath.length > 1) normPath = normPath.replace(/\/+$/, "");

    let provider = "";
    if (
      host === "login.microsoftonline.com" &&
      (normPath.endsWith("/oauth2/v2.0/authorize") || normPath.endsWith("/oauth2/authorize"))
    ) {
      provider = "microsoft";
    } else if (host === "login.live.com" && normPath === "/oauth20_authorize.srf") {
      provider = "microsoft";
    } else if (
      host === "accounts.google.com" &&
      (normPath === "/o/oauth2/v2/auth" ||
        normPath === "/o/oauth2/auth" ||
        normPath === "/signin/oauth" ||
        normPath.startsWith("/signin/oauth/") ||
        normPath.startsWith("/o/oauth2/auth/") ||
        normPath.startsWith("/o/oauth2/v2/auth/"))
    ) {
      provider = "google";
    } else if ((host === "github.com" || host === "www.github.com") && normPath === "/login/oauth/authorize") {
      provider = "github";
    } else if (
      (host === "slack.com" || host.endsWith(".slack.com")) &&
      (normPath === "/oauth/v2/authorize" || normPath === "/oauth/authorize")
    ) {
      provider = "slack";
    } else if (
      (host === "discord.com" ||
        host === "www.discord.com" ||
        host === "discordapp.com" ||
        host === "ptb.discord.com" ||
        host === "canary.discord.com") &&
      (normPath === "/oauth2/authorize" || normPath === "/api/oauth2/authorize")
    ) {
      provider = "discord";
    } else if (host === "appleid.apple.com" && normPath === "/auth/authorize") {
      provider = "apple";
    } else if ((host === "oauth.yandex.ru" || host === "oauth.yandex.com") && normPath === "/authorize") {
      provider = "yandex";
    } else if ((host === "id.vk.com" || host === "oauth.vk.com") && normPath === "/authorize") {
      provider = "vk";
    }

    if (!provider) return "";
    let hasOauthParam = false;
    for (const k of parsed.searchParams.keys()) {
      if (OAUTH_QUERY_INDICATORS.has(k.trim().toLowerCase())) {
        hasOauthParam = true;
        break;
      }
    }
    return hasOauthParam ? provider : "";
  }

  function unwrapWrapperOnce(urlStr) {
    let sp;
    try {
      sp = new URL(urlStr);
    } catch (_) {
      return null;
    }
    const h = (sp.hostname || "").toLowerCase().replace(/\.+$/, "");
    const p = sp.pathname || "/";
    let rawTarget = null;
    if ((h === "www.google.com" || h === "google.com") && p === "/url") {
      rawTarget = sp.searchParams.get("q") || sp.searchParams.get("url");
    } else if ((h === "youtube.com" || h === "www.youtube.com" || h === "m.youtube.com") && p === "/redirect") {
      rawTarget = sp.searchParams.get("q") || sp.searchParams.get("url");
    } else if (h === "safelinks.protection.outlook.com" || h.endsWith(".safelinks.protection.outlook.com")) {
      rawTarget = sp.searchParams.get("url");
    } else if ((h === "vk.com" || h === "m.vk.com" || h === "away.vk.com" || h === "vk.ru") && p === "/away.php") {
      rawTarget = sp.searchParams.get("to");
    } else if ((h === "l.facebook.com" || h === "lm.facebook.com") && p === "/l.php") {
      rawTarget = sp.searchParams.get("u");
    } else if (h === "l.instagram.com" && (p === "/" || p === "")) {
      rawTarget = sp.searchParams.get("u");
    }
    if (!rawTarget) return null;
    let val = String(rawTarget).trim();
    if (/^https?%3a/i.test(val)) val = safeDecodeUriOnce(val).trim();
    return /^https?:\/\//i.test(val) ? val : null;
  }

  function collectOauthCandidateUrls(initialUrl) {
    const queue = [];
    const seen = new Set();
    function push(u) {
      const s = String(u || "").trim();
      if (s && seen.size < 16 && !seen.has(s)) {
        seen.add(s);
        queue.push(s);
      }
    }
    push(initialUrl);
    for (let idx = 0; idx < queue.length; idx++) {
      const cur = queue[idx];
      const unwrapped = unwrapWrapperOnce(cur);
      if (unwrapped) push(unwrapped);

      let sp;
      try {
        sp = new URL(cur);
      } catch (_) {
        continue;
      }
      const h = (sp.hostname || "").toLowerCase().replace(/\.+$/, "");
      if (SIGNIN_NESTED_URL_HOSTS.has(h)) {
        for (const [k, rawVal] of sp.searchParams.entries()) {
          const kl = k.trim().toLowerCase();
          if (kl !== "continue" && kl !== "ru" && kl !== "return_to" && kl !== "wctx") continue;
          let val = String(rawVal || "").trim();
          if (!val) continue;
          if (/^(?:https?%3a|%2f)/i.test(val)) {
            val = safeDecodeUriOnce(val).trim();
          }
          if (/^https?:\/\//i.test(val)) {
            push(val);
          } else if (val.startsWith("/")) {
            try {
              push(new URL(val, cur).href);
            } catch (_) {
              // ignore malformed relative path
            }
          }
        }
      }
    }
    return queue;
  }

  function normalizeOauthScopes(rawValues) {
    const out = [];
    const seen = new Set();
    for (const raw of rawValues) {
      if (!raw) continue;
      let decoded = safeDecodeUriOnce(String(raw));
      if (decoded.includes("%")) decoded = safeDecodeUriOnce(decoded);
      for (const part of decoded.split(/[\s,+]+/)) {
        const tok = part.trim().toLowerCase();
        if (!tok) continue;
        let norm;
        if (
          tok === "https://mail.google.com/" ||
          tok === "https://mail.google.com" ||
          tok === "http://mail.google.com/" ||
          tok === "http://mail.google.com"
        ) {
          norm = "https://mail.google.com/";
        } else {
          const stripped = tok.replace(/\/+$/, "");
          const slashIdx = stripped.lastIndexOf("/");
          norm = slashIdx !== -1 ? stripped.slice(slashIdx + 1) : stripped;
        }
        if (norm && !seen.has(norm)) {
          seen.add(norm);
          out.push(norm);
        }
      }
    }
    return out;
  }

  function isRogueHostingOrTunnelHost(host) {
    const clean = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
    if (!clean) return false;
    if (isUgcOrShortener(clean)) return true;
    if (EXTRA_ROGUE_REDIRECT_HOSTS.has(clean)) return true;
    const labels = clean.split(".");
    for (let i = 0; i < labels.length; i++) {
      if (labels[i].startsWith("ngrok")) return true;
      if (i > 0) {
        const suffix = labels.slice(i).join(".");
        if (EXTRA_ROGUE_REDIRECT_HOSTS.has(suffix)) return true;
      }
    }
    return false;
  }

  function hasHomographPunycodeHost(host) {
    const clean = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
    const labels = clean.split(".").filter(Boolean);
    if (!labels.some((l) => l.startsWith("xn--"))) return false;
    const decodedLabels = labels.map(decodePunycodeLabel);
    const tld = labels[labels.length - 1] || "";
    const asciiTld = /^[a-z]+$/.test(tld);
    for (const dl of decodedLabels) {
      const info = hasMixedScriptOrConfusables(dl);
      if (info.mixed) return true;
      if (asciiTld && (info.hasCyrillic || info.hasGreek) && info.hasConfusable) {
        if (/^[a-z0-9-]+$/.test(toConfusableSkeleton(dl))) return true;
      }
    }
    return false;
  }

  function detectChainedRedirectInUri(redirParsed, redirHost) {
    const redirReg = getRegistrableDomain(redirHost);
    for (const [k, rawVal] of redirParsed.searchParams.entries()) {
      if (!CHAINED_REDIRECT_PARAM_NAMES.has(k.trim().toLowerCase())) continue;
      let v = String(rawVal || "").trim();
      if (/^(?:https?%3a|%2f%2f)/i.test(v)) v = safeDecodeUriOnce(v).trim();
      const lowV = v.toLowerCase();
      if (lowV.startsWith("javascript:") || lowV.startsWith("data:") || lowV.startsWith("vbscript:")) {
        return `${k}=dangerous_scheme`;
      }
      if (!/^(?:https?:)?\/\//i.test(v)) continue;
      try {
        const nested = new URL(v.startsWith("//") ? "https:" + v : v);
        const nestedHost = (nested.hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
        if (!nestedHost) continue;
        const nestedReg = getRegistrableDomain(nestedHost);
        if (nestedReg !== redirReg || isRogueHostingOrTunnelHost(nestedHost)) {
          return `${k}->${nestedHost}`;
        }
      } catch (_) {
        // ignore unparseable nested url
      }
    }
    return "";
  }

  function classifyOauthRedirectUri(rawRedirectUri, provider, brandsMap, exactTrusted, revokedDomains, userRules) {
    let redir = String(rawRedirectUri || "").trim();
    if (!redir) {
      return { tier: "UNVERIFIED", reason: "missing_redirect_uri", isLoopbackOrOob: false };
    }
    if (!/^(?:https?:|urn:|\/\/)/i.test(redir) && /%3a/i.test(redir)) {
      redir = safeDecodeUriOnce(redir).trim();
    }
    const low = redir.toLowerCase();
    if (low.startsWith("javascript:") || low.startsWith("data:") || low.startsWith("vbscript:")) {
      return { tier: "ROGUE", reason: "dangerous_scheme", isLoopbackOrOob: false };
    }
    if (low.startsWith("urn:ietf:wg:oauth:2.0:oob")) {
      return { tier: "UNVERIFIED", reason: "oob_native_uri", isLoopbackOrOob: true };
    }
    if (/^[a-z][a-z0-9+.-]*:/i.test(redir) && !/^https?:/i.test(redir)) {
      return { tier: "UNVERIFIED", reason: "custom_native_scheme", isLoopbackOrOob: true };
    }

    const rawAuth = extractRawAuthority(redir);
    if (rawAuth.includes("@")) {
      return { tier: "ROGUE", reason: "userinfo_in_redirect_uri", isLoopbackOrOob: false };
    }
    const rawHostOnly = stripPortFromHost(rawAuth);
    if (isObfuscatedIpHost(rawHostOnly)) {
      return { tier: "ROGUE", reason: `obfuscated_ip:${rawHostOnly}`, isLoopbackOrOob: false };
    }

    let sp;
    try {
      sp = new URL(redir);
    } catch (_) {
      return { tier: "UNVERIFIED", reason: "unparseable_redirect_uri", isLoopbackOrOob: false };
    }

    const host = (sp.hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (!host) {
      return { tier: "UNVERIFIED", reason: "empty_redirect_host", isLoopbackOrOob: false };
    }

    if (isLoopbackOnlyHost(host)) {
      return { tier: "UNVERIFIED", reason: `loopback:${host}`, isLoopbackOrOob: true };
    }

    const normPath = (sp.pathname || "/").toLowerCase().replace(/\/+$/, "");
    if (
      (host === "login.microsoftonline.com" || host === "login.live.com") &&
      (normPath === "/common/oauth2/nativeclient" || normPath === "/oauth20_desktop.srf")
    ) {
      return { tier: "UNVERIFIED", reason: "nativeclient_oob", isLoopbackOrOob: true };
    }

    // 1. Chained Open Redirect check inside redirect_uri (before any trust list!)
    const chainedHit = detectChainedRedirectInUri(sp, host);
    if (chainedHit) {
      return { tier: "ROGUE", reason: `chained_open_redirect(${chainedHit})`, isLoopbackOrOob: false };
    }

    // 2. Tier A (ROGUE)
    if (hostMatchesDomainRuleList(host, userRules && userRules.blocklist_domains)) {
      return { tier: "ROGUE", reason: `user_blocklist:${host}`, isLoopbackOrOob: false };
    }
    if (sp.protocol === "http:") {
      return { tier: "ROGUE", reason: `insecure_external_http:${host}`, isLoopbackOrOob: false };
    }
    if (isIpv4Literal(host) || isIpv6Literal(host)) {
      return { tier: "ROGUE", reason: `raw_ip:${host}`, isLoopbackOrOob: false };
    }
    if (isRogueHostingOrTunnelHost(host)) {
      return { tier: "ROGUE", reason: `ugc_or_tunnel:${host}`, isLoopbackOrOob: false };
    }
    if (hasHomographPunycodeHost(host)) {
      return { tier: "ROGUE", reason: `punycode_homograph:${host}`, isLoopbackOrOob: false };
    }
    const lastDot = host.lastIndexOf(".");
    if (lastDot !== -1 && HIGH_RISK_TLDS.has(host.slice(lastDot))) {
      return { tier: "ROGUE", reason: `high_risk_tld:${host}`, isLoopbackOrOob: false };
    }

    // 3. Tier C (REPUTABLE)
    const reg = getRegistrableDomain(host);
    if (revokedDomains && (revokedDomains[host] || revokedDomains[reg])) {
      return { tier: "UNVERIFIED", reason: `revoked_institution:${host}`, isLoopbackOrOob: false };
    }
    if (hostMatchesDomainRuleList(host, userRules && userRules.allowlist_domains)) {
      return { tier: "REPUTABLE", reason: `user_allowlist:${host}`, isLoopbackOrOob: false };
    }
    if (exactTrusted.has(host) || (reg && exactTrusted.has(reg))) {
      return { tier: "REPUTABLE", reason: `exact_trusted:${host}`, isLoopbackOrOob: false };
    }
    const providerDomains = Array.isArray(brandsMap[provider]) ? brandsMap[provider] : [];
    if (hostMatchesDomainRuleList(host, providerDomains)) {
      return { tier: "REPUTABLE", reason: `same_provider_brand:${host}`, isLoopbackOrOob: false };
    }
    for (const saasDom of KNOWN_REPUTABLE_OAUTH_APP_DOMAINS) {
      if (host === saasDom || host.endsWith("." + saasDom)) {
        return { tier: "REPUTABLE", reason: `known_oauth_integrator:${host}`, isLoopbackOrOob: false };
      }
    }

    return { tier: "UNVERIFIED", reason: `unverified_https:${host}`, isLoopbackOrOob: false };
  }

  function maskOauthUrlForEvidence(rawUrl) {
    const s = String(rawUrl || "").trim();
    if (!s) return "";
    let sp;
    try {
      sp = new URL(s);
    } catch (_) {
      return s.slice(0, 120);
    }
    sp.username = "";
    sp.password = "";
    for (const k of Array.from(sp.searchParams.keys())) {
      if (OAUTH_REDACTED_QUERY_KEYS.has(k.trim().toLowerCase())) {
        sp.searchParams.set(k, "[REDACTED]");
      }
    }
    return sp.href;
  }

  function evaluateSingleOauthCandidate(candidateUrl, brandsMap, exactTrusted, revokedDomains, userRules) {
    let sp;
    try {
      sp = new URL(candidateUrl);
    } catch (_) {
      return null;
    }
    const provider = identifyOauthProviderFromParsed(sp);
    if (!provider) return null;

    const redactedKeys = [];
    const rawScopes = [];
    const responseTypes = new Set();
    let rawRedirectUri = "";
    let hasPromptConsent = false;

    for (const [k, v] of sp.searchParams.entries()) {
      const kl = k.trim().toLowerCase();
      if ((kl === "login_hint" || kl === "state" || kl === "nonce" || kl === "code_challenge") && v && !redactedKeys.includes(kl)) {
        redactedKeys.push(kl);
      }
      if (kl === "scope" || kl === "user_scope" || kl === "scp") {
        rawScopes.push(v);
      } else if (kl === "redirect_uri" && !rawRedirectUri) {
        rawRedirectUri = v;
      } else if (kl === "response_type") {
        for (const rt of safeDecodeUriOnce(v).toLowerCase().split(/[\s,+]+/)) {
          if (rt) responseTypes.add(rt);
        }
      } else if (kl === "prompt" && /\bconsent\b/i.test(v)) {
        hasPromptConsent = true;
      } else if (kl === "approval_prompt" && /\bforce\b/i.test(v)) {
        hasPromptConsent = true;
      }
    }

    const normScopes = normalizeOauthScopes(rawScopes);
    const highRiskHits = normScopes.filter((s) => HIGH_RISK_OAUTH_SCOPES.has(s));

    if (provider === "discord") {
      const permVal = (sp.searchParams.get("permissions") || "").trim();
      if (/^\d+$/.test(permVal)) {
        try {
          if ((BigInt(permVal) & 8n) !== 0n) {
            highRiskHits.push("permissions:administrator");
          }
        } catch (_) {
          // ignore malformed integer
        }
      }
    }

    const hasImplicitToken = responseTypes.has("token");
    const { tier, reason, isLoopbackOrOob } = classifyOauthRedirectUri(
      rawRedirectUri,
      provider,
      brandsMap,
      exactTrusted,
      revokedDomains,
      userRules
    );

    const evParts = [`provider=${provider}`];
    if (highRiskHits.length > 0) {
      evParts.push(`scopes=${highRiskHits.slice(0, 3).join(",")}`);
    } else {
      const benign = normScopes.filter((s) => BENIGN_IDENTITY_SCOPES.has(s));
      if (benign.length > 0) evParts.push(`scopes=${benign.slice(0, 3).join(",")}`);
    }
    if (hasImplicitToken) evParts.push("response_type=token");
    if (rawRedirectUri) {
      evParts.push(`redirect_uri=${maskOauthUrlForEvidence(rawRedirectUri).slice(0, 80)} [${tier}]`);
    } else {
      evParts.push(`redirect_uri=<none> [${tier}]`);
    }
    if (redactedKeys.length > 0) {
      evParts.push(redactedKeys.slice(0, 3).map((k) => `${k}=[REDACTED]`).join(", "));
    }
    const evidence = evParts.join(" | ").slice(0, 200);

    if (highRiskHits.length > 0 && (tier === "ROGUE" || (hasImplicitToken && tier !== "REPUTABLE"))) {
      const scopePreview = highRiskHits.slice(0, 3).join(", ");
      return {
        isOauthFlow: true,
        provider,
        tier,
        finding: makeFinding(
          "URL_OAUTH_ILLICIT_CONSENT",
          "url_spoofing",
          "critical",
          80,
          `Атака OAuth Illicit Consent Grant (${provider.toUpperCase()}: ${scopePreview})`,
          `Легитимный сервер авторизации ${provider.toUpperCase()} используется для выманивания опасных прав (${scopePreview}) с возвратом токена на враждебный или цепочечный адрес (${reason}).`,
          evidence
        ),
      };
    }

    if (highRiskHits.length > 0 && tier === "UNVERIFIED") {
      const scopePreview = highRiskHits.slice(0, 3).join(", ");
      const hasCriticalScope = highRiskHits.some((s) => CRITICAL_MAIL_OR_ADMIN_SCOPES.has(s));
      const escalateToSoftWarn = hasCriticalScope || isLoopbackOrOob || hasPromptConsent;
      return {
        isOauthFlow: true,
        provider,
        tier,
        finding: makeFinding(
          "URL_OAUTH_HIGH_PRIVILEGE_UNVERIFIED",
          "url_spoofing",
          escalateToSoftWarn ? "high" : "medium",
          escalateToSoftWarn ? 55 : 38,
          `Запрос расширенных OAuth-прав (${scopePreview}) неподтверждённым приложением`,
          `Приложение запрашивает доступ к чувствительным данным ${provider.toUpperCase()} (${scopePreview}) с перенаправлением на неподтверждённый адрес (${reason}).`,
          evidence
        ),
      };
    }

    if (highRiskHits.length === 0 && tier === "ROGUE") {
      return {
        isOauthFlow: true,
        provider,
        tier,
        finding: makeFinding(
          "URL_OAUTH_UNTRUSTED_REDIRECT_URI",
          "url_spoofing",
          "medium",
          28,
          `Подозрительный адрес возврата (redirect_uri) в OAuth-авторизации ${provider.toUpperCase()}`,
          `Базовый вход через ${provider.toUpperCase()} перенаправляет пользователя на ненадёжный хостинг, туннель или цепочечный редирект (${reason}).`,
          evidence
        ),
      };
    }

    return {
      isOauthFlow: true,
      provider,
      tier,
      finding: null,
    };
  }

  function analyzeOauthFlow(normalizedUrl, brandsMap, exactTrusted, revokedDomains, userRules) {
    const candidates = collectOauthCandidateUrls(normalizedUrl);
    let best = null;
    for (const cand of candidates) {
      const cur = evaluateSingleOauthCandidate(cand, brandsMap, exactTrusted, revokedDomains, userRules);
      if (!cur) continue;
      if (!best) {
        best = cur;
      } else if (cur.finding && (!best.finding || cur.finding.score_impact > best.finding.score_impact)) {
        best = cur;
      }
    }
    return best || { isOauthFlow: false, provider: "", tier: "", finding: null };
  }

  function analyzeUrl(rawUrl, brandsConfig, userRules = null) {
    const findings = [];
    const normalized = normalizeUrl(rawUrl);
    const brandsMap = (brandsConfig && brandsConfig.brands) || {};
    const exactTrusted = new Set((brandsConfig && brandsConfig.exact_trusted_hosts) || []);
    const revokedDomains = (brandsConfig && brandsConfig.revoked_domains) || {};

    const result = {
      normalizedUrl: normalized,
      host: "",
      registrableDomain: "",
      isTrustedDomain: false,
      isIntrinsicIdpHost: false,
      isPrivateOrLocal: false,
      isUgcOrShortener: false,
      matchedBrand: null,
      findings,
    };

    if (!normalized) return result;

    // 1. Dangerous schemes
    const lowerUrl = normalized.toLowerCase();
    if (
      lowerUrl.startsWith("javascript:") ||
      lowerUrl.startsWith("data:") ||
      lowerUrl.startsWith("vbscript:")
    ) {
      findings.push(
        makeFinding(
          "URL_DANGEROUS_SCHEME",
          "url_spoofing",
          "critical",
          90,
          "Опасная схема URL",
          "URL использует исполняемую или встроенную схему (javascript:/data:/vbscript:), часто применяемую в XSS и фишинге.",
          normalized.slice(0, 120)
        )
      );
      return result;
    }

    // 2. Raw authority inspection BEFORE new URL() normalization
    const rawAuthority = extractRawAuthority(normalized);
    let rawHostPort = rawAuthority;
    const atIdx = rawAuthority.lastIndexOf("@");
    if (atIdx !== -1) {
      const userinfo = rawAuthority.slice(0, atIdx);
      rawHostPort = rawAuthority.slice(atIdx + 1);
      findings.push(
        makeFinding(
          "URL_USERINFO_SPOOF",
          "url_spoofing",
          "high",
          55,
          "Маскировка домена через userinfo@",
          "URL содержит блок userinfo@ перед реальным хостом — классический приём подмены видимого домена.",
          `${userinfo}@${rawHostPort}`
        )
      );
    }

    const rawHost = stripPortFromHost(rawHostPort);
    const obfuscatedIp = isObfuscatedIpHost(rawHost);
    if (obfuscatedIp) {
      findings.push(
        makeFinding(
          "URL_OBFUSCATED_IP_HOST",
          "url_spoofing",
          "high",
          50,
          "Обфусцированный IP-адрес в URL",
          "Хост задан в обфусцированном формате IP (hex, octal, decimal или сокращённый IPv4) для обхода фильтров.",
          rawHost
        )
      );
    }

    // 3. Standard URL parsing
    let parsed;
    try {
      parsed = new URL(normalized);
    } catch (_) {
      return result;
    }

    const host = String(parsed.hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    result.host = host;
    const regDomain = getRegistrableDomain(host);
    result.registrableDomain = regDomain;
    result.isUgcOrShortener = isUgcOrShortener(host);
    result.isPrivateOrLocal = isPrivateOrLocalHost(host);

    // 4. Raw public IP literal (skip private/local hosts and already-flagged obfuscated IP)
    if (!obfuscatedIp && !result.isPrivateOrLocal && (isIpv4Literal(host) || isIpv6Literal(host))) {
      findings.push(
        makeFinding(
          "URL_RAW_IP_HOST",
          "url_spoofing",
          "medium",
          30,
          "Прямой переход по публичному IP-адресу",
          "Ресурс открывается напрямую по публичному IP без доменного имени.",
          host
        )
      );
    }

    // 5. Revoked financial institutions & trusted hosts
    const isRevoked = Boolean(revokedDomains[host] || revokedDomains[regDomain]);
    if (isRevoked) {
      findings.push(
        makeFinding(
          "URL_REVOKED_FINANCIAL_INSTITUTION",
          "url_spoofing",
          "high",
          45,
          "Домен отозванного/закрытого финансового учреждения",
          "Домен относится к учреждению с отозванной лицензией или закрытому банку и более не считается доверенным.",
          regDomain || host
        )
      );
    }

    // Build set of all official brand domains
    const allBrandDomains = new Set();
    for (const domains of Object.values(brandsMap)) {
      if (Array.isArray(domains)) {
        for (const d of domains) allBrandDomains.add(String(d).toLowerCase());
      }
    }

    if (!isRevoked && !result.isUgcOrShortener) {
      if (
        exactTrusted.has(host) ||
        exactTrusted.has(regDomain) ||
        allBrandDomains.has(host) ||
        allBrandDomains.has(regDomain)
      ) {
        result.isTrustedDomain = true;
      }
    }

    // 5.5. OAuth Consent Phishing & Callback Trampoline (MUST run OUTSIDE !result.isTrustedDomain!)
    const oauthRes = analyzeOauthFlow(normalized, brandsMap, exactTrusted, revokedDomains, userRules);
    if (oauthRes.isOauthFlow && isOfficialOauthHost(host) && !isRevoked && !result.isUgcOrShortener) {
      result.isIntrinsicIdpHost = true;
    }
    if (oauthRes.finding) {
      result.isTrustedDomain = false;
      findings.push(oauthRes.finding);
    } else if (oauthRes.isOauthFlow && result.isIntrinsicIdpHost) {
      result.isTrustedDomain = true;
    }

    // 6. Punycode & IDN Homograph check
    const labels = host.split(".").filter(Boolean);
    const hasPunycode = labels.some((l) => l.startsWith("xn--"));
    let decodedHost = host;
    if (hasPunycode) {
      decodedHost = decodePunycodeHost(host);
      const decodedLabels = decodedHost.split(".");
      const skeletonHost = toConfusableSkeleton(decodedHost);
      let homographDetected = false;
      let homographDetail = decodedHost;

      for (const dl of decodedLabels) {
        const info = hasMixedScriptOrConfusables(dl);
        if (info.mixed) {
          homographDetected = true;
          break;
        }
        // All-Cyrillic / all-Greek label on ASCII TLD whose skeleton is pure ASCII Latin
        const tld = labels[labels.length - 1] || "";
        const asciiTld = /^[a-z]+$/.test(tld);
        if (asciiTld && (info.hasCyrillic || info.hasGreek) && info.hasConfusable) {
          const skel = toConfusableSkeleton(dl);
          if (/^[a-z0-9-]+$/.test(skel)) {
            homographDetected = true;
            homographDetail = `${decodedHost} (скелет: ${skeletonHost})`;
            break;
          }
        }
      }

      if (homographDetected) {
        findings.push(
          makeFinding(
            "URL_PUNYCODE_HOMOGRAPH",
            "url_spoofing",
            "high",
            50,
            "IDN / Punycode гомоглиф-атака",
            "Домен использует Punycode с визуально похожими символами другого алфавита для имитации легитимного сайта.",
            `${host} -> ${homographDetail}`
          )
        );
      }
    }

    // 7. Brand Typosquatting & Combosquatting (skip trusted, intrinsic IdP & local/private hosts)
    if (
      !result.isTrustedDomain &&
      !result.isIntrinsicIdpHost &&
      !result.isPrivateOrLocal &&
      !isIpv4Literal(host) &&
      !isIpv6Literal(host)
    ) {
      const regParts = regDomain.split(".");
      const sld = regParts[0] || "";
      const decodedSld = decodePunycodeLabel(sld);
      const skeletonSld = toConfusableSkeleton(decodedSld);
      const leetSld = normalizeLeetspeak(skeletonSld);
      const sldTokens = skeletonSld.split("-").filter((t) => t.length >= 4);
      const leetTokens = sldTokens.map(normalizeLeetspeak);
      const fullHostSkeleton = toConfusableSkeleton(decodedHost);
      const fullHostLeet = normalizeLeetspeak(fullHostSkeleton);
      const hostTokens = fullHostSkeleton.split(/[.-]+/).filter(Boolean);

      let typoMatch = null;
      let comboMatch = null;

      for (const [brand, officialList] of Object.entries(brandsMap)) {
        const b = String(brand).toLowerCase();
        if (b.length < 3) continue;
        const officialSet = new Set((officialList || []).map((d) => String(d).toLowerCase()));
        if (officialSet.has(regDomain) || officialSet.has(host)) continue;

        // Check combosquatting first (exact brand in foreign host/subdomain)
        const exactTokenHit = hostTokens.includes(b);
        const substringHit =
          b.length >= 5 &&
          (fullHostSkeleton.includes(b) || (fullHostLeet.includes(b) && fullHostLeet !== fullHostSkeleton));
        if (exactTokenHit || substringHit) {
          // If it matched only via leetspeak (e.g. paypa1-verify), treat as typosquatting!
          if (!fullHostSkeleton.includes(b) && fullHostLeet.includes(b)) {
            if (!typoMatch || b.length > typoMatch.brand.length) {
              typoMatch = { brand: b, evidence: `${host} (~ ${b})` };
            }
          } else if (!comboMatch || b.length > comboMatch.brand.length) {
            comboMatch = { brand: b, evidence: `${host} содержит бренд ${b}` };
          }
          continue;
        }

        // Check typosquatting via Damerau-Levenshtein on SLD and SLD tokens
        if (b.length >= 5) {
          const maxDist = b.length >= 8 ? 2 : 1;
          const candidates = [skeletonSld, leetSld, ...sldTokens, ...leetTokens];
          for (const cand of candidates) {
            if (!cand || cand === b) continue;
            if (Math.abs(cand.length - b.length) > maxDist) continue;
            const dist = damerauLevenshtein(cand, b);
            if (dist >= 1 && dist <= maxDist) {
              if (!typoMatch || dist < typoMatch.dist || b.length > typoMatch.brand.length) {
                typoMatch = { brand: b, dist, evidence: `${cand} ≈ ${b} (dist=${dist})` };
              }
              break;
            }
          }
        }
      }

      if (typoMatch) {
        result.matchedBrand = typoMatch.brand;
        findings.push(
          makeFinding(
            "URL_BRAND_TYPOSQUATTING",
            "url_spoofing",
            "high",
            45,
            `Тайпосквоттинг бренда ${typoMatch.brand}`,
            `Домен визуально имитирует защищённый бренд «${typoMatch.brand}» с заменой или перестановкой символов.`,
            typoMatch.evidence
          )
        );
      } else if (comboMatch) {
        result.matchedBrand = comboMatch.brand;
        findings.push(
          makeFinding(
            "URL_BRAND_COMBOSQUATTING",
            "url_spoofing",
            "medium",
            30,
            `Упоминание бренда ${comboMatch.brand} на стороннем домене`,
            `Домен или поддомен содержит название бренда «${comboMatch.brand}», но не принадлежит его официальной инфраструктуре.`,
            comboMatch.evidence
          )
        );
      }
    }

    // 8. Suspicious TLD, deep subdomains, open-redirect params (skip trusted & local)
    if (!result.isTrustedDomain && !result.isPrivateOrLocal) {
      const lastDot = host.lastIndexOf(".");
      if (lastDot !== -1) {
        const tld = host.slice(lastDot);
        if (HIGH_RISK_TLDS.has(tld)) {
          findings.push(
            makeFinding(
              "URL_HIGH_RISK_TLD",
              "url_spoofing",
              "low",
              15,
              `Доменная зона повышенного риска (${tld})`,
              `Зона ${tld} статистически часто используется для массовой регистрации фишинговых доменов.`,
              host
            )
          );
        }
      }

      const regLabelsCount = regDomain ? regDomain.split(".").length : 0;
      const subDepth = Math.max(0, labels.length - regLabelsCount);
      if (subDepth >= 4) {
        findings.push(
          makeFinding(
            "URL_DEEP_SUBDOMAIN",
            "url_spoofing",
            "low",
            15,
            "Аномально глубокая вложенность поддоменов",
            `Домен содержит ${subDepth} уровней поддоменов — частый приём скрытия реального домена в адресной строке.`,
            host
          )
        );
      }

      // Open-redirect query parameters (suppressed on recognized OAuth /authorize flows)
      if (!oauthRes.isOauthFlow) {
        for (const [paramKey, paramVal] of parsed.searchParams.entries()) {
          if (!OPEN_REDIRECT_PARAMS.has(paramKey.toLowerCase())) continue;
          const val = String(paramVal || "").trim();
          if (/^(https?:)?\/\//i.test(val)) {
            try {
              const target = new URL(val.startsWith("//") ? "https:" + val : val);
              const targetReg = getRegistrableDomain(target.hostname);
              if (targetReg && targetReg !== regDomain) {
                findings.push(
                  makeFinding(
                    "URL_OPEN_REDIRECT_PARAM",
                    "url_spoofing",
                    "low",
                    15,
                    "Параметр внешнего перенаправления в URL",
                    `Параметр «${paramKey}» указывает на сторонний домен (${targetReg}).`,
                    `${paramKey}=${val.slice(0, 120)}`
                  )
                );
                break;
              }
            } catch (_) {
              // ignore unparseable redirect value
            }
          }
        }
      }
    }

    return result;
  }

  const api = {
    normalizeUrl,
    extractRawAuthority,
    isObfuscatedIpHost,
    isPrivateOrLocalHost,
    decodePunycodeLabel,
    decodePunycodeHost,
    toConfusableSkeleton,
    getRegistrableDomain,
    isUgcOrShortener,
    damerauLevenshtein,
    analyzeUrl,
    KNOWN_REPUTABLE_OAUTH_APP_DOMAINS,
    MULTI_PART_PUBLIC_SUFFIXES,
    EXCLUDED_UGC_AND_SHORTENERS,
    HIGH_RISK_TLDS,
  };

  root.UrlCheckerLiteUrlAnalyzer = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
