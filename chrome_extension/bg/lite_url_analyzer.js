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

  function analyzeUrl(rawUrl, brandsConfig) {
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

    // 7. Brand Typosquatting & Combosquatting (skip trusted & local/private hosts)
    if (!result.isTrustedDomain && !result.isPrivateOrLocal && !isIpv4Literal(host) && !isIpv6Literal(host)) {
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

      // Open-redirect query parameters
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
    MULTI_PART_PUBLIC_SUFFIXES,
    EXCLUDED_UGC_AND_SHORTENERS,
    HIGH_RISK_TLDS,
  };

  root.UrlCheckerLiteUrlAnalyzer = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
