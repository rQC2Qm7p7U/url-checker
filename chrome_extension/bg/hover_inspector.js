/**
 * Offline Tier-1 Hover Link Inspector (Zero-Network, < 2 ms).
 * Unwraps mail/messenger redirectors, performs truncation-safe text-vs-href
 * mismatch detection, checks user rules, DNR feed domains, and shorteners.
 */
(function (root) {
  "use strict";

  const MAIL_MESSENGER_HOST_PATTERNS = [
    "https://mail.google.com/*",
    "https://outlook.live.com/*",
    "https://outlook.office.com/*",
    "https://outlook.office365.com/*",
    "https://mail.yandex.ru/*",
    "https://mail.yandex.com/*",
    "https://e.mail.ru/*",
    "https://octavius.mail.ru/*",
    "https://mail.proton.me/*",
    "https://web.telegram.org/*",
    "https://web.whatsapp.com/*",
    "https://discord.com/*",
    "https://ptb.discord.com/*",
    "https://canary.discord.com/*",
    "https://app.slack.com/*",
    "https://vk.com/*",
    "https://vk.ru/*"
  ];

  const ALL_URLS_HOST_PATTERNS = [
    "http://*/*",
    "https://*/*"
  ];

  const SHORTENER_HOSTS = new Set([
    "bit.ly",
    "bitly.com",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "cutt.ly",
    "is.gd",
    "v.gd",
    "rb.gy",
    "shorturl.at",
    "rebrand.ly",
    "clck.ru",
    "vk.cc",
    "ow.ly",
    "buff.ly",
    "lnkd.in",
    "s.id",
    "tiny.cc",
    "short.io",
    "bl.ink",
    "t.ly"
  ]);

  // Common generic TLDs (supplemented by all 2-letter ASCII ccTLDs and xn-- IDN TLDs)
  const KNOWN_GTLDS = new Set([
    "com", "org", "net", "edu", "gov", "mil", "int",
    "io", "co", "me", "ai", "app", "dev", "page", "web",
    "info", "biz", "name", "pro", "xyz", "top", "online", "site", "tech",
    "store", "shop", "club", "live", "news", "media", "blog", "cloud",
    "link", "click", "work", "support", "help", "center", "digital",
    "finance", "bank", "money", "pay", "cash", "credit", "loan", "fund",
    "crypto", "wallet", "exchange", "trade", "market", "network", "systems",
    "security", "safe", "trust", "verify", "auth", "login", "account",
    "one", "plus", "world", "global", "today", "life", "space", "zone",
    "icu", "buzz", "monster", "rest", "fit", "cam", "cfd", "sbs", "quest",
    "beauty", "vip", "win", "bet", "game", "games", "play", "stream",
    "video", "tv", "fm", "am", "gg", "cc", "ly", "gl", "gy", "at",
    "zip", "mov", "nexus", "dad", "phd", "prof", "esq", "foo",
    "aero", "asia", "cat", "coop", "jobs", "mobi", "museum", "post", "tel", "travel", "xxx"
  ]);

  // Non-TLD document/media/archive suffixes to avoid FPs on bare filenames in link text
  const NON_DOMAIN_FILE_EXTS = new Set([
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods",
    "txt", "rtf", "csv", "tsv", "json", "xml", "yaml", "yml", "toml", "ini", "log",
    "html", "htm", "css", "scss", "less", "js", "mjs", "cjs", "jsx", "ts", "tsx",
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "avif", "heic",
    "mp3", "mp4", "m4a", "wav", "ogg", "flac", "avi", "mkv", "webm",
    "rar", "7z", "tar", "gz", "tgz", "bz2", "xz",
    "exe", "msi", "dmg", "pkg", "apk", "deb", "rpm", "iso", "dll", "bin"
  ]);

  const ZERO_WIDTH_AND_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]/g;
  const BENIGN_JS_HREF_RE = /^javascript:\s*(?:void\s*\(\s*0\s*\)|void\s+0|;)?\s*;?\s*$/i;
  const NON_WEB_IGNORED_SCHEME_RE = /^(?:mailto|tel|sms|about|chrome|chrome-extension|moz-extension|edge|blob|file):/i;

  function cleanZeroWidthText(raw) {
    return String(raw || "").replace(ZERO_WIDTH_AND_BIDI_RE, "").trim();
  }

  function isShortenerHost(hostname) {
    const h = String(hostname || "").trim().toLowerCase().replace(/\.+$/, "");
    if (!h) return false;
    if (SHORTENER_HOSTS.has(h)) return true;
    for (const s of SHORTENER_HOSTS) {
      if (h.endsWith("." + s)) return true;
    }
    return false;
  }

  function extractRedirectTargetOnce(urlStr) {
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (_e) {
      return null;
    }
    const host = (parsed.hostname || "").toLowerCase().replace(/\.+$/, "");
    const path = parsed.pathname || "/";
    let rawTarget = null;

    // 1. Google / Gmail / YouTube
    if ((host === "www.google.com" || host === "google.com") && path === "/url") {
      rawTarget = parsed.searchParams.get("q") || parsed.searchParams.get("url");
    } else if (
      (host === "youtube.com" || host === "www.youtube.com" || host === "m.youtube.com") &&
      path === "/redirect"
    ) {
      rawTarget = parsed.searchParams.get("q") || parsed.searchParams.get("url");
    }
    // 2. Microsoft Outlook SafeLinks (*.safelinks.protection.outlook.com)
    else if (
      host === "safelinks.protection.outlook.com" ||
      host.endsWith(".safelinks.protection.outlook.com")
    ) {
      rawTarget = parsed.searchParams.get("url");
    }
    // 3. VK / Mail.ru away.php
    else if (
      (host === "vk.com" || host === "m.vk.com" || host === "away.vk.com" || host === "vk.ru") &&
      path === "/away.php"
    ) {
      rawTarget = parsed.searchParams.get("to");
    }
    // 4. Meta (Facebook / Instagram)
    else if ((host === "l.facebook.com" || host === "lm.facebook.com") && path === "/l.php") {
      rawTarget = parsed.searchParams.get("u");
    } else if (host === "l.instagram.com" && (path === "/" || path === "")) {
      rawTarget = parsed.searchParams.get("u");
    }

    if (!rawTarget) return null;
    const candidate = String(rawTarget).trim();
    if (!/^https?:\/\//i.test(candidate)) return null;
    try {
      const targetParsed = new URL(candidate);
      if (targetParsed.protocol !== "http:" && targetParsed.protocol !== "https:") {
        return null;
      }
      return {
        wrapperHost: host,
        targetUrl: targetParsed.href
      };
    } catch (_e) {
      return null;
    }
  }

  /**
   * Offline unwrapping of known mail & messenger redirect wrappers (up to maxDepth hops).
   */
  function unwrapKnownRedirector(rawUrl, maxDepth = 3) {
    const initial = String(rawUrl || "").trim();
    const hops = initial ? [initial] : [];
    const wrapperHosts = [];
    if (!initial) {
      return { originalUrl: "", unwrappedUrl: "", wasUnwrapped: false, hops, wrapperHosts };
    }

    let current = initial;
    const limit = Math.max(1, Math.min(5, Number(maxDepth) || 3));
    for (let i = 0; i < limit; i++) {
      const step = extractRedirectTargetOnce(current);
      if (!step || !step.targetUrl || step.targetUrl === current) {
        break;
      }
      wrapperHosts.push(step.wrapperHost);
      current = step.targetUrl;
      hops.push(current);
    }

    return {
      originalUrl: initial,
      unwrappedUrl: current,
      wasUnwrapped: wrapperHosts.length > 0,
      hops,
      wrapperHosts
    };
  }

  function stripSchemeAndWww(urlLike) {
    return String(urlLike || "")
      .trim()
      .replace(/^https?:\/\//i, "")
      .replace(/^www\./i, "");
  }

  function isValidRecognizedTld(tldLabel) {
    const tld = String(tldLabel || "").toLowerCase();
    if (!tld || NON_DOMAIN_FILE_EXTS.has(tld)) return false;
    if (/^[a-z]{2}$/.test(tld)) return true; // All ISO-3166 ccTLDs (.ru, .uk, .de, .me, .io, .co, etc.)
    if (KNOWN_GTLDS.has(tld)) return true;
    if (/^xn--[a-z0-9-]{2,59}$/.test(tld)) return true; // IDN TLD (.рф = xn--p1ai, etc.)
    return false;
  }

  function buildEffectiveBrandsConfig(baseConfig, customBrands) {
    const base = baseConfig || { brands: {}, exact_trusted_hosts: [], revoked_domains: {} };
    if (!customBrands || typeof customBrands !== "object" || Object.keys(customBrands).length === 0) {
      return base;
    }
    const mergedBrands = { ...(base.brands || {}) };
    for (const [brandKey, doms] of Object.entries(customBrands)) {
      if (!Array.isArray(doms) || doms.length === 0) continue;
      const existing = Array.isArray(mergedBrands[brandKey]) ? mergedBrands[brandKey] : [];
      mergedBrands[brandKey] = Array.from(new Set([...existing, ...doms]));
    }
    return {
      ...base,
      brands: mergedBrands
    };
  }

  function hostBelongsToDomainSet(host, regDomain, domainList) {
    if (!Array.isArray(domainList)) return false;
    for (const raw of domainList) {
      const d = String(raw || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
      if (!d) continue;
      if (host === d || regDomain === d || host.endsWith("." + d)) {
        return true;
      }
    }
    return false;
  }

  function isKnownOfficialBrandDomain(host, regDomain, brandsMap) {
    if (!brandsMap || typeof brandsMap !== "object") return false;
    for (const domainList of Object.values(brandsMap)) {
      if (hostBelongsToDomainSet(host, regDomain, domainList)) {
        return true;
      }
    }
    return false;
  }

  function areSameOfficialBrand(hostA, regA, hostB, regB, brandsMap) {
    if (!brandsMap || typeof brandsMap !== "object") return false;
    for (const domainList of Object.values(brandsMap)) {
      if (
        hostBelongsToDomainSet(hostA, regA, domainList) &&
        hostBelongsToDomainSet(hostB, regB, domainList)
      ) {
        return true;
      }
    }
    return false;
  }

  function stripSurroundingPunctuation(text) {
    return String(text || "")
      .trim()
      .replace(/^[<«"'(]+/, "")
      .replace(/[>»"')]+$/, "")
      .trim();
  }

  function parseCandidateVisibleDomain(rawVisible, targetParsed, getRegistrableDomain) {
    const cleaned = stripSurroundingPunctuation(rawVisible);
    if (!cleaned || cleaned.length > 2048) return null;
    // Any whitespace means natural language phrase ("Перейти на сайт example.com"), not an explicit URL label
    if (/\s/.test(cleaned)) return null;

    const hasExplicitScheme = /^https?:\/\//i.test(cleaned);
    // Bare email address without http(s):// (e.g. support@company.com) is not a web URL
    if (!hasExplicitScheme && cleaned.includes("@")) return null;

    // Strip trailing UI ellipsis for candidate host extraction AFTER truncation-prefix check ran
    const withoutEllipsis = cleaned.replace(/(?:\.\.\.|…)+$/g, "").replace(/\/+$/, "");
    if (!withoutEllipsis) return null;

    // Avoid false positives when bare filename matches the end of target URL's path (e.g. "README.md")
    if (!hasExplicitScheme && !withoutEllipsis.includes("/") && targetParsed) {
      try {
        const decodedPath = decodeURIComponent(targetParsed.pathname || "").toLowerCase();
        if (decodedPath.endsWith("/" + withoutEllipsis.toLowerCase())) {
          return null;
        }
      } catch (_e) {
        // Ignore malformed percent-encoding
      }
    }

    const urlToParse = hasExplicitScheme ? withoutEllipsis : "https://" + withoutEllipsis;
    // Reject bare strings with underscores/invalid host syntax before URL()
    if (!hasExplicitScheme) {
      const hostSlice = withoutEllipsis.split(/[/?#]/)[0] || "";
      if (!hostSlice.includes(".") || hostSlice.includes("_") || hostSlice.includes(":")) {
        return null;
      }
    }

    let parsed;
    try {
      parsed = new URL(urlToParse);
    } catch (_e) {
      return null;
    }

    const host = (parsed.hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (!host || !host.includes(".")) return null;

    // Check IPv4 literal in explicit http(s):// link text
    const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) &&
      host.split(".").every((p) => Number(p) >= 0 && Number(p) <= 255);
    if (isIpv4) {
      if (!hasExplicitScheme) return null; // Bare numbers like "3.7.0.1" in version strings
      return { host, regDomain: host };
    }

    const labels = host.split(".").filter(Boolean);
    if (labels.length < 2) return null;
    for (const lbl of labels) {
      if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(lbl)) {
        return null;
      }
    }

    const tld = labels[labels.length - 1];
    if (!isValidRecognizedTld(tld)) return null;

    const regDomain = getRegistrableDomain(host);
    if (!regDomain) return null;

    return { host, regDomain };
  }

  /**
   * Truncation-safe detection of anchor text vs target href spoofing (HOVER_TEXT_HREF_MISMATCH).
   */
  function detectTextHrefMismatch(visibleText, targetHref, effectiveBrandsConfig, urlAnalyzer) {
    const analyzer = urlAnalyzer || root.UrlCheckerLiteUrlAnalyzer;
    if (!analyzer || typeof analyzer.getRegistrableDomain !== "function") {
      return null;
    }

    const cleanedText = stripSurroundingPunctuation(cleanZeroWidthText(visibleText));
    if (!cleanedText) return null;

    let targetParsed;
    try {
      targetParsed = new URL(targetHref);
    } catch (_e) {
      return null;
    }
    if (targetParsed.protocol !== "http:" && targetParsed.protocol !== "https:") {
      return null;
    }

    const hrefHost = (targetParsed.hostname || "").toLowerCase().replace(/\.+$/, "");
    const hrefRegDomain = analyzer.getRegistrableDomain(hrefHost);
    if (!hrefHost || !hrefRegDomain) return null;

    const brandsMap = (effectiveBrandsConfig && effectiveBrandsConfig.brands) || {};

    // Truncation-safe UI ellipsis check ("..." or "…", trailing or middle)
    const ellipsisMatch = cleanedText.match(/(\.\.\.|…)/);
    if (ellipsisMatch && typeof ellipsisMatch.index === "number") {
      const rawPrefix = cleanedText.slice(0, ellipsisMatch.index);
      const normPrefix = stripSchemeAndWww(rawPrefix).toLowerCase();
      const normTarget = stripSchemeAndWww(targetParsed.href).toLowerCase();

      if (normPrefix.length >= 4 && normTarget.startsWith(normPrefix)) {
        // Guard against subdomain combosquatting trick: "https://paypal.com..." -> "https://paypal.com.evil.xyz"
        const prefixTruncatedInHost = !normPrefix.includes("/");
        const nextCharInTarget = normTarget.charAt(normPrefix.length);
        let isSubdomainAppendTrick = false;
        if (prefixTruncatedInHost && nextCharInTarget === ".") {
          const prefixHost = normPrefix.split(/[/?#]/)[0];
          const prefixReg = analyzer.getRegistrableDomain(prefixHost);
          if (
            prefixReg &&
            prefixReg !== hrefRegDomain &&
            isKnownOfficialBrandDomain(prefixHost, prefixReg, brandsMap)
          ) {
            isSubdomainAppendTrick = true;
          }
        }
        if (!isSubdomainAppendTrick) {
          return null;
        }
      }
    }

    const textDomainInfo = parseCandidateVisibleDomain(
      cleanedText,
      targetParsed,
      analyzer.getRegistrableDomain
    );
    if (!textDomainInfo) return null;

    if (textDomainInfo.regDomain === hrefRegDomain) {
      return null;
    }

    if (
      areSameOfficialBrand(
        textDomainInfo.host,
        textDomainInfo.regDomain,
        hrefHost,
        hrefRegDomain,
        brandsMap
      )
    ) {
      return null;
    }

    return {
      textHost: textDomainInfo.host,
      textDomain: textDomainInfo.regDomain,
      hrefHost,
      hrefDomain: hrefRegDomain
    };
  }

  function hostMatchesFeedSet(host, feedDomains) {
    if (!host || !(feedDomains instanceof Set) || feedDomains.size === 0) {
      return null;
    }
    const clean = String(host).toLowerCase().replace(/\.+$/, "");
    if (feedDomains.has(clean)) return clean;
    const parts = clean.split(".");
    for (let i = 1; i < parts.length - 1; i++) {
      const candidate = parts.slice(i).join(".");
      if (feedDomains.has(candidate)) return candidate;
    }
    return null;
  }

  function hostMatchesList(host, list) {
    if (!host || !Array.isArray(list) || list.length === 0) return false;
    const clean = String(host).toLowerCase().replace(/\.+$/, "");
    for (const item of list) {
      const dom = String(item || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
      if (!dom) continue;
      if (clean === dom || clean.endsWith("." + dom)) return true;
    }
    return false;
  }

  /**
   * Full Tier-1 offline inspection for a hovered or focused link (< 2 ms, zero network).
   */
  function inspectHoveredLink({
    href,
    visibleText = "",
    pageHost = "",
    userRules = null,
    feedDomains = null,
    brandsConfig = null,
    urlAnalyzer = null,
    utils = null
  } = {}) {
    const rawHref = String(href || "").trim();
    const emptyResult = {
      shouldShowTooltip: false,
      verdict: "SAFE",
      risk_score: 0,
      original_url: rawHref,
      target_url: rawHref,
      host: "",
      registrable_domain: "",
      was_unwrapped: false,
      wrapper_hosts: [],
      is_shortener: false,
      can_unshorten: false,
      is_one_time: false,
      has_mismatch: false,
      mismatch: null,
      summary: "",
      findings: []
    };

    if (!rawHref || rawHref.startsWith("#")) {
      return emptyResult;
    }
    if (NON_WEB_IGNORED_SCHEME_RE.test(rawHref) || BENIGN_JS_HREF_RE.test(rawHref)) {
      return emptyResult;
    }

    const analyzer =
      urlAnalyzer ||
      root.UrlCheckerLiteUrlAnalyzer ||
      (typeof require === "function" ? require("./lite_url_analyzer.js") : null);
    const baseBrands =
      brandsConfig ||
      root.UrlCheckerLiteBrands ||
      (typeof require === "function" ? require("./lite_brands.js") : null);
    const extUtils =
      utils ||
      root.UrlCheckerUtils ||
      (typeof require === "function" ? require("../ext_utils.js") : null);

    if (!analyzer) {
      return emptyResult;
    }

    const unwrapInfo = unwrapKnownRedirector(rawHref, 3);
    const targetUrl = unwrapInfo.unwrappedUrl || rawHref;
    const effectiveBrands = buildEffectiveBrandsConfig(baseBrands, userRules?.custom_brands);

    const urlRes = analyzer.analyzeUrl(targetUrl, effectiveBrands, userRules);
    const host = (urlRes.host || "").toLowerCase().replace(/\.+$/, "");
    const regDomain = urlRes.registrableDomain || "";
    const shortener = isShortenerHost(host);
    const isOneTime = Boolean(
      extUtils?.isOneTimeOrSensitiveUrl &&
        (extUtils.isOneTimeOrSensitiveUrl(targetUrl) || extUtils.isOneTimeOrSensitiveUrl(rawHref))
    );

    const findings = [];
    const hasDangerousScheme = urlRes.findings.some((f) => f.id === "URL_DANGEROUS_SCHEME");
    const hasOauthIllicitConsent = urlRes.findings.some((f) => f.id === "URL_OAUTH_ILLICIT_CONSENT");
    const isBlocklisted = Boolean(host && hostMatchesList(host, userRules?.blocklist_domains));
    const isAllowlisted = Boolean(
      !isBlocklisted &&
        !hasDangerousScheme &&
        !hasOauthIllicitConsent &&
        host &&
        hostMatchesList(host, userRules?.allowlist_domains)
    );

    // 1. User Blocklist (highest priority, fail-closed)
    if (isBlocklisted) {
      findings.push({
        id: "USER_BLOCKLIST_MATCH",
        category: "url_spoofing",
        severity: "critical",
        score_impact: 100,
        title: "Домен в вашем чёрном списке (Blocklist)",
        description: `Хост «${host}» заблокирован пользовательским правилом.`,
        evidence: host
      });
    }

    // 2. Truncation-safe Visible Text vs Href Mismatch
    const mismatch = !hasDangerousScheme
      ? detectTextHrefMismatch(visibleText, targetUrl, effectiveBrands, analyzer)
      : null;
    if (mismatch) {
      findings.push({
        id: "HOVER_TEXT_HREF_MISMATCH",
        category: "url_spoofing",
        severity: "critical",
        score_impact: 85,
        title: "Подмена видимого адреса ссылки",
        description: `Текст ссылки выглядит как «${mismatch.textDomain}», но ведёт на «${mismatch.hrefDomain}».`,
        evidence: `${mismatch.textDomain} -> ${mismatch.hrefDomain}`
      });
    }

    // 3. Preemptive Threat Feed Set (from DNR dynamic rules 500000..599999)
    if (!isAllowlisted && !isBlocklisted) {
      const matchedFeedDom = hostMatchesFeedSet(host, feedDomains);
      if (matchedFeedDom) {
        findings.push({
          id: "THREAT_FEED_MATCH",
          category: "reputation",
          severity: "critical",
          score_impact: 95,
          title: "Известный фишинговый или вредоносный домен",
          description: `Домен «${matchedFeedDom}» числится в локальной базе угроз (OpenPhish / URLhaus / MetaMask).`,
          evidence: matchedFeedDom
        });
      }
    }

    // 4. Lite URL Analyzer heuristics (unless domain is user-allowlisted)
    if (!isAllowlisted && !isBlocklisted) {
      for (const f of urlRes.findings) {
        findings.push(f);
      }
    } else if (hasDangerousScheme) {
      for (const f of urlRes.findings) {
        findings.push(f);
      }
    }

    // Compute bounded risk score (same low-severity cap as Lite Engine)
    let rawScore = 0;
    let hasNonLow = false;
    for (const f of findings) {
      rawScore += Number(f.score_impact || 0);
      if (f.severity !== "low") {
        hasNonLow = true;
      }
    }
    if (!hasNonLow && rawScore > 35) {
      rawScore = 35;
    }
    const riskScore = Math.max(0, Math.min(100, Math.round(rawScore)));

    let verdict = "SAFE";
    if (riskScore >= 80) {
      verdict = "CRITICAL";
    } else if (riskScore >= 55) {
      verdict = "DANGEROUS";
    } else if (riskScore >= 25) {
      verdict = "SUSPICIOUS";
    } else if (shortener && !isAllowlisted) {
      verdict = "UNVERIFIED";
    } else {
      verdict = "SAFE";
    }

    const isRiskyVerdict =
      verdict === "SUSPICIOUS" || verdict === "DANGEROUS" || verdict === "CRITICAL";
    const shouldShowTooltip = Boolean(
      isRiskyVerdict || Boolean(mismatch) || (shortener && !isAllowlisted)
    );

    const sortedFindings = findings
      .slice()
      .sort((a, b) => (b.score_impact || 0) - (a.score_impact || 0))
      .slice(0, 5);

    let summary = "";
    if (mismatch) {
      summary = `Маскировка ссылки: текст указывает на ${mismatch.textDomain}, но реальный переход — на ${mismatch.hrefDomain}.`;
    } else if (sortedFindings.length > 0) {
      summary = sortedFindings[0].title;
    } else if (shortener) {
      summary = `Сокращённая ссылка (${host}) скрывает конечный адрес назначения.`;
    }

    return {
      shouldShowTooltip,
      verdict,
      risk_score: riskScore,
      original_url: rawHref,
      target_url: urlRes.normalizedUrl || targetUrl,
      host,
      registrable_domain: regDomain,
      page_host: String(pageHost || "").toLowerCase(),
      was_unwrapped: unwrapInfo.wasUnwrapped,
      wrapper_hosts: unwrapInfo.wrapperHosts,
      is_shortener: shortener,
      can_unshorten: Boolean(shortener && !isAllowlisted),
      is_one_time: isOneTime,
      has_mismatch: Boolean(mismatch),
      mismatch,
      summary,
      findings: sortedFindings
    };
  }

  /**
   * Extracts feed domains from chrome.declarativeNetRequest.getDynamicRules()
   * for rule IDs in [500000, 600000).
   */
  function extractFeedDomainsFromDnrRules(rules) {
    const out = new Set();
    if (!Array.isArray(rules)) return out;
    for (const r of rules) {
      const id = Number(r?.id);
      if (!Number.isFinite(id) || id < 500000 || id >= 600000) continue;
      const reqDomains = r?.condition?.requestDomains;
      if (Array.isArray(reqDomains)) {
        for (const d of reqDomains) {
          const clean = String(d || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
          if (clean) out.add(clean);
        }
      }
    }
    return out;
  }

  const api = {
    MAIL_MESSENGER_HOST_PATTERNS,
    ALL_URLS_HOST_PATTERNS,
    SHORTENER_HOSTS,
    cleanZeroWidthText,
    isShortenerHost,
    unwrapKnownRedirector,
    detectTextHrefMismatch,
    extractFeedDomainsFromDnrRules,
    inspectHoveredLink
  };

  root.UrlCheckerHoverInspector = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
