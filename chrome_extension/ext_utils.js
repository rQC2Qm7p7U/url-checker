(() => {
  const SAFE_SCAN_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

  const SENSITIVE_QUERY_KEYS = new Set([
    "token", "reset", "reset_token", "auth_token", "access_token", "id_token",
    "code", "oobcode", "magic", "verify", "confirm", "unsubscribe",
    "invite", "nonce", "sig", "signature", "session", "ticket", "secret"
  ]);

  const SENSITIVE_PATH_MARKERS = [
    "/reset-password", "/password-reset", "/verify-email", "/confirm-email",
    "/unsubscribe", "/magic-link", "/magic_link", "/activate/", "/oauth/callback"
  ];

  function stableRuleIdForUrl(urlStr) {
    let hash = 2166136261;
    const s = String(urlStr || "");
    for (let i = 0; i < s.length; i++) {
      hash ^= s.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    // Диапазон 1000..499999 (не пересекается с превентивными DNR-правилами 500000+)
    return 1000 + (Math.abs(hash) % 499000);
  }

  function buildDnrUrlFilter(targetUrl) {
    const parsed = new URL(targetUrl);
    const cleanHost = parsed.hostname.replace(/[*^|]/g, "").toLowerCase();
    const cleanPath = (parsed.pathname || "/").replace(/[*^|]/g, "");
    return {
      cleanHost,
      safeUrlFilter: `||${cleanHost}${cleanPath}^`
    };
  }

  function isOneTimeOrSensitiveUrl(urlStr) {
    try {
      const parsed = new URL(urlStr);
      const pathLow = (parsed.pathname || "").toLowerCase();
      if (SENSITIVE_PATH_MARKERS.some((m) => pathLow.includes(m))) {
        return true;
      }
      for (const key of parsed.searchParams.keys()) {
        if (SENSITIVE_QUERY_KEYS.has(key.trim().toLowerCase())) {
          return true;
        }
      }
      return false;
    } catch (_e) {
      return false;
    }
  }

  function isDomainAllowlisted(hostname, allowlistDomains) {
    const h = String(hostname || "").trim().toLowerCase().replace(/\.+$/, "");
    if (!h || !Array.isArray(allowlistDomains)) return false;
    for (const raw of allowlistDomains) {
      const dom = String(raw || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
      if (!dom) continue;
      if (h === dom || h.endsWith(`.${dom}`)) {
        return true;
      }
    }
    return false;
  }

  function isValidScanId(scanId) {
    return typeof scanId === "string" && SAFE_SCAN_ID_RE.test(scanId);
  }

  function sanitizeHttpNavUrl(rawUrl) {
    try {
      const parsed = new URL(String(rawUrl || ""));
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed.href;
      }
    } catch (_e) {
      // Invalid URL
    }
    return "";
  }

  const exported = {
    stableRuleIdForUrl,
    buildDnrUrlFilter,
    isOneTimeOrSensitiveUrl,
    isDomainAllowlisted,
    isValidScanId,
    sanitizeHttpNavUrl
  };

  globalThis.UrlCheckerUtils = exported;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
})();
