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

  function buildFeedCards({
    feeds = {},
    apiKeysStatus = {},
    enableReputation = true,
    formatRelativeTime = (ts) => (ts ? String(ts) : "не обновлялась")
  } = {}) {
    const f = feeds && typeof feeds === "object" ? feeds : {};
    const keys = apiKeysStatus && typeof apiKeysStatus === "object" ? apiKeysStatus : {};
    const lastErrors = f.last_errors && typeof f.last_errors === "object" ? f.last_errors : {};
    const hasUrlhausKey = Boolean(keys.urlhaus_auth_key?.configured);

    const trancoCount = Number(f.tranco_count || 0);
    const trancoTrusted = Number(f.tranco_trusted_count || 0);
    const trancoSubText =
      trancoTrusted > 0 && trancoCount > trancoTrusted
        ? `Топ-${Math.round(trancoTrusted / 1000)}k доверие · Обновлено: ${formatRelativeTime(f.tranco_updated_at || 0)}`
        : `Обновлено: ${formatRelativeTime(f.tranco_updated_at || 0)}`;

    const cards = [
      {
        key: "tranco",
        title: "Известные сайты (Tranco Top-100k)",
        valueText: trancoCount.toLocaleString("ru-RU"),
        subText: trancoSubText,
        kind: "local",
        state: "local",
        error: lastErrors.tranco || null
      },
      {
        key: "openphish",
        title: "Фишинг (OpenPhish)",
        valueText: Number(f.openphish_count || 0).toLocaleString("ru-RU"),
        subText: `Обновлено: ${formatRelativeTime(f.openphish_updated_at || 0)}`,
        kind: "local",
        state: "local",
        error: lastErrors.openphish || null
      },
      {
        key: "urlhaus",
        title: "Малварь (URLhaus)",
        valueText: Number(f.urlhaus_count || 0).toLocaleString("ru-RU"),
        subText: `Обновлено: ${
          f.urlhaus_updated_at
            ? formatRelativeTime(f.urlhaus_updated_at)
            : hasUrlhausKey
              ? "ожидает обновления"
              : "требует Auth-Key"
        }`,
        kind: "local",
        state: "local",
        error: lastErrors.urlhaus || null
      },
      {
        key: "metamask",
        title: "Web3-дрейнеры (MetaMask)",
        valueText: Number(f.metamask_count || 0).toLocaleString("ru-RU"),
        subText: `Обновлено: ${formatRelativeTime(f.metamask_updated_at || 0)}`,
        kind: "local",
        state: "local",
        error: lastErrors.metamask || null
      }
    ];

    const onlineSources = [
      {
        keyId: "urlscan_api_key",
        key: "urlscan",
        title: "Онлайн-база (URLScan.io)",
        defaultActiveSub: "Ключ активен · кэш 6 ч",
        hasQuota: true
      },
      {
        keyId: "virustotal_api_key",
        key: "virustotal",
        title: "Антивирусы (VirusTotal)",
        defaultActiveSub: "Ключ активен · кэш 6 ч",
        hasQuota: true
      },
      {
        keyId: "google_safe_browsing_key",
        key: "gsb",
        title: "Безопасный просмотр (Google)",
        defaultActiveSub: "Ключ активен · проверка в реальном времени",
        hasQuota: false
      }
    ];

    for (const src of onlineSources) {
      const st = keys[src.keyId];
      if (!st?.configured) continue;

      if (!enableReputation) {
        cards.push({
          key: src.key,
          title: src.title,
          valueText: "Приостановлена",
          subText: "Онлайн-репутация выключена в настройках",
          kind: "online",
          state: "paused",
          error: null
        });
        continue;
      }

      let subText = src.defaultActiveSub;
      const q = src.hasQuota && st.quota && typeof st.quota === "object" ? st.quota : null;
      if (q && q.day_used != null && q.day_limit != null) {
        const cdNote = q.cooldown_remaining_sec > 0 ? ` · пауза ${q.cooldown_remaining_sec}с` : "";
        subText = `Ключ активен · сегодня ${q.day_used}/${q.day_limit} · кэш 6 ч${cdNote}`;
      }

      cards.push({
        key: src.key,
        title: src.title,
        valueText: "Онлайн API",
        subText,
        kind: "online",
        state: "active",
        error: null
      });
    }

    return cards;
  }

  const exported = {
    stableRuleIdForUrl,
    buildDnrUrlFilter,
    isOneTimeOrSensitiveUrl,
    isDomainAllowlisted,
    isValidScanId,
    sanitizeHttpNavUrl,
    buildFeedCards
  };

  globalThis.UrlCheckerUtils = exported;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
})();
