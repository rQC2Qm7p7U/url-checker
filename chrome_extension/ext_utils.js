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

  const USER_RULES_SCHEMA_VERSION = 1;
  const USER_RULES_LIMITS = {
    allowlist_domains: 200,
    blocklist_domains: 500,
    custom_brands: 50,
    domains_per_brand: 10,
    max_import_bytes: 256 * 1024
  };

  const BRAND_KEY_RE = /^[a-z0-9]{4,32}$/;
  const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

  const MULTI_PART_PUBLIC_SUFFIXES = new Set([
    "co.uk", "org.uk", "me.uk", "gov.uk", "ac.uk", "net.uk", "plc.uk", "ltd.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.br", "net.br", "org.br",
    "com.ru", "net.ru", "org.ru", "pp.ru", "msk.ru", "spb.ru",
    "com.ua", "in.ua", "org.ua", "net.ua", "gov.ua", "edu.ua",
    "co.in", "net.in", "org.in", "com.cn", "net.cn", "org.cn",
    "com.tw", "co.kr", "co.nz", "co.za", "com.mx", "com.tr", "com.sg",
    "co.il", "com.ar", "com.pl", "com.hk", "com.my", "com.ph", "com.vn",
    "co.th", "co.id", "com.co", "com.pe", "com.ng", "com.eg", "com.sa", "co.ae",
    "eu.org", "us.com", "uk.com", "de.com", "ru.com"
  ]);

  const SHARED_HOSTING_AND_DDNS_HOSTS = new Set([
    "github.io", "githubusercontent.com", "gitlab.io", "bitbucket.io",
    "vercel.app", "pages.dev", "workers.dev", "netlify.app", "web.app",
    "firebaseapp.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "loca.lt", "localtunnel.me", "serveo.net", "herokuapp.com",
    "onrender.com", "fly.dev", "railway.app", "azurewebsites.net",
    "cloudfront.net", "s3.amazonaws.com", "blogspot.com", "wordpress.com",
    "weebly.com", "wixsite.com", "duckdns.org", "ddns.net", "hopto.org",
    "no-ip.org", "zapto.org", "r2.dev", "ipfs.io", "dweb.link"
  ]);

  const PUBLIC_SUFFIX_AND_SHARED_HOSTS = new Set([
    ...MULTI_PART_PUBLIC_SUFFIXES,
    ...SHARED_HOSTING_AND_DDNS_HOSTS
  ]);

  const SHORTENER_AND_UGC_HOSTS = new Set([
    ...SHARED_HOSTING_AND_DDNS_HOSTS,
    "bit.ly", "bitly.com", "t.co", "tinyurl.com", "goo.gl", "ow.ly",
    "is.gd", "v.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at",
    "rb.gy", "clck.ru", "vk.cc", "s.id", "lnkd.in", "tiny.cc", "short.io",
    "bl.ink", "t.ly", "docs.google.com", "sites.google.com", "drive.google.com"
  ]);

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

  function isDomainBlocklisted(hostname, blocklistDomains) {
    return isDomainAllowlisted(hostname, blocklistDomains);
  }

  function normalizeUserRuleDomain(rawValue, { forBrand = false } = {}) {
    if (typeof rawValue !== "string") {
      throw new Error("Домен должен быть строкой.");
    }
    const raw = rawValue.trim();
    if (!raw) {
      throw new Error("Пустой домен.");
    }
    if (/[\x00-\x1f\x7f]/.test(raw)) {
      throw new Error(`Недопустимые управляющие символы в домене: '${raw}'.`);
    }

    let candidate = raw;
    const lowRaw = raw.toLowerCase();
    if (lowRaw.startsWith("http://") || lowRaw.startsWith("https://")) {
      let parsed;
      try {
        parsed = new URL(raw);
      } catch (_e) {
        throw new Error(`Некорректный URL: '${raw}'.`);
      }
      if (parsed.username || parsed.password || parsed.host.includes("@")) {
        throw new Error(`Символ '@' запрещён в правиле: '${raw}'.`);
      }
      candidate = parsed.hostname || "";
      if (/[*?/@\s]/.test(candidate)) {
        throw new Error(`Недопустимые символы в хосте: '${raw}'.`);
      }
    } else {
      if (raw.includes("://") || raw.includes(":")) {
        throw new Error(`Неподдерживаемая схема или порт: '${raw}'.`);
      }
      if (/[*?/@#\\\s]/.test(raw)) {
        throw new Error(`Запрещённые символы (*, /, ?, @) в домене: '${raw}'.`);
      }
      // Используем URL для IDNA (punycode) нормализации
      try {
        candidate = new URL(`https://${raw}`).hostname;
      } catch (_e) {
        throw new Error(`Некорректный домен: '${raw}'.`);
      }
    }

    const host = String(candidate || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
    if (!host || host.length > 253 || !host.includes(".")) {
      throw new Error(`Некорректный домен (требуется минимум 2 уровня): '${raw}'.`);
    }
    if (host === "localhost" || host.endsWith(".localhost")) {
      throw new Error(`Локальный хост запрещён в правилах: '${raw}'.`);
    }
    if (IPV4_RE.test(host) || host.includes(":") || host.startsWith("[")) {
      throw new Error(`IP-адреса запрещены в правилах: '${raw}'.`);
    }

    const labels = host.split(".");
    for (const lbl of labels) {
      if (!DOMAIN_LABEL_RE.test(lbl)) {
        throw new Error(`Некорректный синтаксис домена: '${raw}'.`);
      }
    }
    if (/^\d+$/.test(labels[labels.length - 1])) {
      throw new Error(`Числовой TLD запрещён: '${raw}'.`);
    }
    if (PUBLIC_SUFFIX_AND_SHARED_HOSTS.has(host)) {
      throw new Error(`Запрещено добавлять публичный суффикс или общую платформу: '${host}'.`);
    }

    if (forBrand) {
      for (const blocked of SHORTENER_AND_UGC_HOSTS) {
        if (host === blocked || host.endsWith(`.${blocked}`)) {
          throw new Error(`Домен '${host}' относится к UGC/сокращателям и запрещён для бренда.`);
        }
      }
    }

    return host;
  }

  function normalizeUserBrandKey(rawKey) {
    if (typeof rawKey !== "string") {
      throw new Error("Название бренда должно быть строкой.");
    }
    const key = rawKey.trim().toLowerCase();
    if (!BRAND_KEY_RE.test(key)) {
      throw new Error(`Название бренда '${rawKey}' должно содержать 4–32 латинских буквы/цифры.`);
    }
    return key;
  }

  function validateAndNormalizeUserRules(payload, { strict = true } = {}) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      throw new Error("Ожидался JSON-объект с пользовательскими правилами.");
    }
    if ("schema_version" in payload && payload.schema_version !== USER_RULES_SCHEMA_VERSION) {
      throw new Error(`Неподдерживаемая версия схемы правил: ${payload.schema_version}.`);
    }

    const rawAllow = payload.allowlist_domains ?? [];
    const rawBlock = payload.blocklist_domains ?? [];
    const rawBrands = payload.custom_brands ?? {};

    if (!Array.isArray(rawAllow)) throw new Error("Поле 'allowlist_domains' должно быть списком.");
    if (!Array.isArray(rawBlock)) throw new Error("Поле 'blocklist_domains' должно быть списком.");
    if (!rawBrands || typeof rawBrands !== "object" || Array.isArray(rawBrands)) {
      throw new Error("Поле 'custom_brands' должно быть объектом.");
    }

    const skipped_invalid = [];
    const blockSet = new Set();
    for (const item of rawBlock) {
      try {
        blockSet.add(normalizeUserRuleDomain(item, { forBrand: false }));
      } catch (err) {
        if (strict) throw err;
        skipped_invalid.push(`blocklist:${String(item)}`);
      }
    }

    const allowSet = new Set();
    for (const item of rawAllow) {
      try {
        allowSet.add(normalizeUserRuleDomain(item, { forBrand: false }));
      } catch (err) {
        if (strict) throw err;
        skipped_invalid.push(`allowlist:${String(item)}`);
      }
    }

    // Fail-closed: Blocklist > Allowlist
    for (const b of blockSet) {
      allowSet.delete(b);
    }

    if (blockSet.size > USER_RULES_LIMITS.blocklist_domains) {
      throw new Error(`Превышен лимит чёрного списка (${blockSet.size} > ${USER_RULES_LIMITS.blocklist_domains}).`);
    }
    if (allowSet.size > USER_RULES_LIMITS.allowlist_domains) {
      throw new Error(`Превышен лимит списка доверия (${allowSet.size} > ${USER_RULES_LIMITS.allowlist_domains}).`);
    }

    const brandsNorm = {};
    for (const [rawKey, rawDoms] of Object.entries(rawBrands)) {
      let brandKey;
      try {
        brandKey = normalizeUserBrandKey(rawKey);
      } catch (err) {
        if (strict) throw err;
        skipped_invalid.push(`brand:${String(rawKey)}`);
        continue;
      }
      if (!Array.isArray(rawDoms)) {
        if (strict) throw new Error(`Домены бренда '${brandKey}' должны быть списком.`);
        skipped_invalid.push(`brand:${String(rawKey)}`);
        continue;
      }
      const domSet = new Set(brandsNorm[brandKey] || []);
      for (const rawDom of rawDoms) {
        try {
          domSet.add(normalizeUserRuleDomain(rawDom, { forBrand: true }));
        } catch (err) {
          if (strict) throw err;
          skipped_invalid.push(`brand:${brandKey}:${String(rawDom)}`);
        }
      }
      if (domSet.size === 0) {
        if (strict) throw new Error(`У бренда '${brandKey}' должен быть хотя бы один корректный домен.`);
        skipped_invalid.push(`brand:${brandKey}`);
        continue;
      }
      if (domSet.size > USER_RULES_LIMITS.domains_per_brand) {
        throw new Error(
          `Превышен лимит доменов для бренда '${brandKey}' (${domSet.size} > ${USER_RULES_LIMITS.domains_per_brand}).`
        );
      }
      brandsNorm[brandKey] = Array.from(domSet).sort();
    }

    const sortedBrands = {};
    const brandKeys = Object.keys(brandsNorm).sort();
    if (brandKeys.length > USER_RULES_LIMITS.custom_brands) {
      throw new Error(`Превышен лимит брендов (${brandKeys.length} > ${USER_RULES_LIMITS.custom_brands}).`);
    }
    for (const k of brandKeys) {
      sortedBrands[k] = brandsNorm[k];
    }

    return {
      allowlist_domains: Array.from(allowSet).sort(),
      blocklist_domains: Array.from(blockSet).sort(),
      custom_brands: sortedBrands,
      skipped_invalid
    };
  }

  function readEffectiveUserRules(localData = {}) {
    const rawRules = localData && typeof localData.userRules === "object" && localData.userRules !== null
      ? localData.userRules
      : null;
    if (rawRules) {
      const normalized = validateAndNormalizeUserRules(rawRules, { strict: false });
      return {
        schema_version: USER_RULES_SCHEMA_VERSION,
        updated_at: Number(rawRules.updated_at) || 0,
        synced: Boolean(rawRules.synced),
        allowlist_domains: normalized.allowlist_domains,
        blocklist_domains: normalized.blocklist_domains,
        custom_brands: normalized.custom_brands,
        limits: { ...USER_RULES_LIMITS }
      };
    }

    const legacyAllow = Array.isArray(localData?.userAllowlistDomains)
      ? localData.userAllowlistDomains
      : [];
    const normalized = validateAndNormalizeUserRules(
      { allowlist_domains: legacyAllow, blocklist_domains: [], custom_brands: {} },
      { strict: false }
    );
    return {
      schema_version: USER_RULES_SCHEMA_VERSION,
      updated_at: normalized.allowlist_domains.length > 0 ? Math.floor(Date.now() / 1000) : 0,
      synced: false,
      allowlist_domains: normalized.allowlist_domains,
      blocklist_domains: [],
      custom_brands: {},
      limits: { ...USER_RULES_LIMITS }
    };
  }

  function mergeOrReplaceUserRules(currentRules, incomingPayload, mode = "merge") {
    const cleanMode = String(mode || "merge").trim().toLowerCase();
    if (cleanMode !== "merge" && cleanMode !== "replace") {
      throw new Error(`Неподдерживаемый режим импорта: '${mode}'.`);
    }
    const serializedLen = new TextEncoder().encode(JSON.stringify(incomingPayload || {})).length;
    if (serializedLen > USER_RULES_LIMITS.max_import_bytes) {
      throw new Error(`Размер импорта превышает лимит ${USER_RULES_LIMITS.max_import_bytes / 1024} КБ.`);
    }

    const inc = validateAndNormalizeUserRules(incomingPayload, { strict: false });
    let finalAllow;
    let finalBlock;
    let finalBrands;
    let addedAllow = 0;
    let addedBlock = 0;
    let addedBrands = 0;

    if (cleanMode === "replace") {
      finalAllow = inc.allowlist_domains;
      finalBlock = inc.blocklist_domains;
      finalBrands = inc.custom_brands;
      addedAllow = finalAllow.length;
      addedBlock = finalBlock.length;
      addedBrands = Object.keys(finalBrands).length;
    } else {
      const curAllow = new Set(currentRules.allowlist_domains || []);
      const curBlock = new Set(currentRules.blocklist_domains || []);
      const mergedBlock = new Set([...curBlock, ...inc.blocklist_domains]);
      const mergedAllow = new Set([...curAllow, ...inc.allowlist_domains]);
      for (const b of mergedBlock) mergedAllow.delete(b);

      if (mergedBlock.size > USER_RULES_LIMITS.blocklist_domains) {
        throw new Error(`Превышен лимит чёрного списка (${mergedBlock.size} > ${USER_RULES_LIMITS.blocklist_domains}).`);
      }
      if (mergedAllow.size > USER_RULES_LIMITS.allowlist_domains) {
        throw new Error(`Превышен лимит списка доверия (${mergedAllow.size} > ${USER_RULES_LIMITS.allowlist_domains}).`);
      }

      const mergedBrands = {};
      for (const [k, v] of Object.entries(currentRules.custom_brands || {})) {
        mergedBrands[k] = new Set(v);
      }
      for (const [k, v] of Object.entries(inc.custom_brands || {})) {
        if (!mergedBrands[k]) {
          addedBrands += 1;
          mergedBrands[k] = new Set(v);
        } else {
          for (const d of v) mergedBrands[k].add(d);
        }
        if (mergedBrands[k].size > USER_RULES_LIMITS.domains_per_brand) {
          throw new Error(`Превышен лимит доменов для бренда '${k}'.`);
        }
      }
      const brandKeys = Object.keys(mergedBrands).sort();
      if (brandKeys.length > USER_RULES_LIMITS.custom_brands) {
        throw new Error(`Превышен лимит брендов (${brandKeys.length} > ${USER_RULES_LIMITS.custom_brands}).`);
      }

      for (const d of mergedAllow) if (!curAllow.has(d)) addedAllow += 1;
      for (const d of mergedBlock) if (!curBlock.has(d)) addedBlock += 1;
      finalAllow = Array.from(mergedAllow).sort();
      finalBlock = Array.from(mergedBlock).sort();
      finalBrands = {};
      for (const k of brandKeys) {
        finalBrands[k] = Array.from(mergedBrands[k]).sort();
      }
    }

    return {
      rules: {
        schema_version: USER_RULES_SCHEMA_VERSION,
        updated_at: Math.floor(Date.now() / 1000),
        synced: false,
        allowlist_domains: finalAllow,
        blocklist_domains: finalBlock,
        custom_brands: finalBrands,
        limits: { ...USER_RULES_LIMITS }
      },
      summary: {
        mode: cleanMode,
        added_allowlist: addedAllow,
        added_blocklist: addedBlock,
        added_brands: addedBrands,
        skipped_invalid: inc.skipped_invalid
      }
    };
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
        key: "threatfox",
        title: "Малварь и C2 (ThreatFox)",
        valueText: Number(f.threatfox_count || 0).toLocaleString("ru-RU"),
        subText: `Обновлено: ${
          f.threatfox_updated_at
            ? formatRelativeTime(f.threatfox_updated_at)
            : hasUrlhausKey
              ? "ожидает обновления"
              : "требует Auth-Key"
        }`,
        kind: "local",
        state: "local",
        error: lastErrors.threatfox || null
      },
      {
        key: "scamsniffer",
        title: "Web3-дрейнеры (ScamSniffer)",
        valueText: Number(f.scamsniffer_count || 0).toLocaleString("ru-RU"),
        subText: `Обновлено: ${formatRelativeTime(f.scamsniffer_updated_at || 0)}`,
        kind: "local",
        state: "local",
        error: lastErrors.scamsniffer || null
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
    USER_RULES_LIMITS,
    stableRuleIdForUrl,
    buildDnrUrlFilter,
    isOneTimeOrSensitiveUrl,
    isDomainAllowlisted,
    isDomainBlocklisted,
    normalizeUserRuleDomain,
    normalizeUserBrandKey,
    validateAndNormalizeUserRules,
    readEffectiveUserRules,
    mergeOrReplaceUserRules,
    isValidScanId,
    sanitizeHttpNavUrl,
    buildFeedCards
  };

  globalThis.UrlCheckerUtils = exported;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
})();
