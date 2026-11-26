importScripts(
  "ext_utils.js",
  "bg/lite_brands.js",
  "bg/lite_url_analyzer.js",
  "bg/lite_content_analyzer.js",
  "bg/lite_engine.js",
  "bg/hover_inspector.js",
  "bg/native_client.js",
  "bg/dnr_manager.js",
  "bg/runtime_hooks_main.js"
);

const {
  USER_RULES_LIMITS,
  isOneTimeOrSensitiveUrl,
  isDomainAllowlisted,
  isDomainBlocklisted,
  readEffectiveUserRules,
  validateAndNormalizeUserRules,
  mergeOrReplaceUserRules,
  isValidScanId,
  sanitizeHttpNavUrl
} = globalThis.UrlCheckerUtils;

const {
  getRegistrableDomain,
  analyzeUrl: analyzeLiteUrl
} = globalThis.UrlCheckerLiteUrlAnalyzer;

const { installMainWorldRuntimeHooks } = globalThis.UrlCheckerRuntimeHooksMain;

const {
  MAIL_MESSENGER_HOST_PATTERNS,
  ALL_URLS_HOST_PATTERNS,
  extractFeedDomainsFromDnrRules,
  inspectHoveredLink
} = globalThis.UrlCheckerHoverInspector;

const liteEngine = globalThis.UrlCheckerLiteEngine.createLiteEngine({
  brandsConfig: globalThis.UrlCheckerLiteBrands
});

const MENU_SCAN_LINK_ID = "url-checker-scan-link";
const MENU_SCAN_PAGE_ID = "url-checker-scan-page";
const HOVER_GUARD_SCRIPT_ID = "url-checker-hover-guard";
const HOVER_UNSHORTEN_RATE_LIMIT_MS = 500;
const CACHE_TTL_MS = 5 * 60 * 1000;
const CACHE_MAX_ITEMS = 50;
const NATIVE_COOLDOWN_MS = 60 * 1000;
const LITE_HISTORY_MAX_ITEMS = 50;
const LITE_HISTORY_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const RUNTIME_GUARD_REDIRECT_WINDOW_MS = 15 * 1000;

const LITE_DEMO_ITEMS = [
  {
    title: "PayPal тайпосквоттинг",
    description: "Подмена символа в бренде + рисковый TLD (.xyz)",
    url: "https://paypa1-security-verify.xyz/login"
  },
  {
    title: "IDN / Punycode гомоглиф",
    description: "Кириллический двойник домена apple.com в Punycode",
    url: "https://xn--80ak6aa92e.com/"
  },
  {
    title: "Комбосквоттинг банка",
    description: "Упоминание защищённого бренда на стороннем домене",
    url: "https://sber-security.xyz/auth"
  },
  {
    title: "Доверенный сайт (SAFE)",
    description: "Проверка официального домена без ложных срабатываний",
    url: "https://google.com"
  }
];

const storageLocks = new Map();

function withStorageLock(lockKey, fn) {
  const prev = storageLocks.get(lockKey) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  const tracked = next.finally(() => {
    if (storageLocks.get(lockKey) === tracked) {
      storageLocks.delete(lockKey);
    }
  });
  storageLocks.set(lockKey, tracked);
  return next;
}

function isQuotaError(err) {
  const name = String(err?.name || "");
  const msg = String(err?.message || "");
  return /quota/i.test(name) || /quota|QUOTA_BYTES/i.test(msg);
}

async function setProtectionErrorBadge(reason) {
  try {
    await chrome.action.setBadgeText({ text: "!" });
    await chrome.action.setBadgeBackgroundColor({ color: "#dc2626" });
    await chrome.action.setTitle({
      title: `URL Checker — Ошибка защиты: ${String(reason || "Native Host недоступен").slice(0, 120)}`
    });
  } catch (_e) {
    // Ignore badge errors
  }
}

async function clearProtectionErrorBadge() {
  try {
    await chrome.action.setTitle({ title: "URL Checker — Проверить ссылку" });
    const currentText = await chrome.action.getBadgeText({});
    if (currentText === "!") {
      await chrome.action.setBadgeText({ text: "" });
    }
  } catch (_e) {
    // Ignore
  }
}

async function getNativeHostState() {
  try {
    const { nativeHostState } = await chrome.storage.session.get("nativeHostState");
    if (nativeHostState && typeof nativeHostState === "object") {
      return nativeHostState;
    }
  } catch (_e) {
    // Ignore
  }
  return { available: false, unavailableUntil: 0, reason: "" };
}

function isNativeInCooldown(state) {
  return Boolean(
    state &&
      typeof state.unavailableUntil === "number" &&
      Date.now() < state.unavailableUntil
  );
}

async function markNativeAvailable() {
  await clearProtectionErrorBadge();
  try {
    await chrome.storage.session.set({
      nativeHostState: { available: true, unavailableUntil: 0, reason: "" }
    });
  } catch (_e) {
    // Ignore
  }
  try {
    const { hasEverConnectedNative = false } = await chrome.storage.local.get("hasEverConnectedNative");
    if (!hasEverConnectedNative) {
      await chrome.storage.local.set({ hasEverConnectedNative: true });
    }
  } catch (_e) {
    // Ignore
  }
}

async function markNativeUnavailable(reason) {
  try {
    await chrome.storage.session.set({
      nativeHostState: {
        available: false,
        unavailableUntil: Date.now() + NATIVE_COOLDOWN_MS,
        reason: String(reason || "Native Host недоступен")
      }
    });
  } catch (_e) {
    // Ignore
  }
}

async function resetNativeCooldown() {
  try {
    await chrome.storage.session.set({
      nativeHostState: { available: false, unavailableUntil: 0, reason: "" }
    });
  } catch (_e) {
    // Ignore
  }
}

function buildLiteHealthPayload(reason = "") {
  return {
    status: "lite",
    engine_mode: "lite",
    native_error: String(reason || ""),
    brands_count: liteEngine.brandsCount,
    capabilities: {
      aiodns: false,
      playwright: false,
      feeds: {}
    }
  };
}

function sanitizeReportForLocalStorage(report) {
  if (!report || typeof report !== "object") return report;
  const findings = Array.isArray(report.findings)
    ? report.findings.slice(0, 20).map((f) => ({
        ...f,
        evidence: String(f?.evidence || "").slice(0, 200)
      }))
    : [];
  return {
    ...report,
    findings
  };
}

async function getLiteScanHistory() {
  const { liteScanHistory = [] } = await chrome.storage.local.get("liteScanHistory");
  if (!Array.isArray(liteScanHistory)) return [];
  const cutoff = Date.now() - LITE_HISTORY_TTL_MS;
  return liteScanHistory.filter((item) => {
    if (!item || typeof item !== "object") return false;
    const ts = Date.parse(item.timestamp || "");
    return Number.isNaN(ts) || ts >= cutoff;
  });
}

async function saveLiteScanReport(report) {
  await withStorageLock("liteScanHistory", async () => {
    const clean = sanitizeReportForLocalStorage(report);
    const existing = await getLiteScanHistory();
    let updated = [clean, ...existing.filter((r) => r.scan_id !== clean.scan_id)].slice(
      0,
      LITE_HISTORY_MAX_ITEMS
    );
    try {
      await chrome.storage.local.set({ liteScanHistory: updated });
    } catch (err) {
      if (isQuotaError(err)) {
        const keepCount = Math.max(1, Math.floor(updated.length / 2));
        updated = updated.slice(0, keepCount);
        try {
          await chrome.storage.local.set({ liteScanHistory: updated });
        } catch (_retryErr) {
          // Give up gracefully without breaking scan flow
        }
      }
    }
  });
}

async function findLiteScanById(scanId) {
  const history = await getLiteScanHistory();
  const inHistory = history.find((item) => item.scan_id === scanId);
  if (inHistory) return inHistory;

  const { tabReports = {} } = await chrome.storage.session.get("tabReports");
  for (const report of Object.values(tabReports)) {
    if (report && report.scan_id === scanId) {
      return report;
    }
  }
  return null;
}

async function clearLiteScanHistory() {
  await withStorageLock("liteScanHistory", async () => {
    await chrome.storage.local.set({ liteScanHistory: [] });
  });
}

async function computeLiteMetrics() {
  const history = await getLiteScanHistory();
  const totalScans = history.length;
  const cachedHits = history.filter((r) => Boolean(r.cached)).length;
  const totalDur = history.reduce((acc, r) => acc + (Number(r.duration_ms) || 0), 0);
  const avgDurationMs = totalScans > 0 ? Math.round(totalDur / totalScans) : 0;
  return {
    total_scans: totalScans,
    cached_hits: cachedHits,
    avg_duration_ms: avgDurationMs,
    engine_mode: "lite",
    brands_count: liteEngine.brandsCount
  };
}

const { sendNativeRequest } = globalThis.UrlCheckerNativeClient.createNativeClient({
  onHealthyResponse: () => {
    void markNativeAvailable();
  }
});

async function handleDnrSyncError(err) {
  const reason = typeof err === "string" ? err : err?.message;
  if (err && err.isNativeUnavailable === true) {
    await markNativeUnavailable(reason);
    const { hasEverConnectedNative = false } = await chrome.storage.local.get("hasEverConnectedNative");
    if (!hasEverConnectedNative) {
      return;
    }
  }
  await setProtectionErrorBadge(reason);
}

const {
  DNR_SYNC_ALARM_NAME,
  syncUserBlocklistDnrRules,
  syncPreemptiveDnrRules: rawSyncPreemptiveDnrRules,
  ensureDnrSyncAlarm,
  registerSyncBlockRule,
  removeSyncBlockRule
} = globalThis.UrlCheckerDnrManager.createDnrManager({
  sendNativeRequest,
  onSyncError: handleDnrSyncError,
  utils: globalThis.UrlCheckerUtils
});

// Лениво мемоизированный Set фидов на один цикл пробуждения SW (источник истины: getDynamicRules 500000..599999)
let memoizedDnrFeedDomains = null;

function invalidateDnrFeedDomainsCache() {
  memoizedDnrFeedDomains = null;
}

async function syncPreemptiveDnrRules() {
  invalidateDnrFeedDomainsCache();
  await rawSyncPreemptiveDnrRules();
  invalidateDnrFeedDomainsCache();
}

async function getMemoizedDnrFeedDomains() {
  if (memoizedDnrFeedDomains instanceof Set) {
    return memoizedDnrFeedDomains;
  }
  if (!chrome.declarativeNetRequest?.getDynamicRules) {
    memoizedDnrFeedDomains = new Set();
    return memoizedDnrFeedDomains;
  }
  try {
    const rules = await chrome.declarativeNetRequest.getDynamicRules();
    memoizedDnrFeedDomains = extractFeedDomainsFromDnrRules(rules);
  } catch (_err) {
    memoizedDnrFeedDomains = new Set();
  }
  return memoizedDnrFeedDomains;
}

async function syncHoverGuardScripts() {
  if (!chrome.scripting?.registerContentScripts || !chrome.scripting?.unregisterContentScripts) {
    return { registered: false, matches: [] };
  }
  return withStorageLock("syncHoverGuardScripts", async () => {
    try {
      const {
        hoverGuardEnabled = false,
        hoverGuardScope = "mail_messengers"
      } = await chrome.storage.local.get(["hoverGuardEnabled", "hoverGuardScope"]);

      const unregisterExisting = async () => {
        try {
          if (chrome.scripting.getRegisteredContentScripts) {
            const existing = await chrome.scripting.getRegisteredContentScripts({
              ids: [HOVER_GUARD_SCRIPT_ID]
            });
            if (!Array.isArray(existing) || existing.length === 0) {
              return;
            }
          }
          await chrome.scripting.unregisterContentScripts({ ids: [HOVER_GUARD_SCRIPT_ID] });
        } catch (_unregErr) {
          // Игнорируем ошибку, если скрипт ещё не был зарегистрирован
        }
      };

      if (!hoverGuardEnabled) {
        await unregisterExisting();
        return { registered: false, matches: [] };
      }

      const candidatePatterns =
        hoverGuardScope === "all" ? ALL_URLS_HOST_PATTERNS : MAIL_MESSENGER_HOST_PATTERNS;

      const allowedMatches = [];
      for (const pattern of candidatePatterns) {
        if (!chrome.permissions?.contains) {
          allowedMatches.push(pattern);
          continue;
        }
        try {
          const ok = await chrome.permissions.contains({ origins: [pattern] });
          if (ok) {
            allowedMatches.push(pattern);
          }
        } catch (_permErr) {
          // Пропускаем недоступный паттерн без падения SW
        }
      }

      await unregisterExisting();

      if (allowedMatches.length === 0) {
        return { registered: false, matches: [] };
      }

      await chrome.scripting.registerContentScripts([
        {
          id: HOVER_GUARD_SCRIPT_ID,
          js: ["hover_guard.js"],
          matches: allowedMatches,
          runAt: "document_idle",
          allFrames: false,
          persistAcrossSessions: true
        }
      ]);

      // Best-effort инъекция в уже открытые разрешённые вкладки (чтобы защита включилась без перезагрузки вкладки)
      if (chrome.tabs?.query) {
        try {
          const openTabs = await chrome.tabs.query({ url: allowedMatches });
          if (Array.isArray(openTabs)) {
            for (const t of openTabs) {
              if (!t?.id) continue;
              try {
                await chrome.scripting.executeScript({
                  target: { tabId: t.id },
                  files: ["hover_guard.js"]
                });
              } catch (_tabInjErr) {
                // Игнорируем системные/закрытые вкладки
              }
            }
          }
        } catch (_queryErr) {
          // Игнорируем отсутствие доступа к списку вкладок
        }
      }

      return { registered: true, matches: allowedMatches };
    } catch (_err) {
      return { registered: false, matches: [] };
    }
  });
}

async function getEffectiveUserRulesFromStorage() {
  const localData = await chrome.storage.local.get(["userRules", "userAllowlistDomains"]);
  return readEffectiveUserRules(localData);
}

async function mirrorUserRulesToStorage(rulesObj, { synced = true } = {}) {
  const normalized = validateAndNormalizeUserRules(rulesObj || {}, { strict: false });
  const stored = {
    schema_version: 1,
    updated_at: Number(rulesObj?.updated_at) || Math.floor(Date.now() / 1000),
    synced: Boolean(synced),
    allowlist_domains: normalized.allowlist_domains,
    blocklist_domains: normalized.blocklist_domains,
    custom_brands: normalized.custom_brands,
    fingerprint: String(rulesObj?.fingerprint || ""),
    limits: rulesObj?.limits || { ...USER_RULES_LIMITS }
  };
  await chrome.storage.local.set({
    userRules: stored,
    userAllowlistDomains: stored.allowlist_domains
  });
  await syncUserBlocklistDnrRules();
  return stored;
}

function hasAnyUserRules(rules) {
  if (!rules || typeof rules !== "object") return false;
  return (
    (Array.isArray(rules.allowlist_domains) && rules.allowlist_domains.length > 0) ||
    (Array.isArray(rules.blocklist_domains) && rules.blocklist_domains.length > 0) ||
    (rules.custom_brands && Object.keys(rules.custom_brands).length > 0)
  );
}

async function maybeInitialMergeSyncUserRules() {
  await withStorageLock("userRulesInitialSync", async () => {
    try {
      const localData = await chrome.storage.local.get(["userRules", "userAllowlistDomains"]);
      const alreadySynced = Boolean(localData?.userRules?.synced === true);
      if (alreadySynced) return;

      const localEffective = readEffectiveUserRules(localData);
      if (hasAnyUserRules(localEffective)) {
        const res = await sendNativeRequest("import_user_rules", {
          mode: "merge",
          rules: {
            schema_version: 1,
            allowlist_domains: localEffective.allowlist_domains,
            blocklist_domains: localEffective.blocklist_domains,
            custom_brands: localEffective.custom_brands
          }
        });
        if (res?.rules) {
          await mirrorUserRulesToStorage(res.rules, { synced: true });
        }
      } else {
        const backendRules = await sendNativeRequest("get_user_rules", {});
        if (backendRules && typeof backendRules === "object") {
          await mirrorUserRulesToStorage(backendRules, { synced: true });
        }
      }
    } catch (_err) {
      // Best-effort sync; не ломаем основной поток health/scan
    }
  });
}

if (chrome.alarms?.onAlarm?.addListener) {
  chrome.alarms.onAlarm.addListener(async (alarm) => {
    if (alarm?.name === DNR_SYNC_ALARM_NAME) {
      await syncPreemptiveDnrRules();
    }
  });
}

chrome.runtime.onInstalled.addListener(async () => {
  await chrome.storage.local.remove(["extensionScanCache", "tabReports"]);
  await chrome.contextMenus.removeAll();

  chrome.contextMenus.create({
    id: MENU_SCAN_LINK_ID,
    title: "🔍 Проверить ссылку в URL Checker",
    contexts: ["link"]
  });

  chrome.contextMenus.create({
    id: MENU_SCAN_PAGE_ID,
    title: "🛡️ Проверить текущую страницу в URL Checker",
    contexts: ["page"]
  });

  await ensureDnrSyncAlarm();
  await syncPreemptiveDnrRules();
  await syncHoverGuardScripts();
});

chrome.runtime.onStartup.addListener(async () => {
  await chrome.storage.local.remove("tabReports");
  await ensureDnrSyncAlarm();
  await syncPreemptiveDnrRules();
  await syncHoverGuardScripts();
});

chrome.storage.onChanged.addListener(async (changes, area) => {
  if (area !== "local") return;
  if (changes.userRules || changes.userAllowlistDomains) {
    try {
      await chrome.storage.local.remove("extensionScanCache");
    } catch (_e) {
      // Ignore
    }
  }
  if (changes.autoGuardEnabled || changes.userRules || changes.userAllowlistDomains) {
    await syncUserBlocklistDnrRules();
    await syncPreemptiveDnrRules();
  }
  if (changes.hoverGuardEnabled || changes.hoverGuardScope) {
    await syncHoverGuardScripts();
  }
});

if (chrome.permissions?.onAdded?.addListener) {
  chrome.permissions.onAdded.addListener(async () => {
    await syncHoverGuardScripts();
  });
}

if (chrome.permissions?.onRemoved?.addListener) {
  chrome.permissions.onRemoved.addListener(async () => {
    await syncHoverGuardScripts();
  });
}

async function updateTabBadge(tabId, verdict, score) {
  const colors = {
    SAFE: "#16a34a",
    UNKNOWN: "#64748b",
    UNVERIFIED: "#64748b",
    SUSPICIOUS: "#d97706",
    DANGEROUS: "#ea580c",
    CRITICAL: "#dc2626"
  };
  const badgeTarget = tabId ? { tabId, text: String(score) } : { text: String(score) };
  const colorTarget = tabId
    ? { tabId, color: colors[verdict] || "#0284c7" }
    : { color: colors[verdict] || "#0284c7" };

  await chrome.action.setBadgeText(badgeTarget);
  await chrome.action.setBadgeBackgroundColor(colorTarget);
}

async function ensureContentScriptInjected(tabId) {
  if (!tabId) return false;
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      files: ["content.js"]
    });
    return true;
  } catch (_err) {
    return false;
  }
}

async function sendToastToTab(tabId, payload) {
  if (!tabId) return;
  const injected = await ensureContentScriptInjected(tabId);
  if (!injected) return;
  try {
    await chrome.tabs.sendMessage(tabId, payload);
  } catch (_err) {
    // На системных вкладках инъекция недоступна
  }
}

async function getCachedExtensionReport(url) {
  const { extensionScanCache = {} } = await chrome.storage.local.get("extensionScanCache");
  const entry = extensionScanCache[url];
  if (entry && Date.now() - entry.ts < CACHE_TTL_MS) {
    return entry.report;
  }
  return null;
}

async function setCachedExtensionReport(url, report) {
  await withStorageLock("extensionScanCache", async () => {
    const { extensionScanCache = {} } = await chrome.storage.local.get("extensionScanCache");
    extensionScanCache[url] = { ts: Date.now(), report: sanitizeReportForLocalStorage(report) };
    const keys = Object.keys(extensionScanCache);
    while (keys.length > CACHE_MAX_ITEMS) {
      const oldest = keys.shift();
      delete extensionScanCache[oldest];
    }
    try {
      await chrome.storage.local.set({ extensionScanCache });
    } catch (err) {
      if (isQuotaError(err)) {
        const remainingKeys = Object.keys(extensionScanCache);
        const dropCount = Math.max(1, Math.ceil(remainingKeys.length / 2));
        for (let i = 0; i < dropCount; i++) {
          delete extensionScanCache[remainingKeys[i]];
        }
        try {
          await chrome.storage.local.set({ extensionScanCache });
        } catch (_retryErr) {
          // Ignore quota error after eviction
        }
      }
    }
  });
}

async function saveTabAndLastReport(tabId, report) {
  if (tabId) {
    await withStorageLock("tabReports", async () => {
      const { tabReports = {} } = await chrome.storage.session.get("tabReports");
      tabReports[String(tabId)] = report;
      await chrome.storage.session.set({ tabReports });
    });
  }
  try {
    await chrome.storage.local.set({
      lastScanReport: sanitizeReportForLocalStorage(report)
    });
  } catch (_e) {
    // Ignore quota errors on lastScanReport
  }
  await updateTabBadge(tabId, report.verdict, report.risk_score);
}

async function performScanWithFallback(
  url,
  renderedHtml = null,
  forceRescan = false,
  tabId = null,
  skipNetworkFetch = false,
  extraOptions = {}
) {
  if (!forceRescan && !renderedHtml) {
    const cached = await getCachedExtensionReport(url);
    if (cached) {
      await updateTabBadge(tabId, cached.verdict, cached.risk_score);
      return cached;
    }
  }

  const nativeState = await getNativeHostState();
  const inCooldown = isNativeInCooldown(nativeState);

  if (!inCooldown) {
    const {
      scanExternalScripts = true,
      enableReputation = true
    } = await chrome.storage.local.get(["scanExternalScripts", "enableReputation"]);

    try {
      const rawReport = await sendNativeRequest("scan", {
        url,
        rendered_html: renderedHtml,
        scan_external_scripts:
          extraOptions.scan_external_scripts !== undefined
            ? Boolean(extraOptions.scan_external_scripts)
            : Boolean(scanExternalScripts),
        enable_reputation:
          extraOptions.enable_reputation !== undefined
            ? Boolean(extraOptions.enable_reputation)
            : Boolean(enableReputation),
        enable_headless: Boolean(extraOptions.enable_headless),
        force_rescan: forceRescan,
        skip_network_fetch: skipNetworkFetch
      });

      const report = {
        ...rawReport,
        engine_mode: rawReport?.engine_mode || "deep"
      };
      await markNativeAvailable();
      await maybeInitialMergeSyncUserRules();

      if (!renderedHtml) {
        await setCachedExtensionReport(url, report);
      }
      await saveTabAndLastReport(tabId, report);
      return report;
    } catch (err) {
      if (err?.isNativeUnavailable !== true) {
        throw err;
      }
      await markNativeUnavailable(err.message);
    }
  }

  // Zero-Setup Lite Engine Fallback (100% offline in browser)
  const effectiveUserRules = await getEffectiveUserRulesFromStorage();
  const liteReport = liteEngine.scan({ url, renderedHtml, userRules: effectiveUserRules });
  await saveLiteScanReport(liteReport);
  await saveTabAndLastReport(tabId, liteReport);
  return liteReport;
}

function resolveRecommendedAction(report) {
  const valid = new Set(["allow", "runtime_guard", "soft_warn", "hard_block"]);
  if (report?.recommended_action && valid.has(report.recommended_action)) {
    return report.recommended_action;
  }
  if (report?.verdict === "CRITICAL") return "hard_block";
  if (report?.verdict === "DANGEROUS") return "soft_warn";
  if (report?.verdict === "SUSPICIOUS") return "runtime_guard";
  return "allow";
}

async function createWarningEntry(targetUrl, report, actionMode = "hard_block") {
  const warningId = crypto.randomUUID();
  const topFindings = Array.isArray(report?.findings)
    ? report.findings.slice(0, 3).map((f) => String(f?.title || "").slice(0, 140)).filter(Boolean)
    : [];
  const isUserBlocklist =
    Array.isArray(report?.findings) &&
    report.findings.some((f) => f?.id === "USER_BLOCKLIST_MATCH");
  await withStorageLock("warningPayloads", async () => {
    const { warningPayloads = {} } = await chrome.storage.session.get("warningPayloads");
    warningPayloads[warningId] = {
      url: targetUrl,
      verdict: report.verdict,
      score: report.risk_score,
      summary: String(report.summary || "").slice(0, 400),
      scan_id: report.scan_id,
      engine_mode: report.engine_mode || "deep",
      action_mode: actionMode,
      is_user_blocklist: isUserBlocklist,
      top_findings: topFindings,
      createdAt: Date.now()
    };
    const keys = Object.keys(warningPayloads);
    if (keys.length > 50) {
      delete warningPayloads[keys[0]];
    }
    await chrome.storage.session.set({ warningPayloads });
  });
  return warningId;
}

function extractHostnameSafe(rawUrl) {
  try {
    return new URL(String(rawUrl || "")).hostname.toLowerCase().replace(/\.+$/, "");
  } catch (_e) {
    return "";
  }
}

function hasSameRegistrableDomain(urlA, urlB) {
  const hostA = extractHostnameSafe(urlA);
  const hostB = extractHostnameSafe(urlB);
  if (!hostA || !hostB) return false;
  const regA = getRegistrableDomain(hostA);
  const regB = getRegistrableDomain(hostB);
  return Boolean(regA && regB && regA === regB);
}

async function disarmRuntimeGuardForTab(tabId) {
  if (!tabId) return;
  const tabKey = String(tabId);
  await withStorageLock("tabRuntimeGuards", async () => {
    const { tabRuntimeGuards = {} } = await chrome.storage.session.get("tabRuntimeGuards");
    if (tabKey in tabRuntimeGuards) {
      delete tabRuntimeGuards[tabKey];
      await chrome.storage.session.set({ tabRuntimeGuards });
    }
  });
}

async function injectRuntimeGuardIntoTab(tabId, guardPayload) {
  if (!tabId || !guardPayload) return false;
  return withStorageLock(`injectRuntimeGuard_${tabId}`, async () => {
    // Step 1: Ensure ISOLATED world content.js is injected
    const injected = await ensureContentScriptInjected(tabId);
    if (!injected) return false;

    // Step 2: Prepare capture bootstrap listener in content.js with one-time initToken
    const initToken = crypto.randomUUID();
    const guardProp =
      typeof guardPayload.guardProp === "string" && guardPayload.guardProp
        ? guardPayload.guardProp
        : `__uc_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;

    let prepResp = null;
    try {
      prepResp = await chrome.tabs.sendMessage(tabId, {
        type: "URL_CHECKER_PREPARE_RUNTIME_CHANNEL",
        initToken,
        guard: guardPayload
      });
    } catch (_err) {
      return false;
    }
    if (!prepResp || prepResp.ready !== true) {
      return false;
    }

    // Step 3: Execute MAIN world runtime hooks ONLY after content.js confirmed { ready: true }
    if (!chrome.scripting?.executeScript) return false;
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        world: "MAIN",
        func: installMainWorldRuntimeHooks,
        args: [{ initToken, guardProp }]
      });
      return true;
    } catch (_err) {
      return false;
    }
  });
}

async function armRuntimeGuardForTab(tabId, targetUrl, report) {
  if (!tabId) return;
  const tabKey = String(tabId);
  const topFindings = Array.isArray(report?.findings)
    ? report.findings.slice(0, 3).map((f) => String(f?.title || "").slice(0, 140)).filter(Boolean)
    : [];

  let guardPayload = null;
  await withStorageLock("tabRuntimeGuards", async () => {
    const { tabRuntimeGuards = {} } = await chrome.storage.session.get("tabRuntimeGuards");
    const existing = tabRuntimeGuards[tabKey];
    const guardProp =
      existing && typeof existing.guardProp === "string" && existing.guardProp
        ? existing.guardProp
        : `__uc_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    guardPayload = {
      url: targetUrl,
      verdict: report?.verdict || "SUSPICIOUS",
      risk_score: report?.risk_score ?? 30,
      summary: String(report?.summary || "").slice(0, 300),
      scan_id: report?.scan_id || "",
      top_findings: topFindings,
      guardProp,
      armedAt: Date.now()
    };
    tabRuntimeGuards[tabKey] = guardPayload;
    await chrome.storage.session.set({ tabRuntimeGuards });
  });

  await injectRuntimeGuardIntoTab(tabId, guardPayload);
}

async function resolveActiveGuardForNavigation(tabId, navUrl) {
  if (!tabId) return null;
  if (!navUrl.startsWith("http://") && !navUrl.startsWith("https://")) return null;
  const navHost = extractHostnameSafe(navUrl);
  if (!navHost) return null;

  const localData = await chrome.storage.local.get(["userRules", "userAllowlistDomains"]);
  const effectiveRules = readEffectiveUserRules(localData);
  const isBlocked = isDomainBlocklisted(navHost, effectiveRules.blocklist_domains);
  if (!isBlocked && isDomainAllowlisted(navHost, effectiveRules.allowlist_domains)) {
    await disarmRuntimeGuardForTab(tabId);
    return null;
  }

  const tabKey = String(tabId);
  const { tabRuntimeGuards = {}, tabReports = {} } = await chrome.storage.session.get([
    "tabRuntimeGuards",
    "tabReports"
  ]);
  const existingGuard = tabRuntimeGuards[tabKey];
  if (!existingGuard) return null;

  const currentTabReport = tabReports[tabKey];
  if (
    currentTabReport &&
    (currentTabReport.target_url === navUrl || currentTabReport.final_url === navUrl) &&
    currentTabReport.verdict === "SAFE"
  ) {
    await disarmRuntimeGuardForTab(tabId);
    return null;
  }

  const exactMatch = existingGuard.url === navUrl;
  const sameRegDomain = hasSameRegistrableDomain(existingGuard.url, navUrl);
  const withinRedirectWindow =
    typeof existingGuard.armedAt === "number" &&
    Date.now() - existingGuard.armedAt <= RUNTIME_GUARD_REDIRECT_WINDOW_MS;

  let isBuiltInTrustedHost = false;
  if (!exactMatch && !sameRegDomain && !isBlocked && typeof analyzeLiteUrl === "function") {
    const urlCheck = analyzeLiteUrl(navUrl, globalThis.UrlCheckerLiteBrands, effectiveRules);
    isBuiltInTrustedHost = Boolean(urlCheck && urlCheck.isTrustedDomain);
  }

  if (isBuiltInTrustedHost) {
    await disarmRuntimeGuardForTab(tabId);
    return null;
  }

  if (!exactMatch && !sameRegDomain && !withinRedirectWindow) {
    return null;
  }

  if (existingGuard.url === navUrl) {
    return existingGuard;
  }

  let updatedGuard = null;
  await withStorageLock("tabRuntimeGuards", async () => {
    const { tabRuntimeGuards: latestGuards = {} } = await chrome.storage.session.get("tabRuntimeGuards");
    const cur = latestGuards[tabKey];
    if (!cur) return;
    updatedGuard = { ...cur, url: navUrl };
    latestGuards[tabKey] = updatedGuard;
    await chrome.storage.session.set({ tabRuntimeGuards: latestGuards });
  });
  return updatedGuard;
}

async function applyAutoGuardAction(tabId, targetUrl, report) {
  const action = resolveRecommendedAction(report);
  if (action === "hard_block" || action === "soft_warn") {
    const warningId = await createWarningEntry(targetUrl, report, action);
    if (action === "hard_block") {
      const onlyQueryScopedOauthThreat =
        Array.isArray(report?.findings) &&
        report.findings.length > 0 &&
        report.findings.every((f) => String(f?.id || "").startsWith("URL_OAUTH_"));
      if (!onlyQueryScopedOauthThreat) {
        await registerSyncBlockRule(targetUrl);
      }
    }

    const { tabLatestNavUrl: latestMap = {} } = await chrome.storage.session.get("tabLatestNavUrl");
    const latestUrl = latestMap[String(tabId)] || "";
    if (latestUrl !== targetUrl && !hasSameRegistrableDomain(latestUrl, targetUrl)) {
      return;
    }

    const warnPage = chrome.runtime.getURL(`warning.html?id=${encodeURIComponent(warningId)}`);
    await chrome.tabs.update(tabId, { url: warnPage });
  } else if (action === "runtime_guard") {
    await armRuntimeGuardForTab(tabId, targetUrl, report);
  } else if (report?.verdict === "SAFE") {
    await disarmRuntimeGuardForTab(tabId);
  }
}

async function openDashboardTab(scanId = "", targetUrl = "", unshortenHint = false) {
  const safeId = isValidScanId(scanId) ? scanId : "";
  const safeUrl = sanitizeHttpNavUrl(targetUrl);
  let url = chrome.runtime.getURL("dashboard.html");
  if (safeId) {
    url = chrome.runtime.getURL(`dashboard.html?scan_id=${encodeURIComponent(safeId)}`);
  } else if (safeUrl) {
    const hintSuffix = unshortenHint ? "&unshorten_hint=1" : "";
    url = chrome.runtime.getURL(`dashboard.html?url=${encodeURIComponent(safeUrl)}${hintSuffix}`);
  }
  await chrome.tabs.create({ url });
}

// Превентивная проверка при переходе по ссылке (если включена опция autoGuardEnabled)
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const targetUrl = details.url || "";
  if (!targetUrl.startsWith("http://") && !targetUrl.startsWith("https://")) return;

  await withStorageLock("tabLatestNavUrl", async () => {
    const { tabLatestNavUrl = {} } = await chrome.storage.session.get("tabLatestNavUrl");
    tabLatestNavUrl[String(details.tabId)] = targetUrl;
    await chrome.storage.session.set({ tabLatestNavUrl });
  });

  const localNavData = await chrome.storage.local.get([
    "autoGuardEnabled",
    "allowedOnceUrls",
    "userRules",
    "userAllowlistDomains",
    "protectOneTimeLinks"
  ]);
  const {
    autoGuardEnabled = false,
    allowedOnceUrls = [],
    protectOneTimeLinks = true
  } = localNavData;
  if (!autoGuardEnabled) return;

  const effectiveRules = readEffectiveUserRules(localNavData);
  let navHost = "";
  try {
    navHost = new URL(targetUrl).hostname;
  } catch (_e) {
    return;
  }

  // Fail-closed: Blocklist проверяется ПЕРЕД Allowlist
  if (isDomainBlocklisted(navHost, effectiveRules.blocklist_domains)) {
    const blockReport = liteEngine.scan({ url: targetUrl, userRules: effectiveRules });
    await saveTabAndLastReport(details.tabId, blockReport);
    await applyAutoGuardAction(details.tabId, targetUrl, blockReport);
    return;
  }

  if (isDomainAllowlisted(navHost, effectiveRules.allowlist_domains)) {
    await disarmRuntimeGuardForTab(details.tabId);
    return;
  }

  if (allowedOnceUrls.includes(targetUrl)) {
    const remaining = allowedOnceUrls.filter((u) => u !== targetUrl);
    await chrome.storage.local.set({ allowedOnceUrls: remaining });
    await removeSyncBlockRule(targetUrl);
    await withStorageLock("tabAllowedOnceUrls", async () => {
      const { tabAllowedOnceUrls = {} } = await chrome.storage.session.get("tabAllowedOnceUrls");
      tabAllowedOnceUrls[String(details.tabId)] = targetUrl;
      await chrome.storage.session.set({ tabAllowedOnceUrls });
    });

    // Страховочный runtime_guard при обходе предупреждения ("Открыть один раз")
    const { warningPayloads = {}, tabReports = {} } = await chrome.storage.session.get([
      "warningPayloads",
      "tabReports"
    ]);
    const matchingWarning = Object.values(warningPayloads).find((w) => w && w.url === targetUrl);
    const prevReport = tabReports[String(details.tabId)];
    const safetyReport = matchingWarning
      ? {
          verdict: matchingWarning.verdict || "DANGEROUS",
          risk_score: matchingWarning.score ?? 65,
          summary:
            matchingWarning.summary ||
            "Переход выполнен по одноразовому разрешению (активна защита Runtime Guard).",
          scan_id: matchingWarning.scan_id || "",
          findings: Array.isArray(matchingWarning.top_findings)
            ? matchingWarning.top_findings.map((t) => ({ title: t }))
            : []
        }
      : prevReport && (prevReport.target_url === targetUrl || prevReport.final_url === targetUrl)
        ? prevReport
        : {
            verdict: "DANGEROUS",
            risk_score: 65,
            summary:
              "Переход выполнен по одноразовому разрешению (активна защита Runtime Guard).",
            scan_id: "",
            findings: []
          };

    await armRuntimeGuardForTab(details.tabId, targetUrl, safetyReport);
    return;
  }

  // Защита одноразовых ссылок (magic-link, сброс пароля, подтверждение email):
  // проверяем URL, локальные базы угроз и репутацию домена БЕЗ отдельного HTTP GET, чтобы не погасить токен!
  const skipNetwork = Boolean(protectOneTimeLinks) && isOneTimeOrSensitiveUrl(targetUrl);

  try {
    const report = await performScanWithFallback(targetUrl, null, false, details.tabId, skipNetwork);
    await applyAutoGuardAction(details.tabId, targetUrl, report);
  } catch (err) {
    // Явно показываем красный значок '!' при бизнес-ошибке работающего Native Host
    await setProtectionErrorBadge(err?.message);
  }
});

if (chrome.webNavigation?.onCommitted?.addListener) {
  chrome.webNavigation.onCommitted.addListener(async (details) => {
    if (details.frameId !== 0) return;
    const committedUrl = details.url || "";
    if (!committedUrl.startsWith("http://") && !committedUrl.startsWith("https://")) return;

    const guard = await resolveActiveGuardForNavigation(details.tabId, committedUrl);
    if (guard) {
      await injectRuntimeGuardIntoTab(details.tabId, guard);
    }
  });
}

if (chrome.webNavigation?.onCompleted?.addListener) {
  chrome.webNavigation.onCompleted.addListener(async (details) => {
    if (details.frameId !== 0) return;
    const tabKey = String(details.tabId);
    const completedUrl = details.url || "";

    const guard = await resolveActiveGuardForNavigation(details.tabId, completedUrl);
    if (guard) {
      await injectRuntimeGuardIntoTab(details.tabId, guard);
    }

    // Lite Auto-Guard post-load DOM scan upgrade (only if URL-only Lite report was UNVERIFIED/SUSPICIOUS)
    if (!completedUrl.startsWith("http://") && !completedUrl.startsWith("https://")) return;

    const localCompletedData = await chrome.storage.local.get([
      "autoGuardEnabled",
      "userRules",
      "userAllowlistDomains"
    ]);
    const autoGuardEnabled = Boolean(localCompletedData.autoGuardEnabled);
    if (!autoGuardEnabled) return;

    const {
      tabAllowedOnceUrls = {},
      tabReports = {}
    } = await chrome.storage.session.get(["tabAllowedOnceUrls", "tabReports"]);

    const allowedOnceUrl = tabAllowedOnceUrls[tabKey] || "";
    if (
      allowedOnceUrl &&
      (allowedOnceUrl === completedUrl || hasSameRegistrableDomain(allowedOnceUrl, completedUrl))
    ) {
      return;
    }

    const effectiveRules = readEffectiveUserRules(localCompletedData);
    try {
      const host = new URL(completedUrl).hostname;
      if (
        !isDomainBlocklisted(host, effectiveRules.blocklist_domains) &&
        isDomainAllowlisted(host, effectiveRules.allowlist_domains)
      ) {
        return;
      }
    } catch (_e) {
      return;
    }

    const currentReport = tabReports[tabKey];
    if (!currentReport || currentReport.engine_mode !== "lite") return;
    if (currentReport.target_url !== completedUrl) return;
    if (currentReport.verdict !== "UNVERIFIED" && currentReport.verdict !== "SUSPICIOUS") return;

    const domCheck = Array.isArray(currentReport.checks)
      ? currentReport.checks.find((c) => c.id === "dom_content")
      : null;
    if (!domCheck || domCheck.status !== "skipped") return;

    if (chrome.permissions?.contains) {
      try {
        const origin = new URL(completedUrl).origin + "/*";
        const granted = await chrome.permissions.contains({ origins: [origin] });
        if (!granted) return;
      } catch (_e) {
        return;
      }
    }

    const injected = await ensureContentScriptInjected(details.tabId);
    if (!injected) return;

    let renderedHtml = null;
    try {
      const snapshotResp = await chrome.tabs.sendMessage(details.tabId, {
        type: "URL_CHECKER_GET_DOM_SNAPSHOT"
      });
      if (snapshotResp?.html) {
        renderedHtml = snapshotResp.html;
      }
    } catch (_e) {
      return;
    }
    if (!renderedHtml) return;

    const upgradedReport = liteEngine.scan({
      url: completedUrl,
      renderedHtml,
      userRules: effectiveRules
    });
    await saveLiteScanReport(upgradedReport);
    await saveTabAndLastReport(details.tabId, upgradedReport);

    const { tabLatestNavUrl: latestMap = {} } = await chrome.storage.session.get("tabLatestNavUrl");
    if (latestMap[tabKey] !== completedUrl) {
      return;
    }

    await applyAutoGuardAction(details.tabId, completedUrl, upgradedReport);
  });
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const tabId = tab?.id || null;
  const targetUrl =
    info.menuItemId === MENU_SCAN_LINK_ID
      ? info.linkUrl
      : info.pageUrl || tab?.url;

  if (!targetUrl) return;

  await sendToastToTab(tabId, {
    type: "URL_CHECKER_TOAST_LOADING",
    url: targetUrl
  });

  try {
    let renderedHtml = null;
    if (info.menuItemId === MENU_SCAN_PAGE_ID && tabId) {
      await ensureContentScriptInjected(tabId);
      try {
        const snapshotResp = await chrome.tabs.sendMessage(tabId, {
          type: "URL_CHECKER_GET_DOM_SNAPSHOT"
        });
        if (snapshotResp?.html) {
          renderedHtml = snapshotResp.html;
        }
      } catch (_e) {
        renderedHtml = null;
      }
    }

    const { protectOneTimeLinks = true } = await chrome.storage.local.get("protectOneTimeLinks");
    const skipNetwork = !renderedHtml && Boolean(protectOneTimeLinks) && isOneTimeOrSensitiveUrl(targetUrl);
    const report = await performScanWithFallback(targetUrl, renderedHtml, false, tabId, skipNetwork);
    await sendToastToTab(tabId, {
      type: "URL_CHECKER_TOAST_RESULT",
      report
    });
  } catch (err) {
    await setProtectionErrorBadge(err?.message);
    await sendToastToTab(tabId, {
      type: "URL_CHECKER_TOAST_ERROR",
      url: targetUrl,
      error:
        err?.message ||
        `Не удалось связаться с Native Host. Выполните: python3 install_native_host.py ${chrome.runtime.id}`
    });
  }
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const key = String(tabId);
  await Promise.all([
    withStorageLock("tabReports", async () => {
      const { tabReports = {} } = await chrome.storage.session.get("tabReports");
      if (key in tabReports) {
        delete tabReports[key];
        await chrome.storage.session.set({ tabReports });
      }
    }),
    withStorageLock("tabLatestNavUrl", async () => {
      const { tabLatestNavUrl = {} } = await chrome.storage.session.get("tabLatestNavUrl");
      if (key in tabLatestNavUrl) {
        delete tabLatestNavUrl[key];
        await chrome.storage.session.set({ tabLatestNavUrl });
      }
    }),
    withStorageLock("tabRuntimeGuards", async () => {
      const { tabRuntimeGuards = {} } = await chrome.storage.session.get("tabRuntimeGuards");
      if (key in tabRuntimeGuards) {
        delete tabRuntimeGuards[key];
        await chrome.storage.session.set({ tabRuntimeGuards });
      }
    }),
    withStorageLock("tabAllowedOnceUrls", async () => {
      const { tabAllowedOnceUrls = {} } = await chrome.storage.session.get("tabAllowedOnceUrls");
      if (key in tabAllowedOnceUrls) {
        delete tabAllowedOnceUrls[key];
        await chrome.storage.session.set({ tabAllowedOnceUrls });
      }
    }),
    withStorageLock("tabHoverUnshortenTs", async () => {
      const { tabHoverUnshortenTs = {} } = await chrome.storage.session.get("tabHoverUnshortenTs");
      if (key in tabHoverUnshortenTs) {
        delete tabHoverUnshortenTs[key];
        await chrome.storage.session.set({ tabHoverUnshortenTs });
      }
    })
  ]);
});

async function handleNativeCallWithFallback(action, payload = {}) {
  const state = await getNativeHostState();
  const inCooldown = isNativeInCooldown(state);

  if (action === "health") {
    const forceReconnect = Boolean(payload?.force_reconnect);
    if (forceReconnect) {
      await resetNativeCooldown();
    } else if (inCooldown) {
      return buildLiteHealthPayload(state.reason);
    }

    try {
      const data = await sendNativeRequest("health", {});
      await markNativeAvailable();
      await maybeInitialMergeSyncUserRules();
      if (forceReconnect) {
        void syncPreemptiveDnrRules();
      }
      return { ...data, engine_mode: "deep" };
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        return buildLiteHealthPayload(err.message);
      }
      throw err;
    }
  }

  if (action === "scan") {
    return performScanWithFallback(
      payload?.url || "",
      payload?.rendered_html || null,
      Boolean(payload?.force_rescan),
      payload?.tabId || null,
      Boolean(payload?.skip_network_fetch),
      payload
    );
  }

  if (action === "get_scan") {
    const scanId = String(payload?.scan_id || "");
    if (scanId.startsWith("lite_")) {
      const found = await findLiteScanById(scanId);
      if (!found) {
        throw new Error("Отчёт Lite-скана не найден в локальной истории.");
      }
      return found;
    }
    if (inCooldown) {
      const found = await findLiteScanById(scanId);
      if (found) return found;
      throw new Error(state.reason || "Native Host недоступен.");
    }
    try {
      return await sendNativeRequest("get_scan", payload);
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        const found = await findLiteScanById(scanId);
        if (found) return found;
      }
      throw err;
    }
  }

  if (action === "history") {
    const limit = Math.max(1, Math.min(100, Number(payload?.limit) || 30));
    if (inCooldown) {
      const items = await getLiteScanHistory();
      return items.slice(0, limit);
    }
    try {
      return await sendNativeRequest("history", payload);
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        const items = await getLiteScanHistory();
        return items.slice(0, limit);
      }
      throw err;
    }
  }

  if (action === "clear_history") {
    await clearLiteScanHistory();
    if (inCooldown) {
      return { cleared: true, engine_mode: "lite" };
    }
    try {
      return await sendNativeRequest("clear_history", payload);
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        return { cleared: true, engine_mode: "lite" };
      }
      throw err;
    }
  }

  if (action === "metrics") {
    if (inCooldown) {
      return computeLiteMetrics();
    }
    try {
      return await sendNativeRequest("metrics", payload);
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        return computeLiteMetrics();
      }
      throw err;
    }
  }

  if (action === "demos") {
    if (inCooldown) {
      return LITE_DEMO_ITEMS;
    }
    try {
      return await sendNativeRequest("demos", payload);
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        return LITE_DEMO_ITEMS;
      }
      throw err;
    }
  }

  if (action === "get_user_rules") {
    if (inCooldown) {
      return getEffectiveUserRulesFromStorage();
    }
    try {
      await maybeInitialMergeSyncUserRules();
      const data = await sendNativeRequest("get_user_rules", {});
      await mirrorUserRulesToStorage(data, { synced: true });
      return data;
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        return getEffectiveUserRulesFromStorage();
      }
      throw err;
    }
  }

  if (action === "save_user_rules") {
    const validated = validateAndNormalizeUserRules(payload, { strict: true });
    if (inCooldown) {
      return mirrorUserRulesToStorage(
        {
          ...validated,
          updated_at: Math.floor(Date.now() / 1000)
        },
        { synced: false }
      );
    }
    try {
      const data = await sendNativeRequest("save_user_rules", validated);
      await mirrorUserRulesToStorage(data, { synced: true });
      return data;
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        return mirrorUserRulesToStorage(
          {
            ...validated,
            updated_at: Math.floor(Date.now() / 1000)
          },
          { synced: false }
        );
      }
      throw err;
    }
  }

  if (action === "import_user_rules") {
    const mode = String(payload?.mode || "merge").trim().toLowerCase();
    const rulesPayload = payload && "rules" in payload ? payload.rules : payload;
    if (inCooldown) {
      const current = await getEffectiveUserRulesFromStorage();
      const res = mergeOrReplaceUserRules(current, rulesPayload, mode);
      await mirrorUserRulesToStorage(res.rules, { synced: false });
      return res;
    }
    try {
      const data = await sendNativeRequest("import_user_rules", { mode, rules: rulesPayload });
      if (data?.rules) {
        await mirrorUserRulesToStorage(data.rules, { synced: true });
      }
      return data;
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        const current = await getEffectiveUserRulesFromStorage();
        const res = mergeOrReplaceUserRules(current, rulesPayload, mode);
        await mirrorUserRulesToStorage(res.rules, { synced: false });
        return res;
      }
      throw err;
    }
  }

  if (action === "export_user_rules") {
    if (inCooldown) {
      const current = await getEffectiveUserRulesFromStorage();
      return {
        schema_version: 1,
        exported_at: Math.floor(Date.now() / 1000),
        allowlist_domains: current.allowlist_domains,
        blocklist_domains: current.blocklist_domains,
        custom_brands: current.custom_brands
      };
    }
    try {
      return await sendNativeRequest("export_user_rules", {});
    } catch (err) {
      if (err?.isNativeUnavailable === true) {
        await markNativeUnavailable(err.message);
        const current = await getEffectiveUserRulesFromStorage();
        return {
          schema_version: 1,
          exported_at: Math.floor(Date.now() / 1000),
          allowlist_domains: current.allowlist_domains,
          blocklist_domains: current.blocklist_domains,
          custom_brands: current.custom_brands
        };
      }
      throw err;
    }
  }

  try {
    return await sendNativeRequest(action, payload);
  } catch (err) {
    if (err?.isNativeUnavailable === true) {
      await markNativeUnavailable(err.message);
    }
    throw err;
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    return false;
  }
  const senderUrl = sender.url || "";
  const warningPagePrefix = chrome.runtime.getURL("warning.html");
  const popupPagePrefix = chrome.runtime.getURL("popup.html");
  const dashboardPagePrefix = chrome.runtime.getURL("dashboard.html");
  const isTrustedUiPage =
    senderUrl.startsWith(popupPagePrefix) || senderUrl.startsWith(dashboardPagePrefix);

  if (message?.type === "URL_CHECKER_ALLOW_ONCE" && message.url) {
    if (!senderUrl.startsWith(warningPagePrefix)) {
      sendResponse({ ok: false, error: "Forbidden sender" });
      return false;
    }
    const safeUrl = sanitizeHttpNavUrl(message.url);
    if (!safeUrl) {
      sendResponse({ ok: false, error: "Invalid URL" });
      return false;
    }
    (async () => {
      try {
        await removeSyncBlockRule(safeUrl);
        sendResponse({ ok: true });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to remove block rule" });
      }
    })();
    return true;
  }

  if (message?.type === "URL_CHECKER_TRUST_DOMAIN" && message.url) {
    if (!senderUrl.startsWith(warningPagePrefix)) {
      sendResponse({ ok: false, error: "Forbidden sender" });
      return false;
    }
    const safeUrl = sanitizeHttpNavUrl(message.url);
    if (!safeUrl) {
      sendResponse({ ok: false, error: "Invalid URL" });
      return false;
    }
    (async () => {
      try {
        const host = new URL(safeUrl).hostname.toLowerCase().replace(/\.+$/, "");
        if (!host) {
          sendResponse({ ok: false, error: "Invalid URL host" });
          return;
        }
        const effective = await getEffectiveUserRulesFromStorage();
        const nextAllow = effective.allowlist_domains.includes(host)
          ? effective.allowlist_domains
          : [...effective.allowlist_domains, host].slice(-USER_RULES_LIMITS.allowlist_domains);
        // Удаляем домен и любые родительские правила из blocklist_domains (иначе blocklist > allowlist снова заблокирует хост)
        const nextBlock = effective.blocklist_domains.filter(
          (d) => !(host === d || host.endsWith(`.${d}`))
        );
        const nextPayload = {
          schema_version: 1,
          allowlist_domains: nextAllow,
          blocklist_domains: nextBlock,
          custom_brands: effective.custom_brands
        };

        let syncedToBackend = false;
        try {
          const state = await getNativeHostState();
          if (!isNativeInCooldown(state)) {
            const saved = await sendNativeRequest("save_user_rules", nextPayload);
            if (saved && Array.isArray(saved.allowlist_domains)) {
              await mirrorUserRulesToStorage(saved, { synced: true });
              syncedToBackend = true;
            }
          }
        } catch (_syncErr) {
          syncedToBackend = false;
        }
        if (!syncedToBackend) {
          await mirrorUserRulesToStorage(nextPayload, { synced: false });
        }
        await removeSyncBlockRule(safeUrl);
        sendResponse({ ok: true, domain: host });
      } catch (_err) {
        sendResponse({ ok: false, error: "Failed to trust domain" });
      }
    })();
    return true;
  }

  if (message?.type === "URL_CHECKER_OPEN_DASHBOARD") {
    (async () => {
      try {
        await openDashboardTab(message.scanId || "", message.url || "");
        sendResponse({ ok: true });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to open dashboard" });
      }
    })();
    return true;
  }

  if (message?.type === "URL_CHECKER_HOVER_INSPECT") {
    if (!sender.tab?.id) {
      sendResponse({ ok: false, error: "Forbidden sender" });
      return false;
    }
    const rawHref = typeof message.href === "string" ? message.href.trim() : "";
    if (!rawHref || rawHref.length > 8192) {
      sendResponse({ ok: false, error: "Invalid href" });
      return false;
    }
    const visibleText = typeof message.visibleText === "string" ? message.visibleText.slice(0, 1024) : "";
    const pageHost = typeof message.pageHost === "string" ? message.pageHost.slice(0, 255) : "";

    (async () => {
      try {
        const localData = await chrome.storage.local.get([
          "hoverGuardEnabled",
          "userRules",
          "userAllowlistDomains"
        ]);
        if (!localData.hoverGuardEnabled) {
          sendResponse({
            ok: true,
            result: { shouldShowTooltip: false, verdict: "SAFE", risk_score: 0 }
          });
          return;
        }
        const effectiveRules = readEffectiveUserRules(localData);
        const feedDomains = await getMemoizedDnrFeedDomains();
        const result = inspectHoveredLink({
          href: rawHref,
          visibleText,
          pageHost,
          userRules: effectiveRules,
          feedDomains
        });
        sendResponse({ ok: true, result });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Hover inspect failed" });
      }
    })();
    return true;
  }

  if (message?.type === "URL_CHECKER_UNSHORTEN_URL") {
    const tabId = sender.tab?.id;
    if (!tabId) {
      sendResponse({ ok: false, error: "Forbidden sender" });
      return false;
    }
    const safeUrl = sanitizeHttpNavUrl(message.url);
    if (!safeUrl || safeUrl.length > 4096) {
      sendResponse({ ok: false, error: "Некорректный URL для раскрытия." });
      return false;
    }

    (async () => {
      try {
        const {
          hoverGuardEnabled = false,
          protectOneTimeLinks = true
        } = await chrome.storage.local.get(["hoverGuardEnabled", "protectOneTimeLinks"]);
        if (!hoverGuardEnabled) {
          sendResponse({ ok: false, error: "Pre-Click / Hover-щит отключён в настройках." });
          return;
        }

        // Per-tab rate limit: max 1 request per 500 ms
        const tabKey = String(tabId);
        let rateBlocked = false;
        await withStorageLock("tabHoverUnshortenTs", async () => {
          const { tabHoverUnshortenTs = {} } = await chrome.storage.session.get("tabHoverUnshortenTs");
          const now = Date.now();
          const prevTs = Number(tabHoverUnshortenTs[tabKey]) || 0;
          if (now - prevTs < HOVER_UNSHORTEN_RATE_LIMIT_MS) {
            rateBlocked = true;
            return;
          }
          tabHoverUnshortenTs[tabKey] = now;
          await chrome.storage.session.set({ tabHoverUnshortenTs });
        });

        if (rateBlocked) {
          sendResponse({
            ok: false,
            rate_limited: true,
            error: "Подождите полсекунды перед повторным раскрытием ссылки."
          });
          return;
        }

        if (Boolean(protectOneTimeLinks) && isOneTimeOrSensitiveUrl(safeUrl)) {
          sendResponse({
            ok: true,
            mode: "one_time_blocked",
            data: {
              target_url: safeUrl,
              final_url: safeUrl,
              one_time_protected: true,
              verdict: "UNVERIFIED",
              risk_score: 0,
              summary:
                "Ссылка содержит признаки одноразового токена (сброс пароля / magic-link) — сетевой запрос не выполнялся, чтобы ссылка не сгорела."
            }
          });
          return;
        }

        const nativeState = await getNativeHostState();
        if (!isNativeInCooldown(nativeState)) {
          try {
            const data = await sendNativeRequest("unshorten_url", {
              url: safeUrl,
              protect_one_time: Boolean(protectOneTimeLinks)
            });
            await markNativeAvailable();
            sendResponse({ ok: true, mode: "deep", data });
            return;
          } catch (nativeErr) {
            if (nativeErr?.isNativeUnavailable !== true) {
              sendResponse({
                ok: false,
                error: nativeErr?.message || "Не удалось раскрыть короткую ссылку."
              });
              return;
            }
            await markNativeUnavailable(nativeErr.message);
          }
        }

        // Fallback в Lite-режиме: открываем dashboard.html?url=... с подсказкой подключить Deep Engine
        await openDashboardTab("", safeUrl, true);
        sendResponse({
          ok: true,
          mode: "lite_fallback",
          opened_dashboard: true,
          message:
            "Открыта панель проверки. Подключите Deep Engine для серверного раскрытия редиректов без перехода."
        });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Ошибка раскрытия короткой ссылки." });
      }
    })();
    return true;
  }

  if (message?.type === "URL_CHECKER_NATIVE_CALL") {
    if (!isTrustedUiPage) {
      sendResponse({ ok: false, error: "Forbidden sender" });
      return false;
    }
    (async () => {
      try {
        const data = await handleNativeCallWithFallback(message.action, message.payload || {});
        sendResponse({ ok: true, data });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Ошибка Native Messaging Host." });
      }
    })();
    return true;
  }

  if (message?.type === "URL_CHECKER_RUN_SCAN") {
    if (!isTrustedUiPage) {
      sendResponse({ ok: false, error: "Forbidden sender" });
      return false;
    }
    const targetUrl = typeof message.url === "string" ? message.url.trim() : "";
    if (!targetUrl || targetUrl.length > 8192) {
      sendResponse({ ok: false, error: "Invalid URL" });
      return false;
    }
    const safeRenderedHtml =
      typeof message.renderedHtml === "string" ? message.renderedHtml.slice(0, 1500000) : null;
    (async () => {
      try {
        const { protectOneTimeLinks = true } = await chrome.storage.local.get("protectOneTimeLinks");
        const skipNetwork =
          !safeRenderedHtml && Boolean(protectOneTimeLinks) && isOneTimeOrSensitiveUrl(targetUrl);
        const report = await performScanWithFallback(
          targetUrl,
          safeRenderedHtml,
          Boolean(message.forceRescan),
          message.tabId || null,
          skipNetwork
        );
        sendResponse({ ok: true, report });
      } catch (err) {
        await setProtectionErrorBadge(err?.message);
        sendResponse({
          ok: false,
          error:
            err?.message ||
            `Native Host недоступен. Выполните: python3 install_native_host.py ${chrome.runtime.id}`
        });
      }
    })();
    return true;
  }
  return false;
});
