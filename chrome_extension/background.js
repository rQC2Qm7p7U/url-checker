importScripts("ext_utils.js", "bg/native_client.js", "bg/dnr_manager.js");

const {
  isOneTimeOrSensitiveUrl,
  isDomainAllowlisted,
  isValidScanId,
  sanitizeHttpNavUrl
} = globalThis.UrlCheckerUtils;

const MENU_SCAN_LINK_ID = "url-checker-scan-link";
const MENU_SCAN_PAGE_ID = "url-checker-scan-page";
const CACHE_TTL_MS = 5 * 60 * 1000;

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

const { sendNativeRequest } = globalThis.UrlCheckerNativeClient.createNativeClient({
  onHealthyResponse: clearProtectionErrorBadge
});

const {
  DNR_SYNC_ALARM_NAME,
  syncPreemptiveDnrRules,
  ensureDnrSyncAlarm,
  registerSyncBlockRule,
  removeSyncBlockRule
} = globalThis.UrlCheckerDnrManager.createDnrManager({
  sendNativeRequest,
  onSyncError: setProtectionErrorBadge,
  utils: globalThis.UrlCheckerUtils
});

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
});

chrome.runtime.onStartup.addListener(async () => {
  await chrome.storage.local.remove("tabReports");
  await ensureDnrSyncAlarm();
  await syncPreemptiveDnrRules();
});

chrome.storage.onChanged.addListener(async (changes, area) => {
  if (area === "local" && (changes.autoGuardEnabled || changes.userAllowlistDomains)) {
    await syncPreemptiveDnrRules();
  }
});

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
    extensionScanCache[url] = { ts: Date.now(), report };
    const keys = Object.keys(extensionScanCache);
    if (keys.length > 100) {
      delete extensionScanCache[keys[0]];
    }
    await chrome.storage.local.set({ extensionScanCache });
  });
}

async function performBackendScan(
  url,
  renderedHtml = null,
  forceRescan = false,
  tabId = null,
  skipNetworkFetch = false
) {
  if (!forceRescan && !renderedHtml) {
    const cached = await getCachedExtensionReport(url);
    if (cached) {
      await updateTabBadge(tabId, cached.verdict, cached.risk_score);
      return cached;
    }
  }

  const {
    scanExternalScripts = true,
    enableReputation = true
  } = await chrome.storage.local.get(["scanExternalScripts", "enableReputation"]);

  const report = await sendNativeRequest("scan", {
    url,
    rendered_html: renderedHtml,
    scan_external_scripts: Boolean(scanExternalScripts),
    enable_reputation: Boolean(enableReputation),
    force_rescan: forceRescan,
    skip_network_fetch: skipNetworkFetch
  });

  if (!renderedHtml) {
    await setCachedExtensionReport(url, report);
  }

  if (tabId) {
    await withStorageLock("tabReports", async () => {
      const { tabReports = {} } = await chrome.storage.session.get("tabReports");
      tabReports[String(tabId)] = report;
      await chrome.storage.session.set({ tabReports });
    });
  }
  await chrome.storage.local.set({
    lastScanReport: report
  });
  await updateTabBadge(tabId, report.verdict, report.risk_score);
  return report;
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
  await withStorageLock("warningPayloads", async () => {
    const { warningPayloads = {} } = await chrome.storage.session.get("warningPayloads");
    warningPayloads[warningId] = {
      url: targetUrl,
      verdict: report.verdict,
      score: report.risk_score,
      summary: String(report.summary || "").slice(0, 400),
      scan_id: report.scan_id,
      action_mode: actionMode,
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

async function armRuntimeGuardForTab(tabId, targetUrl, report) {
  if (!tabId) return;
  const topFindings = Array.isArray(report?.findings)
    ? report.findings.slice(0, 3).map((f) => String(f?.title || "").slice(0, 140)).filter(Boolean)
    : [];
  const guardPayload = {
    url: targetUrl,
    verdict: report.verdict,
    risk_score: report.risk_score,
    summary: String(report.summary || "").slice(0, 300),
    scan_id: report.scan_id || "",
    top_findings: topFindings
  };
  await withStorageLock("tabRuntimeGuards", async () => {
    const { tabRuntimeGuards = {} } = await chrome.storage.session.get("tabRuntimeGuards");
    tabRuntimeGuards[String(tabId)] = guardPayload;
    await chrome.storage.session.set({ tabRuntimeGuards });
  });

  await sendToastToTab(tabId, {
    type: "URL_CHECKER_ENABLE_RUNTIME_GUARD",
    guard: guardPayload
  });
}

async function openDashboardTab(scanId = "") {
  const safeId = isValidScanId(scanId) ? scanId : "";
  const url = safeId
    ? chrome.runtime.getURL(`dashboard.html?scan_id=${encodeURIComponent(safeId)}`)
    : chrome.runtime.getURL("dashboard.html");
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

  const {
    autoGuardEnabled = false,
    allowedOnceUrls = [],
    userAllowlistDomains = [],
    protectOneTimeLinks = true
  } = await chrome.storage.local.get([
    "autoGuardEnabled",
    "allowedOnceUrls",
    "userAllowlistDomains",
    "protectOneTimeLinks"
  ]);
  if (!autoGuardEnabled) return;

  try {
    const navHost = new URL(targetUrl).hostname;
    if (isDomainAllowlisted(navHost, userAllowlistDomains)) {
      return;
    }
  } catch (_e) {
    return;
  }

  if (allowedOnceUrls.includes(targetUrl)) {
    const remaining = allowedOnceUrls.filter((u) => u !== targetUrl);
    await chrome.storage.local.set({ allowedOnceUrls: remaining });
    await removeSyncBlockRule(targetUrl);
    return;
  }

  // Защита одноразовых ссылок (magic-link, сброс пароля, подтверждение email):
  // проверяем URL, локальные базы угроз и репутацию домена БЕЗ отдельного HTTP GET, чтобы не погасить токен!
  const skipNetwork = Boolean(protectOneTimeLinks) && isOneTimeOrSensitiveUrl(targetUrl);

  try {
    const report = await performBackendScan(targetUrl, null, false, details.tabId, skipNetwork);
    const action = resolveRecommendedAction(report);

    if (action === "hard_block" || action === "soft_warn") {
      const warningId = await createWarningEntry(targetUrl, report, action);
      if (action === "hard_block") {
        await registerSyncBlockRule(targetUrl);
      }

      const { tabLatestNavUrl: latestMap = {} } = await chrome.storage.session.get("tabLatestNavUrl");
      if (latestMap[String(details.tabId)] !== targetUrl) {
        return;
      }

      const warnPage = chrome.runtime.getURL(`warning.html?id=${encodeURIComponent(warningId)}`);
      await chrome.tabs.update(details.tabId, { url: warnPage });
    } else if (action === "runtime_guard") {
      // Мягкая защита без блокировки загрузки: включаем Runtime Guard в content.js
      await armRuntimeGuardForTab(details.tabId, targetUrl, report);
    }
  } catch (err) {
    // Явно показываем красный значок '!' на иконке расширения при отказе Native Host
    await setProtectionErrorBadge(err?.message);
  }
});

if (chrome.webNavigation?.onCompleted?.addListener) {
  chrome.webNavigation.onCompleted.addListener(async (details) => {
    if (details.frameId !== 0) return;
    const { tabRuntimeGuards = {} } = await chrome.storage.session.get("tabRuntimeGuards");
    const guard = tabRuntimeGuards[String(details.tabId)];
    if (!guard || guard.url !== details.url) return;
    await sendToastToTab(details.tabId, {
      type: "URL_CHECKER_ENABLE_RUNTIME_GUARD",
      guard
    });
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
    const report = await performBackendScan(targetUrl, renderedHtml, false, tabId, skipNetwork);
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
    })
  ]);
});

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
        const { userAllowlistDomains = [] } = await chrome.storage.local.get("userAllowlistDomains");
        if (!userAllowlistDomains.includes(host)) {
          await chrome.storage.local.set({
            userAllowlistDomains: [...userAllowlistDomains, host].slice(-100)
          });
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
        await openDashboardTab(message.scanId || "");
        sendResponse({ ok: true });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to open dashboard" });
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
        const data = await sendNativeRequest(message.action, message.payload || {});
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
        const report = await performBackendScan(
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
