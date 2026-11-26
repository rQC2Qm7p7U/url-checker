(() => {
  // Навигация между Дашбордом и Настройками
  const brandHomeBtn = document.getElementById("brandHomeBtn");
  const openSettingsBtn = document.getElementById("openSettingsBtn");
  const backToDashboardBtn = document.getElementById("backToDashboardBtn");
  const scannerView = document.getElementById("scannerView");
  const settingsView = document.getElementById("settingsView");
  const settingsToast = document.getElementById("settingsToast");
  const settingsNavBtns = Array.from(document.querySelectorAll(".settings-nav-btn"));
  const settingsSections = Array.from(document.querySelectorAll(".settings-section"));

  // Элементы главного экрана сканера
  const scanForm = document.getElementById("scanForm");
  const urlInput = document.getElementById("urlInput");
  const pasteAndScanBtn = document.getElementById("pasteAndScanBtn");
  const modeSmart = document.getElementById("modeSmart");
  const modeDeep = document.getElementById("modeDeep");
  const setupBanner = document.getElementById("setupBanner");
  const welcomeState = document.getElementById("welcomeState");
  const loadingState = document.getElementById("loadingState");
  const reportContainer = document.getElementById("reportContainer");

  const apiStatusBadge = document.getElementById("apiStatusBadge");
  const apiStatusText = document.getElementById("apiStatusText");

  const verdictBanner = document.getElementById("verdictBanner");
  const verdictEmoji = document.getElementById("verdictEmoji");
  const verdictHeadline = document.getElementById("verdictHeadline");
  const verdictAdvice = document.getElementById("verdictAdvice");
  const scoreChip = document.getElementById("scoreChip");
  const reportTargetUrl = document.getElementById("reportTargetUrl");
  const trustFacts = document.getElementById("trustFacts");
  const openSafeLinkBtn = document.getElementById("openSafeLinkBtn");
  const deepRescanBtn = document.getElementById("deepRescanBtn");
  const copyReportBtn = document.getElementById("copyReportBtn");

  const fetchErrorBanner = document.getElementById("fetchErrorBanner");
  const checksSection = document.getElementById("checksSection");
  const checksSummaryBadges = document.getElementById("checksSummaryBadges");
  const checksActiveGrid = document.getElementById("checksActiveGrid");
  const checksSkippedDetails = document.getElementById("checksSkippedDetails");
  const checksSkippedSummary = document.getElementById("checksSkippedSummary");
  const checksSkippedList = document.getElementById("checksSkippedList");
  const checksConfigHint = document.getElementById("checksConfigHint");
  const checksOpenApiKeysBtn = document.getElementById("checksOpenApiKeysBtn");
  const findingsHeading = document.getElementById("findingsHeading");
  const findingsList = document.getElementById("findingsList");

  const reportFinalUrl = document.getElementById("reportFinalUrl");
  const metricHttpIp = document.getElementById("metricHttpIp");
  const metricPasswords = document.getElementById("metricPasswords");
  const metricScripts = document.getElementById("metricScripts");
  const redirectChainList = document.getElementById("redirectChainList");

  const historyList = document.getElementById("historyList");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");
  const filterAllBtn = document.getElementById("filterAllBtn");
  const filterRiskyBtn = document.getElementById("filterRiskyBtn");

  const telemetrySummary = document.getElementById("telemetrySummary");
  const refreshFeedsBtn = document.getElementById("refreshFeedsBtn");
  const feedProgressBanner = document.getElementById("feedProgressBanner");
  const feedProgressLabel = document.getElementById("feedProgressLabel");
  const feedProgressBytes = document.getElementById("feedProgressBytes");
  const feedProgressFill = document.getElementById("feedProgressFill");
  const demoButtonsContainer = document.getElementById("demoButtonsContainer");

  // Элементы страницы настроек
  const setAutoGuard = document.getElementById("setAutoGuard");
  const setHoverGuard = document.getElementById("setHoverGuard");
  const setHoverGuardScope = document.getElementById("setHoverGuardScope");
  const setDefaultMode = document.getElementById("setDefaultMode");
  const setProtectOneTime = document.getElementById("setProtectOneTime");
  const setScanExternalJs = document.getElementById("setScanExternalJs");
  const setEnableReputation = document.getElementById("setEnableReputation");
  const allowlistForm = document.getElementById("allowlistForm");
  const allowlistInput = document.getElementById("allowlistInput");
  const allowlistCount = document.getElementById("allowlistCount");
  const allowlistContainer = document.getElementById("allowlistContainer");
  const blocklistForm = document.getElementById("blocklistForm");
  const blocklistInput = document.getElementById("blocklistInput");
  const blocklistCount = document.getElementById("blocklistCount");
  const blocklistContainer = document.getElementById("blocklistContainer");
  const customBrandForm = document.getElementById("customBrandForm");
  const customBrandNameInput = document.getElementById("customBrandNameInput");
  const customBrandDomainsInput = document.getElementById("customBrandDomainsInput");
  const customBrandsCount = document.getElementById("customBrandsCount");
  const customBrandsContainer = document.getElementById("customBrandsContainer");
  const exportRulesBtn = document.getElementById("exportRulesBtn");
  const importRulesMode = document.getElementById("importRulesMode");
  const importRulesFileInput = document.getElementById("importRulesFileInput");
  const importRulesBtn = document.getElementById("importRulesBtn");
  const settingsFeedsGrid = document.getElementById("settingsFeedsGrid");
  const settingsRefreshFeedsBtn = document.getElementById("settingsRefreshFeedsBtn");
  const engineWizardCard = document.getElementById("settings-engine");
  const engineWizardStatusBadge = document.getElementById("engineWizardStatusBadge");
  const engineReconnectBtn = document.getElementById("engineReconnectBtn");
  const engineChecklistGrid = document.getElementById("engineChecklistGrid");
  const engineTroubleshootBox = document.getElementById("engineTroubleshootBox");
  const engineTroubleshootTitle = document.getElementById("engineTroubleshootTitle");
  const engineTroubleshootDesc = document.getElementById("engineTroubleshootDesc");
  const engineInstallCmd = document.getElementById("engineInstallCmd");
  const engineCopyInstallBtn = document.getElementById("engineCopyInstallBtn");
  const engineDoctorDetails = document.getElementById("engineDoctorDetails");
  const engineDoctorCmd = document.getElementById("engineDoctorCmd");
  const engineCopyDoctorBtn = document.getElementById("engineCopyDoctorBtn");
  const accelRecheckBtn = document.getElementById("accelRecheckBtn");
  const accelAiodnsBadge = document.getElementById("accelAiodnsBadge");
  const accelAiodnsMeta = document.getElementById("accelAiodnsMeta");
  const installAiodnsBtn = document.getElementById("installAiodnsBtn");
  const accelPlaywrightBadge = document.getElementById("accelPlaywrightBadge");
  const accelPlaywrightMeta = document.getElementById("accelPlaywrightMeta");
  const installPlaywrightBtn = document.getElementById("installPlaywrightBtn");
  const accelAutoBar = document.getElementById("accelAutoBar");
  const installAllAccelBtn = document.getElementById("installAllAccelBtn");
  const accelInstallPathCode = document.getElementById("accelInstallPathCode");
  const accelAllReadyBanner = document.getElementById("accelAllReadyBanner");
  const accelReadyDetails = document.getElementById("accelReadyDetails");
  const accelProgressPanel = document.getElementById("accelProgressPanel");
  const accelProgressLabel = document.getElementById("accelProgressLabel");
  const accelProgressPct = document.getElementById("accelProgressPct");
  const accelProgressFill = document.getElementById("accelProgressFill");
  const cancelAccelInstallBtn = document.getElementById("cancelAccelInstallBtn");
  const accelErrorText = document.getElementById("accelErrorText");
  const accelLogDetails = document.getElementById("accelLogDetails");
  const accelLogPre = document.getElementById("accelLogPre");
  const accelPythonPath = document.getElementById("accelPythonPath");
  const accelManagedPath = document.getElementById("accelManagedPath");
  const accelDefaultCachePath = document.getElementById("accelDefaultCachePath");
  const accelCmdAll = document.getElementById("accelCmdAll");
  const accelCmdAiodns = document.getElementById("accelCmdAiodns");
  const accelCmdPlaywright = document.getElementById("accelCmdPlaywright");
  const accelCopyBtns = Array.from(document.querySelectorAll(".accel-copy-btn"));
  const settingsVersionText = document.getElementById("settingsVersionText");
  const settingsDataDirText = document.getElementById("settingsDataDirText");
  const apiKeysReputationHint = document.getElementById("apiKeysReputationHint");
  const apiKeysList = document.getElementById("apiKeysList");
  const clearExtCacheBtn = document.getElementById("clearExtCacheBtn");
  const settingsClearHistoryBtn = document.getElementById("settingsClearHistoryBtn");
  const resetDefaultsBtn = document.getElementById("resetDefaultsBtn");

  const DEFAULT_SETTINGS = {
    autoGuardEnabled: false,
    hoverGuardEnabled: false,
    hoverGuardScope: "mail_messengers",
    defaultScanMode: "smart",
    protectOneTimeLinks: true,
    scanExternalScripts: true,
    enableReputation: true,
  };

  let appSettings = { ...DEFAULT_SETTINGS };
  let currentReport = null;
  let cachedHistoryItems = [];
  let historyFilter = "all";
  let lastHealthInfo = null;
  let lastApiKeysStatus = {};
  let feedPollTimer = null;
  let toastTimer = null;

  const {
    VERDICT_COPY,
    FEED_DISPLAY_NAMES,
    formatRelativeTime,
    formatBytes,
  } = globalThis.UrlCheckerFormatters;

  const reportRenderer = globalThis.UrlCheckerReportRenderer.createReportRenderer({
    formatters: globalThis.UrlCheckerFormatters,
    els: {
      welcomeState,
      loadingState,
      reportContainer,
      verdictBanner,
      verdictEmoji,
      verdictHeadline,
      verdictAdvice,
      scoreChip,
      reportTargetUrl,
      trustFacts,
      openSafeLinkBtn,
      fetchErrorBanner,
      checksSection,
      checksSummaryBadges,
      checksActiveGrid,
      checksSkippedDetails,
      checksSkippedSummary,
      checksSkippedList,
      checksConfigHint,
      findingsHeading,
      findingsList,
      reportFinalUrl,
      metricHttpIp,
      metricPasswords,
      metricScripts,
      redirectChainList,
    },
  });

  function showSettingsToast(message = "✓ Настройки сохранены") {
    settingsToast.textContent = message;
    settingsToast.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      settingsToast.hidden = true;
    }, 2000);
  }

  function showView(viewName, updateHash = true) {
    const isSettings = viewName === "settings";
    scannerView.hidden = isSettings;
    settingsView.hidden = !isSettings;
    openSettingsBtn.textContent = isSettings ? "← К проверке" : "⚙️ Настройки";
    if (updateHash) {
      const targetHash = isSettings ? "#settings" : "";
      if (window.location.hash !== targetHash) {
        history.pushState(null, "", targetHash || window.location.pathname + window.location.search);
      }
    }
    if (isSettings) {
      renderSettingsFeedsAndSystem();
      renderAllowlist();
      renderApiKeys();
    }
  }

  function switchSettingsSection(sectionName) {
    for (const btn of settingsNavBtns) {
      const isActive = btn.dataset.section === sectionName;
      btn.dataset.active = isActive ? "true" : "false";
      if (isActive) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    }
    for (const panel of settingsSections) {
      panel.hidden = panel.dataset.sectionPanel !== sectionName;
    }
    if (sectionName === "feeds") {
      refreshApiKeysStatus();
    }
  }

  async function callNative(action, payload = {}) {
    const resp = await chrome.runtime.sendMessage({
      type: "URL_CHECKER_NATIVE_CALL",
      action,
      payload,
    });
    if (!resp?.ok) {
      throw new Error(resp?.error || "Не удалось связаться с локальным движком.");
    }
    return resp.data;
  }

  function isLiteMode() {
    return lastHealthInfo?.engine_mode === "lite";
  }

  function showSetupHint(errMsg) {
    setupBanner.hidden = false;
    setupBanner.dataset.tone = "warn";
    setupBanner.textContent =
      `${errMsg} — Выполните один раз в терминале: python3 install_native_host.py ${chrome.runtime.id}`;
    apiStatusBadge.dataset.state = "error";
    apiStatusText.textContent = "Требуется настройка";
  }

  function showLiteBanner(brandsCount = 0) {
    setupBanner.hidden = false;
    setupBanner.dataset.tone = "lite";
    setupBanner.replaceChildren();

    const textWrap = document.createElement("span");
    textWrap.className = "setup-banner-text";
    textWrap.textContent =
      `⚡ Активен автономный Lite-режим (в браузере, встроенные бренды: ${brandsCount}). ` +
      `Для RDAP, фидов угроз и песочницы Playwright подключите Deep Engine.`;

    const reconnectBtn = document.createElement("button");
    reconnectBtn.type = "button";
    reconnectBtn.className = "btn btn-secondary btn-sm";
    reconnectBtn.textContent = "Переподключить Deep Engine";
    reconnectBtn.addEventListener("click", async () => {
      reconnectBtn.disabled = true;
      reconnectBtn.textContent = "Подключение...";
      try {
        const h = await callNative("health", { force_reconnect: true });
        if (h?.engine_mode === "deep") {
          showSettingsToast("✓ Deep Engine подключён");
          await refreshHealth();
          await refreshApiKeysStatus();
          await loadDemos();
          await loadHistory();
          await loadMetrics();
        } else {
          showSettingsToast("Deep Engine не найден. Установите Native Host.");
          reconnectBtn.disabled = false;
          reconnectBtn.textContent = "Переподключить Deep Engine";
        }
      } catch (_err) {
        showSettingsToast("Не удалось подключиться к Deep Engine");
        reconnectBtn.disabled = false;
        reconnectBtn.textContent = "Переподключить Deep Engine";
      }
    });

    const wizardBtn = document.createElement("button");
    wizardBtn.type = "button";
    wizardBtn.className = "btn btn-ghost btn-sm";
    wizardBtn.textContent = "Мастер подключения →";
    wizardBtn.addEventListener("click", () => {
      openSettingsEngineWizard(true);
    });

    setupBanner.append(textWrap, reconnectBtn, wizardBtn);
  }

  function openSettingsEngineWizard(updateHash = true) {
    showView("settings", false);
    switchSettingsSection("feeds");
    if (updateHash && window.location.hash !== "#settings-engine") {
      history.pushState(null, "", "#settings-engine");
    }
    engineWizardCard?.scrollIntoView?.({ behavior: "smooth", block: "start" });
  }

  function hideSetupHint() {
    setupBanner.hidden = true;
    delete setupBanner.dataset.tone;
  }

  function updateFeedProgressUI(feeds) {
    const inProgress = Boolean(feeds?.refresh_in_progress);
    const prog = feeds?.progress || {};

    if (!inProgress) {
      feedProgressBanner.hidden = true;
      if (feedPollTimer) {
        clearTimeout(feedPollTimer);
        feedPollTimer = null;
      }
      return;
    }

    feedProgressBanner.hidden = false;
    const feedTitle = FEED_DISPLAY_NAMES[prog.feed] || prog.feed || "баз угроз";
    const stepStr = prog.steps_total ? ` (${prog.step}/${prog.steps_total})` : "";
    feedProgressLabel.textContent = `Обновление базы ${feedTitle}${stepStr}...`;

    const dl = Number(prog.bytes_downloaded || 0);
    const tot = Number(prog.bytes_total || 0);
    if (tot > 0) {
      const pct = Math.min(100, Math.max(4, Math.round((dl / tot) * 100)));
      feedProgressBytes.textContent = `${formatBytes(dl)} / ${formatBytes(tot)} (${pct}%)`;
      feedProgressFill.dataset.indeterminate = "false";
      feedProgressFill.style.width = `${pct}%`;
    } else {
      feedProgressBytes.textContent = dl > 0 ? `Скачано: ${formatBytes(dl)}` : "Подключение...";
      feedProgressFill.dataset.indeterminate = "true";
      feedProgressFill.style.width = "";
    }

    if (!feedPollTimer) {
      feedPollTimer = setTimeout(async () => {
        feedPollTimer = null;
        await refreshHealth();
        await loadMetrics();
      }, 600);
    }
  }

  async function refreshApiKeysStatus() {
    try {
      const statusMap = await callNative("get_api_keys_status");
      if (statusMap && typeof statusMap === "object") {
        lastApiKeysStatus = statusMap;
      }
    } catch (_err) {
      // Keep last known status
    }
    renderSettingsFeedsAndSystem();
  }

  const settingsViewCtrl = globalThis.UrlCheckerSettingsView.createSettingsView({
    els: {
      engineWizardCard,
      engineWizardStatusBadge,
      engineReconnectBtn,
      engineChecklistGrid,
      engineTroubleshootBox,
      engineTroubleshootTitle,
      engineTroubleshootDesc,
      engineInstallCmd,
      engineDoctorDetails,
      engineDoctorCmd,
      settingsFeedsGrid,
      settingsVersionText,
      settingsDataDirText,
      allowlistCount,
      allowlistContainer,
      blocklistCount,
      blocklistContainer,
      customBrandsCount,
      customBrandsContainer,
      apiKeysReputationHint,
      apiKeysList,
      accelAiodnsBadge,
      accelAiodnsMeta,
      installAiodnsBtn,
      accelPlaywrightBadge,
      accelPlaywrightMeta,
      installPlaywrightBtn,
      accelAutoBar,
      installAllAccelBtn,
      accelInstallPathCode,
      accelAllReadyBanner,
      accelReadyDetails,
      accelProgressPanel,
      accelProgressLabel,
      accelProgressPct,
      accelProgressFill,
      cancelAccelInstallBtn,
      accelErrorText,
      accelLogDetails,
      accelLogPre,
      accelPythonPath,
      accelManagedPath,
      accelDefaultCachePath,
      accelCmdAll,
      accelCmdAiodns,
      accelCmdPlaywright,
    },
    callNative,
    formatters: globalThis.UrlCheckerFormatters,
    getState: () => ({ lastHealthInfo, lastApiKeysStatus, appSettings }),
    setLastApiKeysStatus: (st) => {
      lastApiKeysStatus = st;
    },
    showToast: showSettingsToast,
    showSetupHint,
    refreshHealth,
    loadMetrics,
  });

  const {
    reconnectDeepEngine,
    renderSettingsFeedsAndSystem,
    renderAcceleratorsUI,
    renderAllowlist,
    addAllowlistDomain,
    addBlocklistDomain,
    addCustomBrand,
    exportUserRulesJson,
    importUserRulesFile,
    renderApiKeys,
    startAcceleratorInstall,
    cancelAcceleratorInstall,
    resetAccelPollFailures,
  } = settingsViewCtrl;

  async function refreshHealth() {
    try {
      const h = await callNative("health");
      lastHealthInfo = h;

      if (h?.engine_mode === "lite") {
        feedProgressBanner.hidden = true;
        apiStatusBadge.dataset.state = "lite";
        apiStatusText.textContent = "Lite-режим";
        apiStatusBadge.title =
          `Автономный Lite-анализ в браузере • Встроенные бренды: ${h.brands_count || 0} • ` +
          `Фиды и Playwright требуют Deep Engine`;
        showLiteBanner(h.brands_count || 0);
        if (modeDeep?.parentElement) {
          modeDeep.parentElement.title = "Требуется Deep Engine (Playwright)";
        }
        if (deepRescanBtn) {
          deepRescanBtn.title = "Требуется Deep Engine (Playwright)";
        }
        renderSettingsFeedsAndSystem();
        return;
      }

      hideSetupHint();
      if (modeDeep?.parentElement) {
        modeDeep.parentElement.title =
          "Глубокая проверка в изолированном браузере Chromium без использования кэша";
      }
      if (deepRescanBtn) {
        deepRescanBtn.title = "Запустить глубокий анализ в Chromium";
      }

      const caps = h.capabilities || {};
      const feeds = caps.feeds || {};
      const threatsTotal =
        (feeds.openphish_count || 0) +
        (feeds.urlhaus_count || 0) +
        (feeds.threatfox_count || 0) +
        (feeds.scamsniffer_count || 0) +
        (feeds.metamask_count || 0);
      const staleList = Array.isArray(feeds.stale_feeds) ? feeds.stale_feeds : [];
      const inProgress = Boolean(feeds.refresh_in_progress);
      const prog = feeds.progress || {};

      updateFeedProgressUI(feeds);

      if (inProgress) {
        const dlText = prog.bytes_downloaded ? ` (${formatBytes(prog.bytes_downloaded)})` : "";
        apiStatusBadge.dataset.state = "ok";
        apiStatusText.textContent = `Обновление баз${dlText}`;
      } else if (feeds.tranco_count > 0 || threatsTotal > 0) {
        apiStatusBadge.dataset.state = "ok";
        apiStatusText.textContent = "Защита активна";
      } else {
        apiStatusBadge.dataset.state = "error";
        apiStatusText.textContent = "Базы не загружены";
      }

      const fallbackVer = chrome.runtime.getManifest?.().version || "";
      apiStatusBadge.title =
        `Движок v${h.version || fallbackVer} • DNS: ${caps.aiodns ? "aiodns" : "stdlib"} • ` +
        `Chromium: ${caps.playwright ? "активен" : "не установлен"} • ` +
        `Tranco: ${feeds.tranco_count || 0} • Базы угроз: ${threatsTotal}` +
        (staleList.length ? ` • Не обновились: ${staleList.join(", ")}` : "");

      renderSettingsFeedsAndSystem();
    } catch (err) {
      feedProgressBanner.hidden = true;
      showSetupHint(err.message);
    }
  }

  function renderReport(report) {
    currentReport = report;
    reportRenderer.renderReport(report);
  }

  async function runScan(urlToScan, forceDeep = false) {
    showView("scanner", false);
    urlInput.value = urlToScan;
    welcomeState.hidden = true;
    reportContainer.hidden = true;
    loadingState.hidden = false;

    try {
      const isDeepMode = forceDeep || Boolean(modeDeep?.checked);
      const isOneTime = Boolean(
        appSettings.protectOneTimeLinks &&
          globalThis.UrlCheckerUtils?.isOneTimeOrSensitiveUrl?.(urlToScan)
      );
      const report = await callNative("scan", {
        url: urlToScan,
        scan_external_scripts: Boolean(appSettings.scanExternalScripts),
        enable_reputation: Boolean(appSettings.enableReputation),
        enable_headless: isDeepMode && !isOneTime,
        force_rescan: isDeepMode,
        skip_network_fetch: isOneTime,
      });
      hideSetupHint();
      renderReport(report);
      await loadHistory();
      await loadMetrics();
    } catch (err) {
      loadingState.hidden = true;
      showSetupHint(err.message);
    }
  }

  function renderHistory() {
    historyList.replaceChildren();
    const filtered =
      historyFilter === "risky"
        ? cachedHistoryItems.filter((item) => item.verdict !== "SAFE")
        : cachedHistoryItems;

    if (!filtered.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent =
        historyFilter === "risky"
          ? "Опасных или подозрительных ссылок в истории нет."
          : "История проверок пока пуста.";
      historyList.appendChild(empty);
      return;
    }

    for (const item of filtered) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "history-item";

      const left = document.createElement("div");
      left.className = "history-left";

      const urlEl = document.createElement("div");
      urlEl.className = "history-url";
      urlEl.textContent = item.target_url;
      urlEl.title = item.target_url;

      const timeEl = document.createElement("div");
      timeEl.className = "history-time";
      timeEl.textContent = formatRelativeTime(item.timestamp);

      left.append(urlEl, timeEl);

      const badge = document.createElement("span");
      badge.className = "history-badge";
      badge.dataset.verdict = item.verdict;
      badge.textContent = (VERDICT_COPY[item.verdict] || VERDICT_COPY.UNKNOWN).short;

      btn.append(left, badge);
      btn.addEventListener("click", () => {
        urlInput.value = item.target_url;
        renderReport(item);
      });
      historyList.appendChild(btn);
    }
  }

  async function loadHistory() {
    try {
      cachedHistoryItems = await callNative("history", { limit: 30 });
      renderHistory();
    } catch (_err) {
      // Handled by refreshHealth banner
    }
  }

  async function loadMetrics() {
    try {
      const m = await callNative("metrics");
      telemetrySummary.replaceChildren();

      if (m?.engine_mode === "lite" || isLiteMode()) {
        const brandsCount = m?.brands_count || lastHealthInfo?.brands_count || 0;
        const liteRows = [
          `Режим: Lite (встроенные бренды: ${brandsCount}) • Фиды и Playwright требуют Deep Engine`,
          `Проверок в локальной истории: ${m?.total_scans ?? 0}`,
          `Среднее время ответа: ${m?.avg_duration_ms ?? 0} мс`,
        ];
        for (const text of liteRows) {
          const div = document.createElement("div");
          div.textContent = text;
          telemetrySummary.appendChild(div);
        }
        return;
      }

      const caps = lastHealthInfo?.capabilities || {};
      const feeds = caps.feeds || {};
      const staleList = Array.isArray(feeds.stale_feeds) ? feeds.stale_feeds : [];
      const errMap = feeds.last_errors || {};
      const errEntries = Object.entries(errMap).map(([k, v]) => `${k}: ${v}`);

      const onlineNames = [];
      if (lastApiKeysStatus?.urlscan_api_key?.configured) onlineNames.push("URLScan.io");
      if (lastApiKeysStatus?.virustotal_api_key?.configured) onlineNames.push("VirusTotal");
      if (lastApiKeysStatus?.google_safe_browsing_key?.configured) onlineNames.push("Safe Browsing");

      const rows = [
        `Проверок за сессию: ${m.total_scans} (из кэша: ${m.cached_hits})`,
        `Среднее время ответа: ${m.avg_duration_ms} мс`,
        `База известных сайтов (Tranco): ${feeds.tranco_count || 0}`,
        `Базы угроз (OpenPhish: ${feeds.openphish_count || 0} • URLhaus: ${feeds.urlhaus_count || 0} • ThreatFox: ${feeds.threatfox_count || 0} • ScamSniffer: ${feeds.scamsniffer_count || 0} • MetaMask: ${feeds.metamask_count || 0})`,
        ...(onlineNames.length
          ? [
              appSettings.enableReputation
                ? `Онлайн-базы (API): ${onlineNames.join(" • ")} ✓`
                : `Онлайн-базы (API): ${onlineNames.join(" • ")} (отключены в настройках)`,
            ]
          : []),
        feeds.refresh_in_progress
          ? "⏳ Идёт фоновое обновление баз..."
          : staleList.length
            ? `ℹ️ Не удалось обновить: ${staleList.join(", ")}${errEntries.length ? ` (${errEntries.join("; ")})` : ""}`
            : "✓ Все базы актуальны",
        `Ускорители: DNS ${caps.aiodns ? "aiodns ✓" : "stdlib"} • Chromium ${caps.playwright ? "✓" : "не установлен"}`,
      ];
      for (const text of rows) {
        const div = document.createElement("div");
        div.textContent = text;
        telemetrySummary.appendChild(div);
      }
    } catch (_err) {
      // Handled by refreshHealth banner
    }
  }

  async function loadDemos() {
    try {
      const demos = await callNative("demos");
      demoButtonsContainer.replaceChildren();
      for (const d of demos) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "demo-chip";
        btn.textContent = d.title;
        btn.title = d.description;
        btn.addEventListener("click", () => runScan(d.url, true));
        demoButtonsContainer.appendChild(btn);
      }
    } catch (_err) {
      // Handled by refreshHealth banner
    }
  }

  async function loadSettings() {
    const stored = await chrome.storage.local.get(Object.keys(DEFAULT_SETTINGS));
    appSettings = { ...DEFAULT_SETTINGS, ...stored };

    setAutoGuard.checked = Boolean(appSettings.autoGuardEnabled);
    if (setHoverGuard) {
      setHoverGuard.checked = Boolean(appSettings.hoverGuardEnabled);
    }
    if (setHoverGuardScope) {
      setHoverGuardScope.value = appSettings.hoverGuardScope === "all" ? "all" : "mail_messengers";
    }
    setDefaultMode.value = appSettings.defaultScanMode === "deep" ? "deep" : "smart";
    setProtectOneTime.checked = Boolean(appSettings.protectOneTimeLinks);
    setScanExternalJs.checked = Boolean(appSettings.scanExternalScripts);
    setEnableReputation.checked = Boolean(appSettings.enableReputation);

    if (appSettings.defaultScanMode === "deep") {
      modeDeep.checked = true;
    } else {
      modeSmart.checked = true;
    }
  }

  async function saveSettingsPatch(patch, toastMsg = "✓ Настройки сохранены") {
    appSettings = { ...appSettings, ...patch };
    await chrome.storage.local.set(patch);
    showSettingsToast(toastMsg);
  }

  // Навигация Дашборд <-> Настройки
  openSettingsBtn.addEventListener("click", () => {
    showView(settingsView.hidden ? "settings" : "scanner");
  });
  backToDashboardBtn.addEventListener("click", () => showView("scanner"));
  brandHomeBtn.addEventListener("click", () => showView("scanner"));
  if (checksOpenApiKeysBtn) {
    checksOpenApiKeysBtn.addEventListener("click", () => {
      showView("settings");
      switchSettingsSection("apikeys");
    });
  }

  window.addEventListener("hashchange", () => {
    if (window.location.hash === "#settings-engine") {
      openSettingsEngineWizard(false);
    } else if (window.location.hash === "#settings") {
      showView("settings", false);
    } else {
      showView("scanner", false);
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !settingsView.hidden) {
      showView("scanner");
    }
  });

  for (const btn of settingsNavBtns) {
    btn.addEventListener("click", () => switchSettingsSection(btn.dataset.section));
  }

  // Обработчики переключателей настроек (мгновенное автосохранение)
  setAutoGuard.addEventListener("change", async () => {
    const enabled = setAutoGuard.checked;
    let hostAccessGranted = true;
    if (enabled && chrome.permissions?.request) {
      try {
        hostAccessGranted = await chrome.permissions.request({
          origins: ["http://*/*", "https://*/*"]
        });
      } catch (_err) {
        hostAccessGranted = false;
      }
    }
    const toastMsg =
      enabled && !hostAccessGranted
        ? "✓ Автозащита DNR включена (без доступа к сайтам Runtime Guard неактивен)"
        : "✓ Настройки сохранены";
    await saveSettingsPatch({ autoGuardEnabled: enabled }, toastMsg);
  });

  if (setHoverGuard) {
    setHoverGuard.addEventListener("change", async () => {
      const enabled = setHoverGuard.checked;
      const scope = setHoverGuardScope?.value === "all" ? "all" : "mail_messengers";
      if (!enabled) {
        await saveSettingsPatch({ hoverGuardEnabled: false }, "✓ Pre-Click / Hover-щит отключён");
        return;
      }
      // Строго синхронный запрос разрешений внутри user gesture ДО любого await
      const reqFn = globalThis.UrlCheckerSettingsView?.requestHoverGuardPermissionInGesture;
      const permPromise =
        typeof reqFn === "function"
          ? reqFn(scope, chrome.permissions)
          : Promise.resolve(true);
      const granted = await permPromise;
      if (!granted) {
        setHoverGuard.checked = false;
        showSettingsToast("⚠ Доступ к выбранным сайтам не выдан — Hover-щит остался выключен");
        return;
      }
      await saveSettingsPatch(
        { hoverGuardEnabled: true, hoverGuardScope: scope },
        "✓ Pre-Click / Hover-щит включён"
      );
    });
  }

  if (setHoverGuardScope) {
    setHoverGuardScope.addEventListener("change", async () => {
      const nextScope = setHoverGuardScope.value === "all" ? "all" : "mail_messengers";
      const prevScope = appSettings.hoverGuardScope === "all" ? "all" : "mail_messengers";
      if (!setHoverGuard?.checked) {
        await saveSettingsPatch({ hoverGuardScope: nextScope });
        return;
      }
      const reqFn = globalThis.UrlCheckerSettingsView?.requestHoverGuardPermissionInGesture;
      const permPromise =
        typeof reqFn === "function"
          ? reqFn(nextScope, chrome.permissions)
          : Promise.resolve(true);
      const granted = await permPromise;
      if (!granted) {
        setHoverGuardScope.value = prevScope;
        showSettingsToast("⚠ Доступ не выдан — сохранён прежний охват Hover-щита");
        return;
      }
      await saveSettingsPatch(
        { hoverGuardScope: nextScope },
        nextScope === "all"
          ? "✓ Охват Hover-щита: все сайты"
          : "✓ Охват Hover-щита: почта и мессенджеры"
      );
    });
  }

  setDefaultMode.addEventListener("change", () => {
    const val = setDefaultMode.value === "deep" ? "deep" : "smart";
    if (val === "deep") modeDeep.checked = true;
    else modeSmart.checked = true;
    saveSettingsPatch({ defaultScanMode: val });
  });
  setProtectOneTime.addEventListener("change", () =>
    saveSettingsPatch({ protectOneTimeLinks: setProtectOneTime.checked })
  );
  setScanExternalJs.addEventListener("change", () =>
    saveSettingsPatch({ scanExternalScripts: setScanExternalJs.checked })
  );
  setEnableReputation.addEventListener("change", () => {
    if (apiKeysReputationHint) {
      apiKeysReputationHint.hidden = setEnableReputation.checked;
    }
    saveSettingsPatch({ enableReputation: setEnableReputation.checked });
    renderSettingsFeedsAndSystem();
    loadMetrics();
  });

  if (chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener(async (changes, area) => {
      if (area !== "local") return;
      try {
        const settingKeys = Object.keys(DEFAULT_SETTINGS);
        if (settingKeys.some((k) => k in changes)) {
          await loadSettings();
          if (apiKeysReputationHint) {
            apiKeysReputationHint.hidden = Boolean(appSettings.enableReputation);
          }
          renderSettingsFeedsAndSystem();
          await loadMetrics();
        }
        if ("userAllowlistDomains" in changes || "userRules" in changes) {
          await renderAllowlist();
        }
      } catch (_err) {
        // Ignore transient storage sync errors
      }
    });
  }

  allowlistForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = allowlistInput.value.trim();
    if (!raw) return;
    try {
      await addAllowlistDomain(raw);
      allowlistInput.value = "";
    } catch (err) {
      showSettingsToast(`⚠ ${err.message}`);
    }
  });

  blocklistForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = blocklistInput.value.trim();
    if (!raw) return;
    try {
      await addBlocklistDomain(raw);
      blocklistInput.value = "";
    } catch (err) {
      showSettingsToast(`⚠ ${err.message}`);
    }
  });

  customBrandForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const brandName = customBrandNameInput.value.trim();
    const domainsCsv = customBrandDomainsInput.value.trim();
    if (!brandName || !domainsCsv) return;
    try {
      await addCustomBrand(brandName, domainsCsv);
      customBrandNameInput.value = "";
      customBrandDomainsInput.value = "";
    } catch (err) {
      showSettingsToast(`⚠ ${err.message}`);
    }
  });

  exportRulesBtn?.addEventListener("click", async () => {
    try {
      await exportUserRulesJson();
    } catch (err) {
      showSettingsToast(`⚠ ${err.message}`);
    }
  });

  importRulesBtn?.addEventListener("click", () => {
    if (importRulesFileInput) {
      importRulesFileInput.value = "";
      importRulesFileInput.click();
    }
  });

  importRulesFileInput?.addEventListener("change", async () => {
    const file = importRulesFileInput.files?.[0];
    if (!file) return;
    const mode = importRulesMode?.value || "merge";
    try {
      await importUserRulesFile(file, mode);
    } catch (err) {
      showSettingsToast(`⚠ ${err.message}`);
    } finally {
      importRulesFileInput.value = "";
    }
  });

  async function triggerFeedRefresh() {
    try {
      await callNative("refresh_feeds");
      showSettingsToast("⏳ Обновление баз запущено");
      await refreshHealth();
      await refreshApiKeysStatus();
      await loadMetrics();
    } catch (err) {
      showSetupHint(err.message);
    }
  }

  refreshFeedsBtn.addEventListener("click", triggerFeedRefresh);
  settingsRefreshFeedsBtn.addEventListener("click", triggerFeedRefresh);

  engineReconnectBtn?.addEventListener("click", async () => {
    const h = await reconnectDeepEngine();
    if (h && h.engine_mode !== "lite") {
      await refreshApiKeysStatus();
      await loadDemos();
      await loadHistory();
    }
  });

  async function copyCommandFromEl(el, successMsg) {
    const text = el?.textContent?.trim();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showSettingsToast(successMsg);
    } catch (_err) {
      showSettingsToast("⚠ Не удалось скопировать — выделите текст вручную");
    }
  }

  engineCopyInstallBtn?.addEventListener("click", () =>
    copyCommandFromEl(engineInstallCmd, "✓ Команда установки скопирована")
  );
  engineCopyDoctorBtn?.addEventListener("click", () =>
    copyCommandFromEl(engineDoctorCmd, "✓ Команда диагностики скопирована")
  );

  installAllAccelBtn?.addEventListener("click", () => startAcceleratorInstall("all"));
  installAiodnsBtn?.addEventListener("click", () => startAcceleratorInstall("aiodns"));
  installPlaywrightBtn?.addEventListener("click", () => startAcceleratorInstall("playwright"));
  cancelAccelInstallBtn?.addEventListener("click", cancelAcceleratorInstall);
  accelRecheckBtn?.addEventListener("click", async () => {
    resetAccelPollFailures();
    await refreshHealth();
    showSettingsToast("✓ Состояние ускорителей обновлено");
  });

  for (const btn of accelCopyBtns) {
    btn.addEventListener("click", async () => {
      const targetId = btn.dataset.copyTarget;
      const el = targetId ? document.getElementById(targetId) : null;
      const text = el?.textContent?.trim();
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        showSettingsToast("✓ Команда скопирована в буфер");
      } catch (_err) {
        showSettingsToast("⚠ Не удалось скопировать — выделите текст вручную");
      }
    });
  }

  clearExtCacheBtn.addEventListener("click", async () => {
    await chrome.storage.local.remove("extensionScanCache");
    showSettingsToast("✓ Локальный кэш расширения очищен");
  });

  async function handleClearHistory() {
    try {
      await callNative("clear_history");
      await loadHistory();
      showSettingsToast("✓ История проверок очищена");
    } catch (err) {
      showSetupHint(err.message);
    }
  }

  clearHistoryBtn.addEventListener("click", handleClearHistory);
  settingsClearHistoryBtn.addEventListener("click", handleClearHistory);

  resetDefaultsBtn.addEventListener("click", async () => {
    await saveSettingsPatch({ ...DEFAULT_SETTINGS }, "✓ Настройки сброшены по умолчанию");
    await loadSettings();
  });

  // Обработчики главного сканера
  scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const target = urlInput.value.trim();
    if (target) runScan(target, false);
  });

  pasteAndScanBtn.addEventListener("click", async () => {
    try {
      const clipText = (await navigator.clipboard.readText()).trim();
      if (clipText) await runScan(clipText, false);
    } catch (_err) {
      urlInput.focus();
    }
  });

  deepRescanBtn.addEventListener("click", async () => {
    if (!currentReport?.target_url) return;
    if (isLiteMode()) {
      try {
        const h = await callNative("health", { force_reconnect: true });
        if (h?.engine_mode === "deep") {
          await refreshHealth();
          await runScan(currentReport.target_url, true);
          return;
        }
      } catch (_err) {
        // Still unavailable
      }
      showSettingsToast(
        `Требуется Deep Engine (Playwright). Выполните: python3 install_native_host.py ${chrome.runtime.id}`
      );
      return;
    }
    runScan(currentReport.target_url, true);
  });

  copyReportBtn.addEventListener("click", async () => {
    if (!currentReport) return;
    const copy = VERDICT_COPY[currentReport.verdict] || VERDICT_COPY.UNKNOWN;
    const lines = [
      `URL Checker: ${copy.emoji} ${copy.headline} (риск ${currentReport.risk_score}/100)`,
      `Ссылка: ${currentReport.target_url}`,
    ];
    if (currentReport.findings?.length) {
      lines.push(`Причины: ${currentReport.findings.slice(0, 3).map((f) => f.title).join("; ")}`);
    }
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      showSettingsToast("✓ Итог скопирован в буфер");
    } catch (_err) {
      // Ignore
    }
  });

  filterAllBtn.addEventListener("click", () => {
    historyFilter = "all";
    filterAllBtn.dataset.active = "true";
    filterAllBtn.setAttribute("aria-selected", "true");
    filterRiskyBtn.dataset.active = "false";
    filterRiskyBtn.setAttribute("aria-selected", "false");
    renderHistory();
  });

  filterRiskyBtn.addEventListener("click", () => {
    historyFilter = "risky";
    filterAllBtn.dataset.active = "false";
    filterAllBtn.setAttribute("aria-selected", "false");
    filterRiskyBtn.dataset.active = "true";
    filterRiskyBtn.setAttribute("aria-selected", "true");
    renderHistory();
  });

  async function initFromQueryParams() {
    const params = new URLSearchParams(window.location.search);
    const rawScanId = params.get("scan_id") || "";
    const rawUrlParam = params.get("url") || "";
    const isValidScanIdFn = globalThis.UrlCheckerUtils?.isValidScanId;
    const sanitizeUrlFn = globalThis.UrlCheckerUtils?.sanitizeHttpNavUrl;
    const scanId = typeof isValidScanIdFn === "function" && isValidScanIdFn(rawScanId) ? rawScanId : "";
    const urlParam = typeof sanitizeUrlFn === "function" ? sanitizeUrlFn(rawUrlParam) : "";

    if (window.location.hash === "#settings-engine") {
      openSettingsEngineWizard(false);
      return;
    }
    if (window.location.hash === "#settings") {
      showView("settings", false);
      return;
    }

    if (scanId) {
      try {
        const report = await callNative("get_scan", { scan_id: scanId });
        if (report) {
          urlInput.value = report.target_url;
          renderReport(report);
          return;
        }
      } catch (_err) {
        // Ignore missing scan_id
      }
    }
    if (urlParam) {
      await runScan(urlParam, false);
      if (params.get("unshorten_hint") === "1" && isLiteMode()) {
        showSettingsToast(
          "ℹ️ Подключите Deep Engine для серверного раскрытия коротких ссылок без перехода"
        );
      }
    }
  }

  (async () => {
    await loadSettings();
    await refreshHealth();
    await refreshApiKeysStatus();
    await loadDemos();
    await loadHistory();
    await loadMetrics();
    await renderAllowlist();
    await initFromQueryParams();
  })();
})();
