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
  const setDefaultMode = document.getElementById("setDefaultMode");
  const setProtectOneTime = document.getElementById("setProtectOneTime");
  const setScanExternalJs = document.getElementById("setScanExternalJs");
  const setEnableReputation = document.getElementById("setEnableReputation");
  const allowlistForm = document.getElementById("allowlistForm");
  const allowlistInput = document.getElementById("allowlistInput");
  const allowlistContainer = document.getElementById("allowlistContainer");
  const settingsFeedsGrid = document.getElementById("settingsFeedsGrid");
  const settingsRefreshFeedsBtn = document.getElementById("settingsRefreshFeedsBtn");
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
  let accelPollTimer = null;
  let accelPollFailures = 0;
  let wasAccelInstalling = false;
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

  function showSetupHint(errMsg) {
    setupBanner.hidden = false;
    setupBanner.textContent =
      `${errMsg} — Выполните один раз в терминале: python3 install_native_host.py ${chrome.runtime.id}`;
    apiStatusBadge.dataset.state = "error";
    apiStatusText.textContent = "Требуется настройка";
  }

  function hideSetupHint() {
    setupBanner.hidden = true;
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

  function renderSettingsFeedsAndSystem() {
    const caps = lastHealthInfo?.capabilities || {};
    const feeds = caps.feeds || {};
    const buildFeedCardsFn = globalThis.UrlCheckerUtils?.buildFeedCards;

    settingsFeedsGrid.replaceChildren();
    const cards = typeof buildFeedCardsFn === "function"
      ? buildFeedCardsFn({
          feeds,
          apiKeysStatus: lastApiKeysStatus,
          enableReputation: Boolean(appSettings.enableReputation),
          formatRelativeTime,
        })
      : [];

    for (const c of cards) {
      const card = document.createElement("div");
      card.className = "feed-stat-card";
      if (c.kind) card.dataset.kind = c.kind;
      if (c.state) card.dataset.state = c.state;
      const label = document.createElement("span");
      label.textContent = c.title;
      const val = document.createElement("strong");
      val.textContent = c.valueText;
      const sub = document.createElement("div");
      sub.className = "feed-stat-sub";
      sub.textContent = c.subText;
      card.append(label, val, sub);
      if (c.error) {
        const errEl = document.createElement("div");
        errEl.className = "feed-stat-err";
        errEl.textContent = `Ошибка: ${c.error}`;
        card.appendChild(errEl);
      }
      settingsFeedsGrid.appendChild(card);
    }

    renderAcceleratorsUI(caps.accelerators, caps);
    const extVer = chrome.runtime.getManifest?.().version || "";
    const engVer = lastHealthInfo?.version || extVer;
    if (settingsVersionText) {
      settingsVersionText.textContent = `Движок v${engVer} • Расширение v${extVer} (Native Messaging)`;
    }
    settingsDataDirText.textContent = feeds.data_dir || "~/Library/Application Support/URLChecker/data";
  }

  function formatAccelSourceLabel(source) {
    if (source === "managed") return "папка приложения";
    if (source === "system") return "системный Python";
    return "";
  }

  function stopAccelPolling() {
    if (accelPollTimer) {
      clearTimeout(accelPollTimer);
      accelPollTimer = null;
    }
  }

  function scheduleAccelPolling(delayMs = 1200) {
    if (accelPollTimer) return;
    accelPollTimer = setTimeout(async () => {
      accelPollTimer = null;
      try {
        const acc = await callNative("get_accelerators_status");
        accelPollFailures = 0;
        if (lastHealthInfo?.capabilities) {
          lastHealthInfo.capabilities.accelerators = acc;
          lastHealthInfo.capabilities.aiodns = Boolean(acc?.aiodns?.installed);
          lastHealthInfo.capabilities.playwright = Boolean(acc?.playwright?.installed);
        }
        renderAcceleratorsUI(acc, lastHealthInfo?.capabilities || {});
        if (!acc?.install?.in_progress) {
          await refreshHealth();
        }
      } catch (_err) {
        accelPollFailures += 1;
        if (accelPollFailures < 5) {
          scheduleAccelPolling(2000);
          return;
        }
        stopAccelPolling();
        wasAccelInstalling = false;
        if (accelErrorText) {
          accelErrorText.textContent =
            "Связь с установщиком временно прервалась (установка может продолжаться в фоне). Нажмите «🔄 Проверить» выше.";
          accelErrorText.hidden = false;
        }
        if (installAllAccelBtn) installAllAccelBtn.disabled = false;
        if (installAiodnsBtn) installAiodnsBtn.disabled = false;
        if (installPlaywrightBtn) installPlaywrightBtn.disabled = false;
      }
    }, delayMs);
  }

  function renderAcceleratorsUI(accData, capsFallback = {}) {
    if (!accelAiodnsBadge || !accelPlaywrightBadge) return;

    const aiodns = accData?.aiodns || { installed: Boolean(capsFallback.aiodns), source: null };
    const pw = accData?.playwright || {
      installed: Boolean(capsFallback.playwright),
      package_installed: Boolean(capsFallback.playwright),
      chromium_installed: Boolean(capsFallback.playwright),
      source: null,
    };
    const paths = accData?.paths || {};
    const cmds = accData?.manual_commands || {};
    const inst = accData?.install || { in_progress: false, stage: "idle", percent: 0, log_tail: [] };

    const aiodnsOk = Boolean(aiodns.installed);
    const pwOk = Boolean(pw.installed);
    const pwPartial = Boolean(pw.package_installed && !pw.chromium_installed);
    const inProgress = Boolean(inst.in_progress);

    // Карточка 1: aiodns
    accelAiodnsBadge.dataset.state = aiodnsOk ? "ready" : "missing";
    accelAiodnsBadge.textContent = aiodnsOk ? "✓ Активен" : "Базовый DNS";
    const aiodnsSrc = formatAccelSourceLabel(aiodns.source);
    accelAiodnsMeta.textContent = aiodnsOk
      ? `Установлен${aiodnsSrc ? ` (${aiodnsSrc})` : ""}`
      : "~2 МБ • Python-библиотека";
    installAiodnsBtn.hidden = aiodnsOk;
    installAiodnsBtn.disabled = inProgress;

    // Карточка 2: Playwright Chromium
    if (pwOk) {
      accelPlaywrightBadge.dataset.state = "ready";
      accelPlaywrightBadge.textContent = "✓ Активен";
      const pwSrc = formatAccelSourceLabel(pw.source);
      accelPlaywrightMeta.textContent = `Установлен${pwSrc ? ` (${pwSrc})` : ""}`;
    } else if (pwPartial) {
      accelPlaywrightBadge.dataset.state = "partial";
      accelPlaywrightBadge.textContent = "Нужен Chromium";
      accelPlaywrightMeta.textContent = "Пакет Playwright найден • осталось скачать Chromium (~180–250 МБ)";
    } else {
      accelPlaywrightBadge.dataset.state = "missing";
      accelPlaywrightBadge.textContent = "Не установлен";
      accelPlaywrightMeta.textContent = "~180–250 МБ • отдельная копия Chromium";
    }
    installPlaywrightBtn.hidden = pwOk;
    installPlaywrightBtn.disabled = inProgress;
    installPlaywrightBtn.textContent = pwPartial ? "⬇️ Скачать Chromium" : "⬇️ Установить Chromium";

    // Главная панель автоустановки vs баннер «Всё готово»
    const bothReady = aiodnsOk && pwOk;
    accelAutoBar.hidden = bothReady;
    accelAllReadyBanner.hidden = !bothReady;
    if (!bothReady) {
      installAllAccelBtn.disabled = inProgress;
      if (!aiodnsOk && !pwOk) {
        installAllAccelBtn.textContent = inProgress
          ? "⏳ Идёт установка..."
          : "⬇️ Установить aiodns и Chromium автоматически";
      } else if (!aiodnsOk) {
        installAllAccelBtn.textContent = inProgress
          ? "⏳ Установка aiodns..."
          : "⬇️ Установить aiodns автоматически";
      } else {
        installAllAccelBtn.textContent = inProgress
          ? "⏳ Установка Chromium..."
          : pwPartial
            ? "⬇️ Скачать Playwright Chromium автоматически"
            : "⬇️ Установить Playwright Chromium автоматически";
      }
    } else if (accelReadyDetails) {
      const sources = [];
      if (aiodns.source) sources.push(`aiodns: ${formatAccelSourceLabel(aiodns.source)}`);
      if (pw.source) sources.push(`Chromium: ${formatAccelSourceLabel(pw.source)}`);
      accelReadyDetails.textContent = sources.length ? `(${sources.join(" • ")})` : "";
    }

    // Пути и команды для ручной установки
    if (paths.accelerators_dir) {
      accelInstallPathCode.textContent = paths.accelerators_dir;
      accelManagedPath.textContent = paths.accelerators_dir;
    }
    if (paths.python_executable) {
      accelPythonPath.textContent = paths.python_executable;
    }
    if (paths.default_playwright_cache) {
      accelDefaultCachePath.textContent = paths.default_playwright_cache;
    }
    if (cmds.all) accelCmdAll.textContent = cmds.all;
    if (cmds.aiodns) accelCmdAiodns.textContent = cmds.aiodns;
    if (cmds.playwright) accelCmdPlaywright.textContent = cmds.playwright;

    // Панель прогресса установки
    const showProgress =
      inProgress || inst.stage === "error" || inst.stage === "cancelled" || (inst.stage === "done" && wasAccelInstalling);
    accelProgressPanel.hidden = !showProgress;
    if (showProgress) {
      const pct = Math.max(0, Math.min(100, Number(inst.percent) || 0));
      accelProgressLabel.textContent = inst.stage_label || (inProgress ? "Установка..." : "Готово");
      accelProgressPct.textContent = inst.stage === "error" ? "Ошибка" : inst.stage === "cancelled" ? "Отменено" : `${pct}%`;
      if (inProgress && pct <= 12) {
        accelProgressFill.dataset.indeterminate = "true";
        accelProgressFill.style.width = "";
      } else {
        accelProgressFill.dataset.indeterminate = "false";
        accelProgressFill.style.width = `${pct}%`;
      }
      cancelAccelInstallBtn.hidden = !inProgress;
      cancelAccelInstallBtn.disabled = inst.stage === "cancelling";

      if (inst.error) {
        accelErrorText.textContent = inst.error;
        accelErrorText.hidden = false;
      } else {
        accelErrorText.hidden = true;
      }

      const logs = Array.isArray(inst.log_tail) ? inst.log_tail : [];
      if (logs.length > 0) {
        accelLogDetails.hidden = false;
        accelLogPre.textContent = logs.join("\n");
        accelLogPre.scrollTop = accelLogPre.scrollHeight;
      } else {
        accelLogDetails.hidden = true;
      }
    }

    // Управление поллингом и тост по завершении
    if (inProgress) {
      wasAccelInstalling = true;
      scheduleAccelPolling();
    } else {
      stopAccelPolling();
      if (wasAccelInstalling) {
        wasAccelInstalling = false;
        if (inst.stage === "done") {
          showSettingsToast("✅ Ускорители установлены и сразу активированы");
        } else if (inst.stage === "cancelled") {
          showSettingsToast("Установка ускорителей отменена");
        } else if (inst.stage === "error") {
          showSettingsToast("⚠ Не удалось установить ускорители — см. журнал");
        }
      }
    }
  }

  async function refreshHealth() {
    try {
      const h = await callNative("health");
      lastHealthInfo = h;
      hideSetupHint();

      const caps = h.capabilities || {};
      const feeds = caps.feeds || {};
      const threatsTotal =
        (feeds.openphish_count || 0) + (feeds.urlhaus_count || 0) + (feeds.metamask_count || 0);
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
        `Базы угроз (OpenPhish: ${feeds.openphish_count || 0} • URLhaus: ${feeds.urlhaus_count || 0} • MetaMask: ${feeds.metamask_count || 0})`,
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

  async function renderAllowlist() {
    const { userAllowlistDomains = [] } = await chrome.storage.local.get("userAllowlistDomains");
    allowlistContainer.replaceChildren();
    if (!userAllowlistDomains.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "Список исключений пуст. Добавьте доверенные рабочие или личные домены выше.";
      allowlistContainer.appendChild(empty);
      return;
    }
    for (const dom of userAllowlistDomains) {
      const row = document.createElement("div");
      row.className = "allowlist-row";

      const label = document.createElement("span");
      label.className = "allowlist-domain";
      label.textContent = dom;

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-ghost btn-sm";
      delBtn.textContent = "Удалить";
      delBtn.addEventListener("click", async () => {
        const next = userAllowlistDomains.filter((d) => d !== dom);
        await chrome.storage.local.set({ userAllowlistDomains: next });
        await renderAllowlist();
        showSettingsToast(`Удалено из исключений: ${dom}`);
      });

      row.append(label, delBtn);
      allowlistContainer.appendChild(row);
    }
  }

  const API_KEY_CATALOG = [
    {
      id: "virustotal_api_key",
      title: "VirusTotal API v3",
      desc: "Пассивная проверка домена по 70+ антивирусам. Лимиты бесплатного API (4/мин, 500/день, 15.5K/мес) соблюдаются автоматически + кэш 6 ч.",
      placeholder: "Вставьте VirusTotal API Key...",
    },
    {
      id: "google_safe_browsing_key",
      title: "Google Safe Browsing v4",
      desc: "Проверка URL по базе угроз Google (query-параметры вырезаются перед отправкой).",
      placeholder: "Вставьте Google Safe Browsing Key...",
    },
    {
      id: "urlscan_api_key",
      title: "URLScan.io API Key",
      desc: "Повышает лимиты пассивного поиска по доменам (120/мин, 1000/час, 1000/день, кэш 6 ч). Без ключа базовый поиск уже работает; у новых аккаунтов URLScan действует антиспам-карантин 1–7 дней перед выпуском ключа.",
      placeholder: "Вставьте URLScan API Key...",
    },
    {
      id: "urlhaus_auth_key",
      title: "URLhaus Auth-Key (abuse.ch)",
      desc: "Бесплатный личный Auth-Key с auth.abuse.ch — загружает официальный дамп recent.csv (лимит платформы: не чаще 1 раза в 5 мин).",
      placeholder: "Вставьте abuse.ch Auth-Key...",
    },
  ];

  async function renderApiKeys() {
    if (apiKeysReputationHint) {
      apiKeysReputationHint.hidden = Boolean(appSettings.enableReputation);
    }
    let statusMap = {};
    try {
      statusMap = await callNative("get_api_keys_status");
    } catch (_err) {
      statusMap = {};
    }
    lastApiKeysStatus = statusMap;
    renderSettingsFeedsAndSystem();

    apiKeysList.replaceChildren();
    for (const item of API_KEY_CATALOG) {
      const st = statusMap[item.id] || { configured: false, masked: "", source: "none" };
      const card = document.createElement("div");
      card.className = "apikey-card";

      const header = document.createElement("div");
      header.className = "apikey-header";

      const title = document.createElement("div");
      title.className = "setting-title";
      title.textContent = item.title;

      const badge = document.createElement("span");
      badge.className = "apikey-status";
      badge.dataset.configured = st.configured ? "true" : "false";
      badge.textContent = st.configured
        ? `Подключён (${st.masked}${st.source === "env" ? ", env" : ""})`
        : "Не задан";

      header.append(title, badge);

      const desc = document.createElement("div");
      desc.className = "setting-desc";
      desc.textContent = item.desc;

      let quotaEl = null;
      if (item.id === "virustotal_api_key" && st.quota && typeof st.quota === "object") {
        const q = st.quota;
        quotaEl = document.createElement("div");
        quotaEl.className = "setting-desc";
        const cdNote = q.cooldown_remaining_sec > 0 ? ` · пауза ${q.cooldown_remaining_sec}с` : "";
        quotaEl.textContent = `Квота: ${q.minute_used}/${q.minute_limit} мин · ${q.day_used}/${q.day_limit} день · ${q.month_used}/${q.month_limit} мес${cdNote}`;
      } else if (item.id === "urlscan_api_key" && st.quota && typeof st.quota === "object") {
        const q = st.quota;
        quotaEl = document.createElement("div");
        quotaEl.className = "setting-desc";
        const cdNote = q.cooldown_remaining_sec > 0 ? ` · пауза ${q.cooldown_remaining_sec}с` : "";
        quotaEl.textContent = `Квота Search: ${q.minute_used}/${q.minute_limit} мин · ${q.hour_used}/${q.hour_limit} час · ${q.day_used}/${q.day_limit} день${cdNote}`;
      }

      const form = document.createElement("form");
      form.className = "apikey-form";
      form.autocomplete = "off";

      const input = document.createElement("input");
      input.type = "password";
      input.className = "url-input";
      input.placeholder = st.configured ? "Введите новый ключ для замены..." : item.placeholder;

      const saveBtn = document.createElement("button");
      saveBtn.type = "submit";
      saveBtn.className = "btn btn-primary btn-sm";
      saveBtn.textContent = "Сохранить";

      form.append(input, saveBtn);

      if (
        (item.id === "google_safe_browsing_key" ||
          item.id === "virustotal_api_key" ||
          item.id === "urlscan_api_key") &&
        st.configured
      ) {
        const testBtn = document.createElement("button");
        testBtn.type = "button";
        testBtn.className = "btn btn-secondary btn-sm";
        testBtn.textContent = "Проверить";
        testBtn.addEventListener("click", async () => {
          testBtn.disabled = true;
          testBtn.textContent = "Проверка...";
          try {
            const res = await callNative("test_api_key", { key_id: item.id });
            showSettingsToast(res.valid ? `✓ ${res.message}` : `⚠️ ${res.message}`);
            if (item.id === "virustotal_api_key" || item.id === "urlscan_api_key") {
              await renderApiKeys();
            }
          } catch (err) {
            showSetupHint(err.message);
          } finally {
            testBtn.disabled = false;
            testBtn.textContent = "Проверить";
          }
        });
        form.appendChild(testBtn);
      }

      if (st.configured && st.source === "file") {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-ghost btn-sm";
        delBtn.textContent = "Удалить";
        delBtn.addEventListener("click", async () => {
          try {
            await callNative("delete_api_key", { key_id: item.id });
            showSettingsToast(`Ключ ${item.title} удалён`);
            await renderApiKeys();
            await loadMetrics();
          } catch (err) {
            showSetupHint(err.message);
          }
        });
        form.appendChild(delBtn);
      }

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const val = input.value.trim();
        if (!val) return;
        try {
          await callNative("set_api_key", { key_id: item.id, value: val });
          input.value = "";
          showSettingsToast(`✓ Ключ ${item.title} сохранён (0600)`);
          await renderApiKeys();
          await refreshHealth();
          await loadMetrics();
        } catch (err) {
          showSetupHint(err.message);
        }
      });

      if (quotaEl) {
        card.append(header, desc, quotaEl, form);
      } else {
        card.append(header, desc, form);
      }
      apiKeysList.appendChild(card);
    }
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
    showView(window.location.hash === "#settings" ? "settings" : "scanner", false);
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
        if ("userAllowlistDomains" in changes) {
          await renderAllowlist();
        }
      } catch (_err) {
        // Ignore transient storage sync errors
      }
    });
  }

  allowlistForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = allowlistInput.value
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .split("/")[0]
      .replace(/^\.+|\.+$/g, "");
    if (!raw || !raw.includes(".")) return;
    const { userAllowlistDomains = [] } = await chrome.storage.local.get("userAllowlistDomains");
    if (!userAllowlistDomains.includes(raw)) {
      await chrome.storage.local.set({ userAllowlistDomains: [...userAllowlistDomains, raw].slice(-100) });
      showSettingsToast(`Добавлено в исключения: ${raw}`);
    }
    allowlistInput.value = "";
    await renderAllowlist();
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

  async function startAcceleratorInstall(target) {
    try {
      wasAccelInstalling = true;
      const res = await callNative("install_accelerators", { target });
      if (res?.accelerators) {
        renderAcceleratorsUI(res.accelerators, lastHealthInfo?.capabilities || {});
      }
      if (res?.started) {
        showSettingsToast("⏳ Установка ускорителей запущена");
      }
    } catch (err) {
      wasAccelInstalling = false;
      showSettingsToast(`⚠ Ошибка: ${err.message}`);
    }
  }

  async function cancelAcceleratorInstall() {
    try {
      const res = await callNative("cancel_accelerators_install");
      if (res?.accelerators) {
        renderAcceleratorsUI(res.accelerators, lastHealthInfo?.capabilities || {});
      }
    } catch (err) {
      showSettingsToast(`⚠ Не удалось отменить: ${err.message}`);
    }
  }

  installAllAccelBtn?.addEventListener("click", () => startAcceleratorInstall("all"));
  installAiodnsBtn?.addEventListener("click", () => startAcceleratorInstall("aiodns"));
  installPlaywrightBtn?.addEventListener("click", () => startAcceleratorInstall("playwright"));
  cancelAccelInstallBtn?.addEventListener("click", cancelAcceleratorInstall);
  accelRecheckBtn?.addEventListener("click", async () => {
    accelPollFailures = 0;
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

  deepRescanBtn.addEventListener("click", () => {
    if (currentReport?.target_url) runScan(currentReport.target_url, true);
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
    const scanId = params.get("scan_id");
    const urlParam = params.get("url");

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
