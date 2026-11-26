/**
 * Settings View controller (Feeds status, Accelerators installer, Allowlist, API keys)
 * Loaded via <script src="ui/settings_view.js" defer> in dashboard.html.
 */
(function initSettingsView(root) {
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
      title: "abuse.ch Auth-Key (URLhaus + ThreatFox)",
      desc: "Единый бесплатный Auth-Key с auth.abuse.ch — загружает официальные базы URLhaus (recent.csv) и ThreatFox IOC v1 (лимит платформы: не чаще 1 раза в 5 мин).",
      placeholder: "Вставьте abuse.ch Auth-Key...",
    },
  ];

  const HOVER_GUARD_MAIL_ORIGINS = [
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
    "https://vk.ru/*",
  ];

  const HOVER_GUARD_ALL_ORIGINS = ["http://*/*", "https://*/*"];

  function getHoverGuardOriginsForScope(scope) {
    return scope === "all" ? [...HOVER_GUARD_ALL_ORIGINS] : [...HOVER_GUARD_MAIL_ORIGINS];
  }

  /**
   * Вызывает chrome.permissions.request СТРОГО синхронно в текущем тике user gesture
   * (без какого-либо await до вызова API, чтобы Chrome не сбросил флаг user gesture).
   */
  function requestHoverGuardPermissionInGesture(
    scope,
    permissionsApi = globalThis.chrome?.permissions
  ) {
    if (!permissionsApi || typeof permissionsApi.request !== "function") {
      return Promise.resolve(true);
    }
    const origins = getHoverGuardOriginsForScope(scope);
    try {
      const reqResult = permissionsApi.request({ origins });
      return Promise.resolve(reqResult).then(
        (granted) => Boolean(granted),
        () => false
      );
    } catch (_err) {
      return Promise.resolve(false);
    }
  }

  function formatAccelSourceLabel(source) {
    if (source === "managed") return "папка приложения";
    if (source === "system") return "системный Python";
    return "";
  }

  function classifyNativeHostError(errorText) {
    const raw = String(errorText || "").trim();
    const lower = raw.toLowerCase();
    if (!raw) {
      return {
        code: "not_connected",
        title: "Deep Engine не подключён",
        message: "Выполните команду установки ниже и нажмите «Проверить подключение».",
        showDoctorHint: false,
      };
    }
    if (lower.includes("not found") || lower.includes("не зарегистрирован")) {
      return {
        code: "not_found",
        title: "Native Host не зарегистрирован",
        message:
          "Native Host ещё не зарегистрирован. Выполните команду установки ниже и нажмите «Проверить подключение».",
        showDoctorHint: false,
      };
    }
    if (lower.includes("forbidden")) {
      return {
        code: "forbidden",
        title: "Доступ отклонён (ID расширения изменился)",
        message:
          "Доступ отклонён: ID расширения изменился (например, после переустановки). Перезапустите команду установки с новым ID ниже.",
        showDoctorHint: false,
      };
    }
    if (lower.includes("exited")) {
      return {
        code: "exited",
        title: "Процесс Python завершился при запуске",
        message:
          "Процесс Python завершился при запуске. Выполните команду --doctor в терминале, чтобы увидеть точную причину.",
        showDoctorHint: true,
      };
    }
    return {
      code: "unknown",
      title: "Ошибка подключения Native Host",
      message: `${raw} — Выполните команду --doctor в терминале, чтобы увидеть точную причину.`,
      showDoctorHint: true,
    };
  }

  function formatNativeHostCommands(extensionId, platformHint) {
    const plat = String(
      platformHint !== undefined
        ? platformHint
        : globalThis.navigator?.userAgentData?.platform || globalThis.navigator?.platform || ""
    );
    const isWindows = /win/i.test(plat);
    const pythonCmd = isWindows ? "py -3" : "python3";
    const cleanId = String(extensionId || "").trim() || "<ID_РАСШИРЕНИЯ>";
    return {
      isWindows,
      pythonCmd,
      installCmd: `${pythonCmd} install_native_host.py ${cleanId}`,
      doctorCmd: `${pythonCmd} install_native_host.py --doctor ${cleanId}`,
    };
  }

  function buildEngineDiagnosticSteps(healthInfo) {
    const isDeep = Boolean(healthInfo && healthInfo.engine_mode !== "lite");
    const caps = healthInfo?.capabilities || {};
    const acc = caps.accelerators || {};
    const pw = acc.playwright || {
      installed: Boolean(caps.playwright),
      package_installed: Boolean(caps.playwright),
      chromium_installed: Boolean(caps.playwright),
    };
    const feeds = caps.feeds || {};

    // 1. Native Messaging Host
    const stepHost = isDeep
      ? { id: "native_host", label: "Native Messaging Host", state: "ready", value: "✓ Подключён" }
      : { id: "native_host", label: "Native Messaging Host", state: "error", value: "✕ Не подключён" };

    // 2. Python Runtime
    let stepPython;
    if (isDeep) {
      const pyVer = typeof caps.python_version === "string" && caps.python_version.trim()
        ? caps.python_version.trim()
        : "3.x";
      stepPython = { id: "python_runtime", label: "Python Runtime", state: "ready", value: `✓ Python ${pyVer}` };
    } else {
      stepPython = { id: "python_runtime", label: "Python Runtime", state: "missing", value: "— Требуется Native Host" };
    }

    // 3. aiodns
    let stepAiodns;
    if (!isDeep) {
      stepAiodns = { id: "aiodns", label: "Неблокирующий DNS (aiodns)", state: "missing", value: "— Требуется Deep Engine" };
    } else if (caps.aiodns || acc.aiodns?.installed) {
      stepAiodns = { id: "aiodns", label: "Неблокирующий DNS (aiodns)", state: "ready", value: "✓ Активен" };
    } else {
      stepAiodns = { id: "aiodns", label: "Неблокирующий DNS (aiodns)", state: "partial", value: "Базовый DNS" };
    }

    // 4. Playwright / Chromium
    let stepPlaywright;
    if (!isDeep) {
      stepPlaywright = { id: "playwright", label: "Headless Chromium (Playwright)", state: "missing", value: "— Требуется Deep Engine" };
    } else if (pw.installed || caps.playwright) {
      stepPlaywright = { id: "playwright", label: "Headless Chromium (Playwright)", state: "ready", value: "✓ Активен" };
    } else if (pw.package_installed && !pw.chromium_installed) {
      stepPlaywright = { id: "playwright", label: "Headless Chromium (Playwright)", state: "partial", value: "Нужен Chromium" };
    } else {
      stepPlaywright = { id: "playwright", label: "Headless Chromium (Playwright)", state: "missing", value: "Не установлен" };
    }

    // 5. Local threat feeds
    let stepFeeds;
    if (!isDeep) {
      stepFeeds = { id: "feeds", label: "Локальные базы угроз", state: "missing", value: "— Требуется Deep Engine" };
    } else if (feeds.refresh_in_progress) {
      stepFeeds = { id: "feeds", label: "Локальные базы угроз", state: "partial", value: "Обновляются" };
    } else {
      const loadedNames = [];
      if ((feeds.tranco_count || 0) > 0) loadedNames.push("Tranco");
      if ((feeds.openphish_count || 0) > 0) loadedNames.push("OpenPhish");
      if ((feeds.scamsniffer_count || 0) > 0) loadedNames.push("ScamSniffer");
      if ((feeds.metamask_count || 0) > 0) loadedNames.push("MetaMask");
      if ((feeds.urlhaus_count || 0) > 0) loadedNames.push("URLhaus");
      if ((feeds.threatfox_count || 0) > 0) loadedNames.push("ThreatFox");
      if (loadedNames.length > 0) {
        stepFeeds = {
          id: "feeds",
          label: "Локальные базы угроз",
          state: "ready",
          value: `✓ ${loadedNames.join(" / ")}`,
        };
      } else {
        stepFeeds = { id: "feeds", label: "Локальные базы угроз", state: "partial", value: "Обновляются" };
      }
    }

    return [stepHost, stepPython, stepAiodns, stepPlaywright, stepFeeds];
  }

  function createSettingsView({
    els,
    callNative,
    formatters,
    getState,
    setLastApiKeysStatus,
    showToast,
    showSetupHint,
    refreshHealth,
    loadMetrics,
  }) {
    const { formatRelativeTime } = formatters;
    let accelPollTimer = null;
    let accelPollFailures = 0;
    let wasAccelInstalling = false;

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
          const { lastHealthInfo } = getState();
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
          if (els.accelErrorText) {
            els.accelErrorText.textContent =
              "Связь с установщиком временно прервалась (установка может продолжаться в фоне). Нажмите «🔄 Проверить» выше.";
            els.accelErrorText.hidden = false;
          }
          if (els.installAllAccelBtn) els.installAllAccelBtn.disabled = false;
          if (els.installAiodnsBtn) els.installAiodnsBtn.disabled = false;
          if (els.installPlaywrightBtn) els.installPlaywrightBtn.disabled = false;
        }
      }, delayMs);
    }

    function renderAcceleratorsUI(accData, capsFallback = {}) {
      if (!els.accelAiodnsBadge || !els.accelPlaywrightBadge) return;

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

      els.accelAiodnsBadge.dataset.state = aiodnsOk ? "ready" : "missing";
      els.accelAiodnsBadge.textContent = aiodnsOk ? "✓ Активен" : "Базовый DNS";
      const aiodnsSrc = formatAccelSourceLabel(aiodns.source);
      els.accelAiodnsMeta.textContent = aiodnsOk
        ? `Установлен${aiodnsSrc ? ` (${aiodnsSrc})` : ""}`
        : "~2 МБ • Python-библиотека";
      els.installAiodnsBtn.hidden = aiodnsOk;
      els.installAiodnsBtn.disabled = inProgress;

      if (pwOk) {
        els.accelPlaywrightBadge.dataset.state = "ready";
        els.accelPlaywrightBadge.textContent = "✓ Активен";
        const pwSrc = formatAccelSourceLabel(pw.source);
        els.accelPlaywrightMeta.textContent = `Установлен${pwSrc ? ` (${pwSrc})` : ""}`;
      } else if (pwPartial) {
        els.accelPlaywrightBadge.dataset.state = "partial";
        els.accelPlaywrightBadge.textContent = "Нужен Chromium";
        els.accelPlaywrightMeta.textContent = "Пакет Playwright найден • осталось скачать Chromium (~180–250 МБ)";
      } else {
        els.accelPlaywrightBadge.dataset.state = "missing";
        els.accelPlaywrightBadge.textContent = "Не установлен";
        els.accelPlaywrightMeta.textContent = "~180–250 МБ • отдельная копия Chromium";
      }
      els.installPlaywrightBtn.hidden = pwOk;
      els.installPlaywrightBtn.disabled = inProgress;
      els.installPlaywrightBtn.textContent = pwPartial ? "⬇️ Скачать Chromium" : "⬇️ Установить Chromium";

      const bothReady = aiodnsOk && pwOk;
      els.accelAutoBar.hidden = bothReady;
      els.accelAllReadyBanner.hidden = !bothReady;
      if (!bothReady) {
        els.installAllAccelBtn.disabled = inProgress;
        if (!aiodnsOk && !pwOk) {
          els.installAllAccelBtn.textContent = inProgress
            ? "⏳ Идёт установка..."
            : "⬇️ Установить aiodns и Chromium автоматически";
        } else if (!aiodnsOk) {
          els.installAllAccelBtn.textContent = inProgress
            ? "⏳ Установка aiodns..."
            : "⬇️ Установить aiodns автоматически";
        } else {
          els.installAllAccelBtn.textContent = inProgress
            ? "⏳ Установка Chromium..."
            : pwPartial
              ? "⬇️ Скачать Playwright Chromium автоматически"
              : "⬇️ Установить Playwright Chromium автоматически";
        }
      } else if (els.accelReadyDetails) {
        const sources = [];
        if (aiodns.source) sources.push(`aiodns: ${formatAccelSourceLabel(aiodns.source)}`);
        if (pw.source) sources.push(`Chromium: ${formatAccelSourceLabel(pw.source)}`);
        els.accelReadyDetails.textContent = sources.length ? `(${sources.join(" • ")})` : "";
      }

      if (paths.accelerators_dir) {
        els.accelInstallPathCode.textContent = paths.accelerators_dir;
        els.accelManagedPath.textContent = paths.accelerators_dir;
      }
      if (paths.python_executable) {
        els.accelPythonPath.textContent = paths.python_executable;
      }
      if (paths.default_playwright_cache) {
        els.accelDefaultCachePath.textContent = paths.default_playwright_cache;
      }
      if (cmds.all) els.accelCmdAll.textContent = cmds.all;
      if (cmds.aiodns) els.accelCmdAiodns.textContent = cmds.aiodns;
      if (cmds.playwright) els.accelCmdPlaywright.textContent = cmds.playwright;

      const showProgress =
        inProgress ||
        inst.stage === "error" ||
        inst.stage === "cancelled" ||
        (inst.stage === "done" && wasAccelInstalling);
      els.accelProgressPanel.hidden = !showProgress;
      if (showProgress) {
        const pct = Math.max(0, Math.min(100, Number(inst.percent) || 0));
        els.accelProgressLabel.textContent = inst.stage_label || (inProgress ? "Установка..." : "Готово");
        els.accelProgressPct.textContent =
          inst.stage === "error" ? "Ошибка" : inst.stage === "cancelled" ? "Отменено" : `${pct}%`;
        if (inProgress && pct <= 12) {
          els.accelProgressFill.dataset.indeterminate = "true";
          els.accelProgressFill.style.width = "";
        } else {
          els.accelProgressFill.dataset.indeterminate = "false";
          els.accelProgressFill.style.width = `${pct}%`;
        }
        els.cancelAccelInstallBtn.hidden = !inProgress;
        els.cancelAccelInstallBtn.disabled = inst.stage === "cancelling";

        if (inst.error) {
          els.accelErrorText.textContent = inst.error;
          els.accelErrorText.hidden = false;
        } else {
          els.accelErrorText.hidden = true;
        }

        const logs = Array.isArray(inst.log_tail) ? inst.log_tail : [];
        if (logs.length > 0) {
          els.accelLogDetails.hidden = false;
          els.accelLogPre.textContent = logs.join("\n");
          els.accelLogPre.scrollTop = els.accelLogPre.scrollHeight;
        } else {
          els.accelLogDetails.hidden = true;
        }
      }

      if (inProgress) {
        wasAccelInstalling = true;
        scheduleAccelPolling();
      } else {
        stopAccelPolling();
        if (wasAccelInstalling) {
          wasAccelInstalling = false;
          if (inst.stage === "done") {
            showToast("✅ Ускорители установлены и сразу активированы");
          } else if (inst.stage === "cancelled") {
            showToast("Установка ускорителей отменена");
          } else if (inst.stage === "error") {
            showToast("⚠ Не удалось установить ускорители — см. журнал");
          }
        }
      }
    }

    function renderEngineWizard() {
      if (!els.engineChecklistGrid) return;
      const { lastHealthInfo } = getState();
      const isDeep = Boolean(lastHealthInfo && lastHealthInfo.engine_mode !== "lite");
      const extId = globalThis.chrome?.runtime?.id || "";
      const cmds = formatNativeHostCommands(extId);
      const steps = buildEngineDiagnosticSteps(lastHealthInfo);

      if (els.engineWizardCard) {
        els.engineWizardCard.dataset.state = isDeep ? "ready" : "lite";
      }
      if (els.engineWizardStatusBadge) {
        els.engineWizardStatusBadge.dataset.state = isDeep ? "ready" : "missing";
        els.engineWizardStatusBadge.textContent = isDeep ? "✓ Подключён" : "Lite-режим";
      }

      els.engineChecklistGrid.replaceChildren();
      for (const st of steps) {
        const row = document.createElement("div");
        row.className = "engine-check-row";
        row.setAttribute("role", "listitem");

        const label = document.createElement("span");
        label.className = "engine-check-label";
        label.textContent = st.label;

        const badge = document.createElement("span");
        badge.className = "engine-check-badge";
        badge.dataset.state = st.state;
        badge.textContent = st.value;

        row.append(label, badge);
        els.engineChecklistGrid.appendChild(row);
      }

      if (els.engineInstallCmd) {
        els.engineInstallCmd.textContent = cmds.installCmd;
      }
      if (els.engineDoctorCmd) {
        els.engineDoctorCmd.textContent = cmds.doctorCmd;
      }

      if (els.engineTroubleshootBox) {
        if (isDeep) {
          els.engineTroubleshootBox.hidden = true;
        } else {
          const diag = classifyNativeHostError(lastHealthInfo?.native_error || "");
          els.engineTroubleshootBox.hidden = false;
          if (els.engineTroubleshootTitle) {
            els.engineTroubleshootTitle.textContent = diag.title;
          }
          if (els.engineTroubleshootDesc) {
            els.engineTroubleshootDesc.textContent = diag.message;
          }
          if (els.engineDoctorDetails && diag.showDoctorHint) {
            els.engineDoctorDetails.open = true;
          }
        }
      }
    }

    async function reconnectDeepEngine() {
      const btn = els.engineReconnectBtn;
      if (btn) {
        btn.disabled = true;
        btn.textContent = "⏳ Проверка...";
      }
      try {
        const h = await callNative("health", { force_reconnect: true });
        if (h?.engine_mode === "deep" || (h && h.engine_mode !== "lite")) {
          showToast("✓ Deep Engine подключён");
          if (typeof refreshHealth === "function") await refreshHealth();
          if (typeof loadMetrics === "function") await loadMetrics();
          return h;
        }
        if (typeof refreshHealth === "function") await refreshHealth();
        showToast("⚠ Deep Engine не найден — см. диагностику ниже");
        return h;
      } catch (err) {
        showToast(`⚠ Ошибка подключения: ${err.message}`);
        return null;
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = "🔄 Проверить подключение";
        }
      }
    }

    function renderSettingsFeedsAndSystem() {
      renderEngineWizard();
      const { lastHealthInfo, lastApiKeysStatus, appSettings } = getState();
      const caps = lastHealthInfo?.capabilities || {};
      const feeds = caps.feeds || {};
      const buildFeedCardsFn = globalThis.UrlCheckerUtils?.buildFeedCards;

      els.settingsFeedsGrid.replaceChildren();
      const cards =
        typeof buildFeedCardsFn === "function"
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
        els.settingsFeedsGrid.appendChild(card);
      }

      renderAcceleratorsUI(caps.accelerators, caps);
      const extVer = chrome.runtime.getManifest?.().version || "";
      const engVer = lastHealthInfo?.version || extVer;
      if (els.settingsVersionText) {
        if (lastHealthInfo?.engine_mode === "lite") {
          els.settingsVersionText.textContent =
            `Lite-режим (в браузере, брендов: ${lastHealthInfo?.brands_count || 0}) • Расширение v${extVer}`;
        } else {
          els.settingsVersionText.textContent = `Движок v${engVer} • Расширение v${extVer} (Native Messaging)`;
        }
      }
      els.settingsDataDirText.textContent = feeds.data_dir || "~/Library/Application Support/URLChecker/data";
    }

    let cachedUserRules = {
      schema_version: 1,
      updated_at: 0,
      allowlist_domains: [],
      blocklist_domains: [],
      custom_brands: {},
      limits: {
        allowlist_domains: 200,
        blocklist_domains: 500,
        custom_brands: 50,
        domains_per_brand: 10,
        max_import_bytes: 256 * 1024,
      },
    };

    async function fetchUserRulesState() {
      try {
        const rules = await callNative("get_user_rules");
        if (rules && typeof rules === "object") {
          cachedUserRules = {
            ...cachedUserRules,
            ...rules,
            allowlist_domains: Array.isArray(rules.allowlist_domains) ? rules.allowlist_domains : [],
            blocklist_domains: Array.isArray(rules.blocklist_domains) ? rules.blocklist_domains : [],
            custom_brands:
              rules.custom_brands && typeof rules.custom_brands === "object" ? rules.custom_brands : {},
          };
          return cachedUserRules;
        }
      } catch (_err) {
        // Fallback to local storage if callNative fails
      }
      const localData = await chrome.storage.local.get(["userRules", "userAllowlistDomains"]);
      const readFn = globalThis.UrlCheckerUtils?.readEffectiveUserRules;
      cachedUserRules =
        typeof readFn === "function"
          ? readFn(localData)
          : {
              ...cachedUserRules,
              allowlist_domains: Array.isArray(localData.userAllowlistDomains)
                ? localData.userAllowlistDomains
                : [],
            };
      return cachedUserRules;
    }

    async function persistUserRules(nextRules, successMessage) {
      const saved = await callNative("save_user_rules", {
        schema_version: 1,
        allowlist_domains: nextRules.allowlist_domains,
        blocklist_domains: nextRules.blocklist_domains,
        custom_brands: nextRules.custom_brands,
      });
      if (saved && typeof saved === "object") {
        cachedUserRules = { ...cachedUserRules, ...saved };
      }
      renderUserRulesUI(cachedUserRules);
      if (successMessage) {
        showToast(successMessage);
      }
    }

    function renderUserRulesUI(rules) {
      const limits = rules.limits || cachedUserRules.limits;
      const allowlist = Array.isArray(rules.allowlist_domains) ? rules.allowlist_domains : [];
      const blocklist = Array.isArray(rules.blocklist_domains) ? rules.blocklist_domains : [];
      const customBrands =
        rules.custom_brands && typeof rules.custom_brands === "object" ? rules.custom_brands : {};
      const brandEntries = Object.entries(customBrands);

      if (els.allowlistCount) {
        els.allowlistCount.textContent = `${allowlist.length} / ${limits.allowlist_domains || 200}`;
      }
      if (els.blocklistCount) {
        els.blocklistCount.textContent = `${blocklist.length} / ${limits.blocklist_domains || 500}`;
      }
      if (els.customBrandsCount) {
        els.customBrandsCount.textContent = `${brandEntries.length} / ${limits.custom_brands || 50}`;
      }

      // 1. Allowlist
      if (els.allowlistContainer) {
        els.allowlistContainer.replaceChildren();
        if (!allowlist.length) {
          const empty = document.createElement("p");
          empty.className = "muted";
          empty.textContent = "Список доверенных доменов пуст.";
          els.allowlistContainer.appendChild(empty);
        } else {
          for (const dom of allowlist) {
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
              try {
                await persistUserRules(
                  {
                    ...cachedUserRules,
                    allowlist_domains: allowlist.filter((d) => d !== dom),
                  },
                  `Удалено из доверенных: ${dom}`
                );
              } catch (err) {
                showToast(`⚠ ${err.message}`);
              }
            });
            row.append(label, delBtn);
            els.allowlistContainer.appendChild(row);
          }
        }
      }

      // 2. Blocklist
      if (els.blocklistContainer) {
        els.blocklistContainer.replaceChildren();
        if (!blocklist.length) {
          const empty = document.createElement("p");
          empty.className = "muted";
          empty.textContent = "Чёрный список пуст.";
          els.blocklistContainer.appendChild(empty);
        } else {
          for (const dom of blocklist) {
            const row = document.createElement("div");
            row.className = "allowlist-row blocklist-row";
            const label = document.createElement("span");
            label.className = "allowlist-domain";
            label.textContent = dom;
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.className = "btn btn-ghost btn-sm";
            delBtn.textContent = "Удалить";
            delBtn.addEventListener("click", async () => {
              try {
                await persistUserRules(
                  {
                    ...cachedUserRules,
                    blocklist_domains: blocklist.filter((d) => d !== dom),
                  },
                  `Удалено из чёрного списка: ${dom}`
                );
              } catch (err) {
                showToast(`⚠ ${err.message}`);
              }
            });
            row.append(label, delBtn);
            els.blocklistContainer.appendChild(row);
          }
        }
      }

      // 3. Custom Brands
      if (els.customBrandsContainer) {
        els.customBrandsContainer.replaceChildren();
        if (!brandEntries.length) {
          const empty = document.createElement("p");
          empty.className = "muted";
          empty.textContent = "Пользовательские бренды не заданы.";
          els.customBrandsContainer.appendChild(empty);
        } else {
          for (const [brandKey, doms] of brandEntries) {
            const card = document.createElement("div");
            card.className = "allowlist-row brand-card";

            const info = document.createElement("div");
            info.className = "brand-card-info";
            const nameEl = document.createElement("strong");
            nameEl.className = "allowlist-domain";
            nameEl.textContent = brandKey;
            const domsEl = document.createElement("div");
            domsEl.className = "brand-card-domains muted";
            domsEl.textContent = Array.isArray(doms) ? doms.join(", ") : "";
            info.append(nameEl, domsEl);

            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.className = "btn btn-ghost btn-sm";
            delBtn.textContent = "Удалить";
            delBtn.addEventListener("click", async () => {
              try {
                const nextBrands = { ...customBrands };
                delete nextBrands[brandKey];
                await persistUserRules(
                  {
                    ...cachedUserRules,
                    custom_brands: nextBrands,
                  },
                  `Бренд удалён: ${brandKey}`
                );
              } catch (err) {
                showToast(`⚠ ${err.message}`);
              }
            });

            card.append(info, delBtn);
            els.customBrandsContainer.appendChild(card);
          }
        }
      }
    }

    async function renderAllowlist() {
      const rules = await fetchUserRulesState();
      renderUserRulesUI(rules);
    }

    async function addAllowlistDomain(rawInput) {
      const normFn = globalThis.UrlCheckerUtils?.normalizeUserRuleDomain;
      const dom = typeof normFn === "function" ? normFn(rawInput, { forBrand: false }) : rawInput.trim().toLowerCase();
      const rules = await fetchUserRulesState();
      const wasInBlocklist = rules.blocklist_domains.includes(dom);
      const nextBlock = rules.blocklist_domains.filter((d) => d !== dom);
      const nextAllow = rules.allowlist_domains.includes(dom)
        ? rules.allowlist_domains
        : [...rules.allowlist_domains, dom];
      const msg = wasInBlocklist
        ? `Домен перенесён из чёрного списка в доверенные: ${dom}`
        : `Добавлено в доверенные: ${dom}`;
      await persistUserRules(
        { ...rules, allowlist_domains: nextAllow, blocklist_domains: nextBlock },
        msg
      );
    }

    async function addBlocklistDomain(rawInput) {
      const normFn = globalThis.UrlCheckerUtils?.normalizeUserRuleDomain;
      const dom = typeof normFn === "function" ? normFn(rawInput, { forBrand: false }) : rawInput.trim().toLowerCase();
      const rules = await fetchUserRulesState();
      const wasInAllowlist = rules.allowlist_domains.includes(dom);
      const nextAllow = rules.allowlist_domains.filter((d) => d !== dom);
      const nextBlock = rules.blocklist_domains.includes(dom)
        ? rules.blocklist_domains
        : [...rules.blocklist_domains, dom];
      const msg = wasInAllowlist
        ? `Домен перенесён из доверенных в чёрный список: ${dom}`
        : `Добавлено в чёрный список: ${dom}`;
      await persistUserRules(
        { ...rules, allowlist_domains: nextAllow, blocklist_domains: nextBlock },
        msg
      );
    }

    async function addCustomBrand(rawBrandKey, rawDomainsCsv) {
      const keyFn = globalThis.UrlCheckerUtils?.normalizeUserBrandKey;
      const domFn = globalThis.UrlCheckerUtils?.normalizeUserRuleDomain;
      const brandKey = typeof keyFn === "function" ? keyFn(rawBrandKey) : rawBrandKey.trim().toLowerCase();
      const parts = String(rawDomainsCsv || "")
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (!parts.length) {
        throw new Error("Укажите хотя бы один официальный домен бренда.");
      }
      const normDoms = parts.map((p) => (typeof domFn === "function" ? domFn(p, { forBrand: true }) : p.toLowerCase()));
      const rules = await fetchUserRulesState();
      const existing = Array.isArray(rules.custom_brands[brandKey]) ? rules.custom_brands[brandKey] : [];
      const merged = Array.from(new Set([...existing, ...normDoms]));
      await persistUserRules(
        {
          ...rules,
          custom_brands: { ...rules.custom_brands, [brandKey]: merged },
        },
        `✓ Бренд «${brandKey}» сохранён (${merged.length} домен.)`
      );
    }

    async function exportUserRulesJson() {
      const data = await callNative("export_user_rules");
      const jsonText = JSON.stringify(data, null, 2) + "\n";
      const blob = new Blob([jsonText], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const dateStr = new Date().toISOString().slice(0, 10);
      const a = document.createElement("a");
      a.href = url;
      a.download = `url-checker-rules-${dateStr}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("✓ Правила экспортированы в JSON");
    }

    async function importUserRulesFile(file, mode = "merge") {
      if (!file) return;
      const maxBytes = cachedUserRules.limits?.max_import_bytes || 256 * 1024;
      if (file.size > maxBytes) {
        throw new Error(`Файл слишком большой (${Math.round(file.size / 1024)} КБ > ${maxBytes / 1024} КБ).`);
      }
      const text = await file.text();
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch (_e) {
        throw new Error("Некорректный JSON-файл правил.");
      }
      const res = await callNative("import_user_rules", { mode, rules: parsed });
      if (res?.rules) {
        cachedUserRules = { ...cachedUserRules, ...res.rules };
        renderUserRulesUI(cachedUserRules);
      } else {
        await renderAllowlist();
      }
      const s = res?.summary || {};
      const skippedCount = Array.isArray(s.skipped_invalid) ? s.skipped_invalid.length : 0;
      const modeLabel = mode === "replace" ? "заменено" : "объединено";
      showToast(
        `✓ Импорт (${modeLabel}): доверенных ${s.added_allowlist || 0}, блоклист ${s.added_blocklist || 0}, брендов ${s.added_brands || 0}` +
          (skippedCount ? `, пропущено: ${skippedCount}` : "")
      );
    }

    async function renderApiKeys() {
      const { appSettings } = getState();
      if (els.apiKeysReputationHint) {
        els.apiKeysReputationHint.hidden = Boolean(appSettings.enableReputation);
      }
      let statusMap = {};
      try {
        statusMap = await callNative("get_api_keys_status");
      } catch (_err) {
        statusMap = {};
      }
      setLastApiKeysStatus(statusMap);
      renderSettingsFeedsAndSystem();

      els.apiKeysList.replaceChildren();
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
              showToast(res.valid ? `✓ ${res.message}` : `⚠️ ${res.message}`);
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
              showToast(`Ключ ${item.title} удалён`);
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
            showToast(`✓ Ключ ${item.title} сохранён (0600)`);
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
        els.apiKeysList.appendChild(card);
      }
    }

    async function startAcceleratorInstall(target) {
      try {
        wasAccelInstalling = true;
        const res = await callNative("install_accelerators", { target });
        if (res?.accelerators) {
          renderAcceleratorsUI(res.accelerators, getState().lastHealthInfo?.capabilities || {});
        }
        if (res?.started) {
          showToast("⏳ Установка ускорителей запущена");
        }
      } catch (err) {
        wasAccelInstalling = false;
        showToast(`⚠ Ошибка: ${err.message}`);
      }
    }

    async function cancelAcceleratorInstall() {
      try {
        const res = await callNative("cancel_accelerators_install");
        if (res?.accelerators) {
          renderAcceleratorsUI(res.accelerators, getState().lastHealthInfo?.capabilities || {});
        }
      } catch (err) {
        showToast(`⚠ Не удалось отменить: ${err.message}`);
      }
    }

    function resetAccelPollFailures() {
      accelPollFailures = 0;
    }

    return {
      renderEngineWizard,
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
      stopAccelPolling,
      resetAccelPollFailures,
    };
  }

  root.UrlCheckerSettingsView = {
    createSettingsView,
    API_KEY_CATALOG,
    HOVER_GUARD_MAIL_ORIGINS,
    HOVER_GUARD_ALL_ORIGINS,
    getHoverGuardOriginsForScope,
    requestHoverGuardPermissionInGesture,
    classifyNativeHostError,
    formatNativeHostCommands,
    buildEngineDiagnosticSteps,
  };
})(globalThis);
