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
      title: "URLhaus Auth-Key (abuse.ch)",
      desc: "Бесплатный личный Auth-Key с auth.abuse.ch — загружает официальный дамп recent.csv (лимит платформы: не чаще 1 раза в 5 мин).",
      placeholder: "Вставьте abuse.ch Auth-Key...",
    },
  ];

  function formatAccelSourceLabel(source) {
    if (source === "managed") return "папка приложения";
    if (source === "system") return "системный Python";
    return "";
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

    function renderSettingsFeedsAndSystem() {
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

    async function renderAllowlist() {
      const { userAllowlistDomains = [] } = await chrome.storage.local.get("userAllowlistDomains");
      els.allowlistContainer.replaceChildren();
      if (!userAllowlistDomains.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "Список исключений пуст. Добавьте доверенные рабочие или личные домены выше.";
        els.allowlistContainer.appendChild(empty);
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
          showToast(`Удалено из исключений: ${dom}`);
        });

        row.append(label, delBtn);
        els.allowlistContainer.appendChild(row);
      }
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
      renderSettingsFeedsAndSystem,
      renderAcceleratorsUI,
      renderAllowlist,
      renderApiKeys,
      startAcceleratorInstall,
      cancelAcceleratorInstall,
      stopAccelPolling,
      resetAccelPollFailures,
    };
  }

  root.UrlCheckerSettingsView = { createSettingsView, API_KEY_CATALOG };
})(globalThis);
