(() => {
  const scanForm = document.getElementById("scanForm");
  const urlInput = document.getElementById("urlInput");
  const modeDeep = document.getElementById("modeDeep");
  const demoButtonsContainer = document.getElementById("demoButtonsContainer");
  const loadingState = document.getElementById("loadingState");
  const reportContainer = document.getElementById("reportContainer");

  const tokenInput = document.getElementById("tokenInput");
  const saveTokenBtn = document.getElementById("saveTokenBtn");
  const logoutBtn = document.getElementById("logoutBtn");
  const rotateTokenBtn = document.getElementById("rotateTokenBtn");
  const apiStatusBadge = document.getElementById("apiStatusBadge");

  const scoreCircle = document.getElementById("scoreCircle");
  const scoreValue = document.getElementById("scoreValue");
  const verdictBadge = document.getElementById("verdictBadge");
  const scanDuration = document.getElementById("scanDuration");
  const cachedTag = document.getElementById("cachedTag");
  const reportSummary = document.getElementById("reportSummary");
  const reportTargetUrl = document.getElementById("reportTargetUrl");
  const reportFinalUrl = document.getElementById("reportFinalUrl");

  const metricHttpIp = document.getElementById("metricHttpIp");
  const metricPasswords = document.getElementById("metricPasswords");
  const metricIframes = document.getElementById("metricIframes");
  const metricScripts = document.getElementById("metricScripts");
  const fetchErrorBanner = document.getElementById("fetchErrorBanner");
  const checksSection = document.getElementById("checksSection");
  const checksSummaryBadges = document.getElementById("checksSummaryBadges");
  const checksActiveGrid = document.getElementById("checksActiveGrid");
  const checksSkippedDetails = document.getElementById("checksSkippedDetails");
  const checksSkippedSummary = document.getElementById("checksSkippedSummary");
  const checksSkippedList = document.getElementById("checksSkippedList");

  const findingsCount = document.getElementById("findingsCount");
  const findingsList = document.getElementById("findingsList");
  const redirectChainList = document.getElementById("redirectChainList");

  const historyList = document.getElementById("historyList");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");
  const healthSummary = document.getElementById("healthSummary");
  const telemetrySummary = document.getElementById("telemetrySummary");
  const refreshMetricsBtn = document.getElementById("refreshMetricsBtn");

  // Токен больше НИКОГДА не хранится в localStorage — используется HttpOnly SameSite=Strict cookie
  try {
    localStorage.removeItem("urlCheckerApiToken");
  } catch (_e) {
    // Ignore storage errors
  }

  async function loadHealth() {
    try {
      const resp = await fetch("/api/v1/health", { credentials: "same-origin" });
      if (!resp.ok) return;
      const h = await resp.json();
      const caps = h.capabilities || {};
      const feeds = caps.feeds || {};
      apiStatusBadge.title =
        `Движок v${h.version || "3.7"} • DNS: ${caps.aiodns ? "aiodns" : "stdlib"} • ` +
        `Chromium: ${caps.playwright ? "активен" : "не установлен"}`;

      if (healthSummary) {
        healthSummary.replaceChildren();
        const lineA = document.createElement("div");
        lineA.textContent =
          `Движок v${h.version || "3.7"} • DNS: ${caps.aiodns ? "aiodns ✓" : "stdlib"} • ` +
          `Chromium: ${caps.playwright ? "✓" : "нет"}`;
        const lineB = document.createElement("div");
        lineB.textContent =
          `Базы: Tranco ${feeds.tranco_count || 0} • OpenPhish ${feeds.openphish_count || 0} • ` +
          `URLhaus ${feeds.urlhaus_count || 0} • ThreatFox ${feeds.threatfox_count || 0} • ` +
          `ScamSniffer ${feeds.scamsniffer_count || 0} • MetaMask ${feeds.metamask_count || 0}`;
        healthSummary.append(lineA, lineB);
      }
    } catch (_e) {
      // Ignore
    }
  }

  async function refreshAuthStatus() {
    try {
      const resp = await fetch("/api/v1/auth/status", { credentials: "same-origin" });
      if (resp.ok) {
        const data = await resp.json();
        const authed = Boolean(data.authenticated);
        apiStatusBadge.textContent = authed ? "Сессия HttpOnly ✓" : "Требуется вход";
        if (logoutBtn) logoutBtn.hidden = !authed;
      }
    } catch (_e) {
      // Ignore
    }
  }

  if (logoutBtn) {
    logoutBtn.addEventListener("click", async () => {
      await apiFetch("/api/v1/auth/logout", { method: "POST" });
      await refreshAuthStatus();
      telemetrySummary.replaceChildren();
      const msg = document.createElement("span");
      msg.className = "muted";
      msg.textContent = "Сессия завершена. Введите код сопряжения для входа.";
      telemetrySummary.appendChild(msg);
      historyList.replaceChildren();
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "Войдите, чтобы увидеть историю проверок.";
      historyList.appendChild(empty);
    });
  }

  saveTokenBtn.addEventListener("click", async () => {
    const candidate = tokenInput.value.trim();
    if (!candidate) return;
    const resp = await fetch("/api/v1/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Scanner-Client": "web-dashboard",
      },
      body: JSON.stringify({ token: candidate }),
    });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      alert(errData.detail || `Ошибка авторизации: HTTP ${resp.status}`);
      return;
    }
    tokenInput.value = "";
    await refreshAuthStatus();
    await loadHistory();
    await loadMetrics();
  });

  rotateTokenBtn.addEventListener("click", async () => {
    const resp = await apiFetch("/api/v1/auth/rotate-token", { method: "POST" });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      alert(errData.detail || "Сначала выполните вход с текущим кодом сопряжения.");
      return;
    }
    const data = await resp.json();
    alert(
      `Токен успешно обновлён и записан в data/scanner_token.txt.\n` +
      `Новый код сопряжения для веб-панели / CLI:\n${data.token}`
    );
  });

  async function apiFetch(path, options = {}) {
    const headers = {
      ...(options.headers || {}),
      "X-Scanner-Client": "web-dashboard",
    };
    return fetch(path, { ...options, credentials: "same-origin", headers });
  }

  function renderChecksSection(report) {
    if (!checksSection) return;
    const rawChecks = Array.isArray(report.checks) ? report.checks : [];
    if (!rawChecks.length) {
      checksSection.hidden = true;
      return;
    }

    checksSection.hidden = false;
    checksSummaryBadges.replaceChildren();
    checksActiveGrid.replaceChildren();
    checksSkippedList.replaceChildren();
    checksSkippedDetails.open = false;

    const failed = rawChecks.filter((c) => c.status === "fail");
    const warned = rawChecks.filter((c) => c.status === "warn");
    const passed = rawChecks.filter((c) => c.status === "pass");
    const skipped = rawChecks.filter((c) => c.status === "skipped");

    const addCounter = (status, text) => {
      const badge = document.createElement("span");
      badge.className = "checks-counter";
      badge.dataset.status = status;
      badge.textContent = text;
      checksSummaryBadges.appendChild(badge);
    };
    if (failed.length > 0) addCounter("fail", `✕ ${failed.length} не пройдено`);
    if (warned.length > 0) addCounter("warn", `! ${warned.length} внимание`);
    if (passed.length > 0) addCounter("pass", `✓ ${passed.length} пройдено`);

    const iconByStatus = { pass: "✓", warn: "!", fail: "✕" };
    const statusLabelRu = { pass: "пройдено", warn: "внимание", fail: "не пройдено" };

    for (const item of [...failed, ...warned, ...passed]) {
      const chip = document.createElement("span");
      chip.className = "check-chip";
      chip.dataset.status = item.status;
      chip.setAttribute("role", "listitem");
      chip.title = item.detail ? `${item.label} — ${item.detail}` : item.label;
      chip.setAttribute("aria-label", `${item.label}: ${statusLabelRu[item.status] || item.status}${item.detail ? ` — ${item.detail}` : ""}`);

      const icon = document.createElement("span");
      icon.className = "check-chip-icon";
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = iconByStatus[item.status] || "•";

      const label = document.createElement("span");
      label.textContent = item.label;

      chip.append(icon, label);
      checksActiveGrid.appendChild(chip);
    }

    if (skipped.length > 0) {
      checksSkippedDetails.hidden = false;
      checksSkippedSummary.textContent = `Не выполнялись (${skipped.length}): ${skipped.map((c) => c.label).join(", ")}`;
      for (const item of skipped) {
        const row = document.createElement("div");
        row.className = "check-skipped-row";
        row.setAttribute("role", "listitem");

        const nameEl = document.createElement("span");
        nameEl.className = "check-skipped-name";
        nameEl.textContent = `— ${item.label}`;

        const reasonEl = document.createElement("span");
        reasonEl.className = "check-skipped-reason";
        reasonEl.textContent = item.detail || "Не выполнялась";

        row.append(nameEl, reasonEl);
        checksSkippedList.appendChild(row);
      }
    } else {
      checksSkippedDetails.hidden = true;
    }
  }

  function renderReport(report) {
    loadingState.hidden = true;
    reportContainer.hidden = false;

    scoreCircle.dataset.verdict = report.verdict;
    scoreValue.textContent = String(report.risk_score);

    verdictBadge.dataset.verdict = report.verdict;
    verdictBadge.textContent = report.verdict;
    scanDuration.textContent = `${report.duration_ms} мс`;
    cachedTag.hidden = !report.cached;

    reportSummary.textContent = report.summary;
    reportTargetUrl.textContent = report.target_url;
    reportFinalUrl.textContent = report.final_url;

    const statusStr = report.network.status_code ? `HTTP ${report.network.status_code}` : "No-Net";
    const ipStr = report.network.ip_address || "—";
    const sslIssuerPart = report.network.ssl_issuer
      ? ` (${report.network.ssl_issuer}${report.network.ssl_san_count ? `, SAN: ${report.network.ssl_san_count}` : ""})`
      : "";
    const sslTag =
      report.network.ssl_valid === false
        ? " • SSL ERR"
        : report.network.ssl_valid === true
          ? ` • SSL OK${sslIssuerPart}`
          : "";
    const ageTag =
      report.network.domain_age_days != null
        ? ` • ${report.network.domain_age_days}дн.`
        : "";
    metricHttpIp.textContent = `${statusStr} (${ipStr})${sslTag}${ageTag}`;

    metricPasswords.textContent = `${report.dom_stats.password_inputs} пар. / ${report.dom_stats.seed_phrase_inputs} seed`;
    metricIframes.textContent = String(report.dom_stats.hidden_iframes);
    metricScripts.textContent = `${report.dom_stats.external_scripts_scanned}/${report.dom_stats.external_scripts_total} JS (${report.dom_stats.unpacked_blocks} unpk)`;

    if (report.network.fetch_error) {
      fetchErrorBanner.hidden = false;
      fetchErrorBanner.textContent = `Примечание сетевого загрузчика: ${report.network.fetch_error}`;
    } else {
      fetchErrorBanner.hidden = true;
    }

    renderChecksSection(report);

    findingsCount.textContent = String(report.findings.length);
    findingsList.replaceChildren();

    if (report.findings.length === 0) {
      const emptyMsg = document.createElement("p");
      emptyMsg.className = "muted";
      emptyMsg.textContent = "Индикаторов фишинга, обфускации или эксплойтов не обнаружено.";
      findingsList.appendChild(emptyMsg);
    } else {
      for (const f of report.findings) {
        const card = document.createElement("div");
        card.className = "finding-card";
        card.dataset.severity = f.severity;

        const top = document.createElement("div");
        top.className = "finding-top";

        const title = document.createElement("span");
        title.className = "finding-title";
        title.textContent = f.title;

        const pills = document.createElement("div");
        pills.className = "finding-pills";

        const impact = document.createElement("span");
        impact.className = "impact-pill";
        impact.textContent = `+${f.score_impact} риск (${f.severity.toUpperCase()})`;

        pills.appendChild(impact);
        top.append(title, pills);

        const desc = document.createElement("p");
        desc.className = "finding-desc";
        desc.textContent = f.description;

        card.append(top, desc);

        if (f.evidence) {
          const ev = document.createElement("pre");
          ev.className = "finding-evidence";
          ev.textContent = f.evidence;
          card.appendChild(ev);
        }

        findingsList.appendChild(card);
      }
    }

    redirectChainList.replaceChildren();
    const chain = report.network.redirect_chain?.length
      ? report.network.redirect_chain
      : [report.target_url];
    for (const hop of chain) {
      const li = document.createElement("li");
      li.textContent = hop;
      redirectChainList.appendChild(li);
    }
  }

  async function runScan(urlToScan, force = false) {
    urlInput.value = urlToScan;
    reportContainer.hidden = true;
    loadingState.hidden = false;

    try {
      const isDeepMode = Boolean(modeDeep?.checked);
      const resp = await apiFetch("/api/v1/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: urlToScan,
          scan_external_scripts: true,
          enable_reputation: true,
          enable_headless: isDeepMode,
          force_rescan: force || isDeepMode,
        }),
      });
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || `HTTP ${resp.status}`);
      }
      const report = await resp.json();
      renderReport(report);
      await loadHistory();
      await loadMetrics();
    } catch (err) {
      loadingState.hidden = true;
      alert(`Ошибка: ${err.message}\nПроверьте, что в верхнем поле введен актуальный X-Scanner-Token из консоли.`);
    }
  }

  async function loadDemos() {
    try {
      const resp = await fetch("/api/v1/demos");
      const demos = await resp.json();
      demoButtonsContainer.replaceChildren();
      for (const d of demos) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "demo-chip";
        btn.textContent = `${d.title} (${d.expected_verdict})`;
        btn.title = d.description;
        btn.addEventListener("click", () => runScan(d.url, true));
        demoButtonsContainer.appendChild(btn);
      }
    } catch (err) {
      console.error("Failed to load demos:", err);
    }
  }

  async function loadMetrics() {
    try {
      const resp = await apiFetch("/api/v1/metrics");
      if (!resp.ok) return;
      const m = await resp.json();
      telemetrySummary.replaceChildren();

      const line1 = document.createElement("div");
      line1.textContent = `Всего сканов: ${m.total_scans} (Кэш: ${m.cached_hits}, Ошибок сети: ${m.fetch_errors})`;

      const line2 = document.createElement("div");
      line2.textContent = `Среднее время: ${m.avg_duration_ms} мс • Rate-limit 429: ${m.rate_limited_drops}`;

      const topEntries = Object.entries(m.top_findings || {}).slice(0, 4);
      const line3 = document.createElement("div");
      line3.textContent = topEntries.length
        ? `Топ правил: ${topEntries.map(([k, v]) => `${k} (${v})`).join(", ")}`
        : "Срабатываний правил пока нет.";

      telemetrySummary.append(line1, line2, line3);
    } catch (_e) {
      // Ignore
    }
  }

  async function loadHistory() {
    try {
      const resp = await apiFetch("/api/v1/history?limit=20");
      if (!resp.ok) return;
      const items = await resp.json();
      historyList.replaceChildren();

      if (!items.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "История проверок пока пуста.";
        historyList.appendChild(empty);
        return;
      }

      for (const item of items) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "history-item";

        const left = document.createElement("div");
        const urlEl = document.createElement("div");
        urlEl.className = "history-url";
        urlEl.textContent = item.target_url;

        const timeEl = document.createElement("div");
        timeEl.className = "history-time";
        const dt = new Date(item.timestamp);
        timeEl.textContent = `${dt.toLocaleTimeString()} • ${item.verdict}`;

        left.append(urlEl, timeEl);

        const badge = document.createElement("span");
        badge.className = "verdict-badge";
        badge.dataset.verdict = item.verdict;
        badge.textContent = `${item.risk_score}`;

        btn.append(left, badge);
        btn.addEventListener("click", () => {
          urlInput.value = item.target_url;
          renderReport(item);
        });
        historyList.appendChild(btn);
      }
    } catch (err) {
      console.error("Failed to load history:", err);
    }
  }

  scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const target = urlInput.value.trim();
    if (target) {
      runScan(target);
    }
  });

  clearHistoryBtn.addEventListener("click", async () => {
    await apiFetch("/api/v1/history", { method: "DELETE" });
    await loadHistory();
  });

  refreshMetricsBtn.addEventListener("click", async () => {
    await loadHealth();
    await loadMetrics();
  });

  async function initFromQueryParams() {
    const params = new URLSearchParams(window.location.search);
    const scanId = params.get("scan_id");
    const urlParam = params.get("url");

    if (scanId) {
      try {
        const resp = await apiFetch(`/api/v1/scan/${encodeURIComponent(scanId)}`);
        if (resp.ok) {
          const report = await resp.json();
          urlInput.value = report.target_url;
          renderReport(report);
          return;
        }
      } catch (e) {
        console.error(e);
      }
    }
    if (urlParam) {
      await runScan(urlParam);
    }
  }

  const refreshUserRulesBtn = document.getElementById("refreshUserRulesBtn");
  const webRulesStatus = document.getElementById("webRulesStatus");
  const webAllowlistCount = document.getElementById("webAllowlistCount");
  const webAllowlistForm = document.getElementById("webAllowlistForm");
  const webAllowlistInput = document.getElementById("webAllowlistInput");
  const webAllowlistContainer = document.getElementById("webAllowlistContainer");
  const webBlocklistCount = document.getElementById("webBlocklistCount");
  const webBlocklistForm = document.getElementById("webBlocklistForm");
  const webBlocklistInput = document.getElementById("webBlocklistInput");
  const webBlocklistContainer = document.getElementById("webBlocklistContainer");
  const webCustomBrandsCount = document.getElementById("webCustomBrandsCount");
  const webCustomBrandForm = document.getElementById("webCustomBrandForm");
  const webBrandKeyInput = document.getElementById("webBrandKeyInput");
  const webBrandDomainsInput = document.getElementById("webBrandDomainsInput");
  const webCustomBrandsContainer = document.getElementById("webCustomBrandsContainer");
  const webExportRulesBtn = document.getElementById("webExportRulesBtn");
  const webImportRulesMode = document.getElementById("webImportRulesMode");
  const webImportRulesFileInput = document.getElementById("webImportRulesFileInput");
  const webImportRulesBtn = document.getElementById("webImportRulesBtn");

  let webUserRulesState = {
    schema_version: 1,
    allowlist_domains: [],
    blocklist_domains: [],
    custom_brands: {},
    limits: { allowlist_domains: 200, blocklist_domains: 500, custom_brands: 50, max_import_bytes: 262144 }
  };

  function setWebRulesStatus(msg) {
    if (webRulesStatus) webRulesStatus.textContent = msg;
  }

  function renderWebUserRules() {
    const r = webUserRulesState;
    const limits = r.limits || { allowlist_domains: 200, blocklist_domains: 500, custom_brands: 50 };
    if (webAllowlistCount) webAllowlistCount.textContent = `${r.allowlist_domains.length} / ${limits.allowlist_domains}`;
    if (webBlocklistCount) webBlocklistCount.textContent = `${r.blocklist_domains.length} / ${limits.blocklist_domains}`;
    const brandEntries = Object.entries(r.custom_brands || {});
    if (webCustomBrandsCount) webCustomBrandsCount.textContent = `${brandEntries.length} / ${limits.custom_brands}`;

    const renderList = (container, items, onRemove) => {
      if (!container) return;
      container.replaceChildren();
      if (!items.length) {
        const empty = document.createElement("span");
        empty.className = "muted";
        empty.textContent = "Пусто";
        container.appendChild(empty);
        return;
      }
      for (const item of items) {
        const chip = document.createElement("span");
        chip.className = "web-rule-chip";
        const txt = document.createElement("span");
        txt.textContent = item;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "web-rule-chip-del";
        btn.textContent = "×";
        btn.title = "Удалить";
        btn.addEventListener("click", () => onRemove(item));
        chip.append(txt, btn);
        container.appendChild(chip);
      }
    };

    renderList(webAllowlistContainer, r.allowlist_domains, async (dom) => {
      await saveWebUserRules({
        ...r,
        allowlist_domains: r.allowlist_domains.filter((d) => d !== dom)
      }, `Удалено из Allowlist: ${dom}`);
    });

    renderList(webBlocklistContainer, r.blocklist_domains, async (dom) => {
      await saveWebUserRules({
        ...r,
        blocklist_domains: r.blocklist_domains.filter((d) => d !== dom)
      }, `Удалено из Blocklist: ${dom}`);
    });

    if (webCustomBrandsContainer) {
      webCustomBrandsContainer.replaceChildren();
      if (!brandEntries.length) {
        const empty = document.createElement("span");
        empty.className = "muted";
        empty.textContent = "Пусто";
        webCustomBrandsContainer.appendChild(empty);
      } else {
        for (const [brandKey, doms] of brandEntries) {
          const chip = document.createElement("span");
          chip.className = "web-rule-chip";
          const txt = document.createElement("span");
          txt.textContent = `${brandKey}: ${Array.isArray(doms) ? doms.join(", ") : ""}`;
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "web-rule-chip-del";
          btn.textContent = "×";
          btn.title = "Удалить бренд";
          btn.addEventListener("click", async () => {
            const nextBrands = { ...r.custom_brands };
            delete nextBrands[brandKey];
            await saveWebUserRules({ ...r, custom_brands: nextBrands }, `Бренд удалён: ${brandKey}`);
          });
          chip.append(txt, btn);
          webCustomBrandsContainer.appendChild(chip);
        }
      }
    }
  }

  async function loadWebUserRules() {
    try {
      const resp = await apiFetch("/api/v1/user-rules");
      if (!resp.ok) {
        setWebRulesStatus("Подключите токен для управления правилами.");
        return;
      }
      const data = await resp.json();
      webUserRulesState = {
        ...webUserRulesState,
        ...data,
        allowlist_domains: Array.isArray(data.allowlist_domains) ? data.allowlist_domains : [],
        blocklist_domains: Array.isArray(data.blocklist_domains) ? data.blocklist_domains : [],
        custom_brands: data.custom_brands && typeof data.custom_brands === "object" ? data.custom_brands : {}
      };
      setWebRulesStatus("Правила синхронизированы с бэкендом.");
      renderWebUserRules();
    } catch (_err) {
      setWebRulesStatus("Не удалось загрузить пользовательские правила.");
    }
  }

  async function saveWebUserRules(nextRules, okMsg) {
    try {
      const resp = await apiFetch("/api/v1/user-rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          schema_version: 1,
          allowlist_domains: nextRules.allowlist_domains,
          blocklist_domains: nextRules.blocklist_domains,
          custom_brands: nextRules.custom_brands
        })
      });
      const data = await resp.json();
      if (!resp.ok) {
        setWebRulesStatus(`⚠ ${data.detail || "Ошибка сохранения правил"}`);
        return;
      }
      webUserRulesState = { ...webUserRulesState, ...data };
      renderWebUserRules();
      setWebRulesStatus(okMsg || "✓ Правила сохранены");
    } catch (err) {
      setWebRulesStatus(`⚠ ${err.message || "Ошибка сети"}`);
    }
  }

  refreshUserRulesBtn?.addEventListener("click", loadWebUserRules);

  webAllowlistForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const val = webAllowlistInput.value.trim();
    if (!val) return;
    const nextBlock = webUserRulesState.blocklist_domains.filter((d) => d !== val.toLowerCase());
    await saveWebUserRules(
      {
        ...webUserRulesState,
        allowlist_domains: [...webUserRulesState.allowlist_domains, val],
        blocklist_domains: nextBlock
      },
      `✓ Добавлено в Allowlist: ${val}`
    );
    webAllowlistInput.value = "";
  });

  webBlocklistForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const val = webBlocklistInput.value.trim();
    if (!val) return;
    const nextAllow = webUserRulesState.allowlist_domains.filter((d) => d !== val.toLowerCase());
    await saveWebUserRules(
      {
        ...webUserRulesState,
        allowlist_domains: nextAllow,
        blocklist_domains: [...webUserRulesState.blocklist_domains, val]
      },
      `✓ Добавлено в Blocklist: ${val}`
    );
    webBlocklistInput.value = "";
  });

  webCustomBrandForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const key = webBrandKeyInput.value.trim().toLowerCase();
    const doms = webBrandDomainsInput.value
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!key || !doms.length) return;
    const existing = Array.isArray(webUserRulesState.custom_brands[key])
      ? webUserRulesState.custom_brands[key]
      : [];
    await saveWebUserRules(
      {
        ...webUserRulesState,
        custom_brands: {
          ...webUserRulesState.custom_brands,
          [key]: Array.from(new Set([...existing, ...doms]))
        }
      },
      `✓ Бренд «${key}» сохранён`
    );
    webBrandKeyInput.value = "";
    webBrandDomainsInput.value = "";
  });

  webExportRulesBtn?.addEventListener("click", async () => {
    try {
      const resp = await apiFetch("/api/v1/user-rules/export");
      if (!resp.ok) {
        setWebRulesStatus("⚠ Требуется авторизация для экспорта.");
        return;
      }
      const data = await resp.json();
      const blob = new Blob([JSON.stringify(data, null, 2) + "\n"], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `url-checker-rules-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setWebRulesStatus("✓ Правила экспортированы в JSON.");
    } catch (err) {
      setWebRulesStatus(`⚠ ${err.message || "Ошибка экспорта"}`);
    }
  });

  webImportRulesBtn?.addEventListener("click", () => {
    if (webImportRulesFileInput) {
      webImportRulesFileInput.value = "";
      webImportRulesFileInput.click();
    }
  });

  webImportRulesFileInput?.addEventListener("change", async () => {
    const file = webImportRulesFileInput.files?.[0];
    if (!file) return;
    try {
      if (file.size > 256 * 1024) {
        setWebRulesStatus("⚠ Размер файла превышает 256 КБ.");
        return;
      }
      const parsed = JSON.parse(await file.text());
      const mode = webImportRulesMode?.value || "merge";
      const resp = await apiFetch(`/api/v1/user-rules/import?mode=${encodeURIComponent(mode)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode, rules: parsed })
      });
      const data = await resp.json();
      if (!resp.ok) {
        setWebRulesStatus(`⚠ ${data.detail || "Ошибка импорта"}`);
        return;
      }
      if (data.rules) {
        webUserRulesState = { ...webUserRulesState, ...data.rules };
        renderWebUserRules();
      }
      const s = data.summary || {};
      setWebRulesStatus(
        `✓ Импорт (${mode}): +allow ${s.added_allowlist || 0}, +block ${s.added_blocklist || 0}, +brands ${s.added_brands || 0}`
      );
    } catch (err) {
      setWebRulesStatus(`⚠ ${err.message || "Некорректный JSON"}`);
    } finally {
      webImportRulesFileInput.value = "";
    }
  });

  (async () => {
    await loadHealth();
    await refreshAuthStatus();
    await loadDemos();
    await loadHistory();
    await loadMetrics();
    await loadWebUserRules();
    await initFromQueryParams();
  })();
})();
