(async () => {
  const params = new URLSearchParams(window.location.search);
  const warningId = params.get("id") || "";

  // Загружаем данные предупреждения строго из доверенного chrome.storage.session по warningId
  // (защита от UI Spoofing через поддельные query-параметры в URL)
  const { warningPayloads = {} } = await chrome.storage.session.get("warningPayloads");
  const entry = warningId ? warningPayloads[warningId] : null;

  const warnBox = document.getElementById("warnBox");
  const warnTitle = document.getElementById("warnTitle");
  const verdictBadge = document.getElementById("verdictBadge");
  const blockedUrlEl = document.getElementById("blockedUrl");
  const summaryTextEl = document.getElementById("summaryText");
  const reasonsListEl = document.getElementById("reasonsList");
  const openReportLink = document.getElementById("openReportLink");
  const proceedBtn = document.getElementById("proceedAnywayBtn");
  const trustBtn = document.getElementById("trustDomainBtn");

  const { isValidScanId, sanitizeHttpNavUrl } = globalThis.UrlCheckerUtils || {};
  const WARNING_TTL_MS = 30 * 60 * 1000;
  const isExpired =
    entry && typeof entry.createdAt === "number" && Date.now() - entry.createdAt > WARNING_TTL_MS;

  if (!entry || isExpired) {
    verdictBadge.textContent = "НЕДЕЙСТВИТЕЛЬНОЕ ПРЕДУПРЕЖДЕНИЕ";
    blockedUrlEl.textContent = "(данные предупреждения не найдены или устарели)";
    summaryTextEl.textContent =
      "Страница предупреждения открыта без валидного идентификатора сессии URL Checker.";
    openReportLink.href = chrome.runtime.getURL("dashboard.html");
    proceedBtn.disabled = true;
    if (trustBtn) trustBtn.disabled = true;
    return;
  }

  const isSoftWarn = entry.action_mode === "soft_warn";
  if (isSoftWarn) {
    warnBox?.classList.add("soft-warn");
    if (warnTitle) {
      warnTitle.textContent = "⚠️ Подозрительная страница — требуется подтверждение";
    }
    proceedBtn.textContent = "Открыть один раз";
  }

  if (entry.is_user_blocklist) {
    proceedBtn.hidden = true;
    proceedBtn.disabled = true;
    if (trustBtn) {
      trustBtn.textContent = "Убрать из чёрного списка и доверять";
    }
  }

  const safeHttpUrl =
    typeof sanitizeHttpNavUrl === "function" ? sanitizeHttpNavUrl(entry.url || "") : "";

  verdictBadge.textContent = `${entry.verdict} • Риск ${entry.score}/100${isSoftWarn ? " • Эвристика" : ""}`;
  blockedUrlEl.textContent = safeHttpUrl || "(недопустимый или заблокированный URL)";
  summaryTextEl.textContent = entry.summary || "Обнаружены признаки фишинга или вредоносного кода.";
  if (reasonsListEl && Array.isArray(entry.top_findings)) {
    reasonsListEl.replaceChildren();
    for (const title of entry.top_findings.slice(0, 3)) {
      const li = document.createElement("li");
      li.textContent = String(title);
      reasonsListEl.appendChild(li);
    }
  }
  const safeScanId = typeof isValidScanId === "function" && isValidScanId(entry.scan_id) ? entry.scan_id : "";
  openReportLink.href = safeScanId
    ? chrome.runtime.getURL(`dashboard.html?scan_id=${encodeURIComponent(safeScanId)}`)
    : chrome.runtime.getURL("dashboard.html");

  if (!safeHttpUrl) {
    proceedBtn.disabled = true;
    proceedBtn.textContent = "Переход заблокирован (недопустимая схема)";
    if (trustBtn) trustBtn.disabled = true;
  }

  document.getElementById("goBackBtn").addEventListener("click", () => {
    if (window.history.length > 2) {
      window.history.go(-2);
    } else {
      window.close();
    }
  });

  proceedBtn.addEventListener("click", async () => {
    if (!safeHttpUrl) return;
    const { allowedOnceUrls = [] } = await chrome.storage.local.get("allowedOnceUrls");
    const bounded = allowedOnceUrls.slice(-20);
    if (!bounded.includes(safeHttpUrl)) {
      bounded.push(safeHttpUrl);
      await chrome.storage.local.set({ allowedOnceUrls: bounded });
    }
    try {
      await chrome.runtime.sendMessage({ type: "URL_CHECKER_ALLOW_ONCE", url: safeHttpUrl });
    } catch (_e) {
      // Ignore
    }
    window.location.href = safeHttpUrl;
  });

  trustBtn?.addEventListener("click", async () => {
    if (!safeHttpUrl) return;
    try {
      const resp = await chrome.runtime.sendMessage({
        type: "URL_CHECKER_TRUST_DOMAIN",
        url: safeHttpUrl
      });
      if (resp?.ok) {
        window.location.href = safeHttpUrl;
      }
    } catch (_e) {
      // Ignore
    }
  });
})();
