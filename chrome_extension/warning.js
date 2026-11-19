(async () => {
  const params = new URLSearchParams(window.location.search);
  const warningId = params.get("id") || "";

  // Загружаем данные предупреждения строго из доверенного chrome.storage.session по warningId
  // (защита от UI Spoofing через поддельные query-параметры в URL)
  const { warningPayloads = {} } = await chrome.storage.session.get("warningPayloads");
  const entry = warningId ? warningPayloads[warningId] : null;

  const verdictBadge = document.getElementById("verdictBadge");
  const blockedUrlEl = document.getElementById("blockedUrl");
  const summaryTextEl = document.getElementById("summaryText");
  const openReportLink = document.getElementById("openReportLink");
  const proceedBtn = document.getElementById("proceedAnywayBtn");

  if (!entry) {
    verdictBadge.textContent = "НЕДЕЙСТВИТЕЛЬНОЕ ПРЕДУПРЕЖДЕНИЕ";
    blockedUrlEl.textContent = "(данные предупреждения не найдены или устарели)";
    summaryTextEl.textContent =
      "Страница предупреждения открыта без валидного идентификатора сессии URL Checker.";
    openReportLink.href = chrome.runtime.getURL("dashboard.html");
    proceedBtn.disabled = true;
    return;
  }

  let safeHttpUrl = "";
  try {
    const parsed = new URL(entry.url || "");
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      safeHttpUrl = parsed.href;
    }
  } catch (_e) {
    safeHttpUrl = "";
  }

  verdictBadge.textContent = `${entry.verdict} • Риск ${entry.score}/100`;
  blockedUrlEl.textContent = safeHttpUrl || "(недопустимый или заблокированный URL)";
  summaryTextEl.textContent = entry.summary || "Обнаружены признаки фишинга или вредоносного кода.";
  openReportLink.href = entry.scan_id
    ? chrome.runtime.getURL(`dashboard.html?scan_id=${encodeURIComponent(entry.scan_id)}`)
    : chrome.runtime.getURL("dashboard.html");

  if (!safeHttpUrl) {
    proceedBtn.disabled = true;
    proceedBtn.textContent = "Переход заблокирован (недопустимая схема)";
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
})();
