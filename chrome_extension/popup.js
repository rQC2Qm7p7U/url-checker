const openSettingsBtn = document.getElementById("openSettingsBtn");
const openDashboardBtn = document.getElementById("openDashboardBtn");
const hostStatusBar = document.getElementById("hostStatusBar");
const autoGuardCheckbox = document.getElementById("autoGuardCheckbox");
const scanCurrentTabBtn = document.getElementById("scanCurrentTabBtn");
const customUrlForm = document.getElementById("customUrlForm");
const customUrlInput = document.getElementById("customUrlInput");
const statusBanner = document.getElementById("statusBanner");
const resultSection = document.getElementById("resultSection");
const scoreBadge = document.getElementById("scoreBadge");
const verdictLabel = document.getElementById("verdictLabel");
const scannedUrlText = document.getElementById("scannedUrlText");
const summaryText = document.getElementById("summaryText");
const findingsContainer = document.getElementById("findingsContainer");
const openFullReportBtn = document.getElementById("openFullReportBtn");

let currentReportScanId = null;
let currentEngineMode = "deep";

function showStatus(text) {
  statusBanner.hidden = false;
  statusBanner.textContent = text;
}

function hideStatus() {
  statusBanner.hidden = true;
}

const POPUP_VERDICT_LABELS = {
  SAFE: "🟢 Безопасно",
  SUSPICIOUS: "🟡 Будьте осторожны",
  DANGEROUS: "🟠 Опасно",
  CRITICAL: "🔴 Критическая угроза",
  UNKNOWN: "⚪ Не удалось проверить",
  UNVERIFIED: "⚪ Не подтверждено"
};

function renderPopupReport(report) {
  hideStatus();
  resultSection.hidden = false;
  currentReportScanId = report.scan_id;

  scoreBadge.dataset.verdict = report.verdict;
  scoreBadge.textContent = `${report.risk_score} / 100`;

  verdictLabel.replaceChildren();
  verdictLabel.append(document.createTextNode(POPUP_VERDICT_LABELS[report.verdict] || report.verdict));
  const modeBadge = document.createElement("span");
  const isLite = report.engine_mode === "lite";
  modeBadge.className = "engine-mode-badge";
  modeBadge.dataset.mode = isLite ? "lite" : "deep";
  modeBadge.textContent = isLite ? "Lite" : "Deep";
  verdictLabel.appendChild(modeBadge);

  scannedUrlText.textContent = report.final_url || report.target_url;
  summaryText.textContent = report.summary;

  findingsContainer.replaceChildren();
  const topFindings = (report.findings || []).slice(0, 4);
  for (const f of topFindings) {
    const item = document.createElement("div");
    item.className = "finding-item";

    const title = document.createElement("strong");
    title.textContent = `${f.title} (+${f.score_impact})`;

    const desc = document.createElement("span");
    desc.textContent = f.description;

    item.append(title, desc);
    findingsContainer.appendChild(item);
  }
}

async function checkNativeHostStatus() {
  const resp = await chrome.runtime.sendMessage({
    type: "URL_CHECKER_NATIVE_CALL",
    action: "health",
    payload: {}
  });
  if (resp?.ok) {
    if (resp.data?.engine_mode === "lite") {
      currentEngineMode = "lite";
      hostStatusBar.dataset.state = "lite";
      hostStatusBar.replaceChildren();

      const labelSpan = document.createElement("span");
      labelSpan.textContent = "● Lite-режим (в браузере)";

      const linkBtn = document.createElement("button");
      linkBtn.type = "button";
      linkBtn.className = "host-status-link";
      linkBtn.textContent = "Подключить Deep →";
      linkBtn.addEventListener("click", async () => {
        await chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html#settings-engine") });
      });

      hostStatusBar.append(labelSpan, linkBtn);
      hostStatusBar.title = `Автономный анализ в браузере (брендов: ${resp.data?.brands_count || 0}). Для RDAP, фидов и Playwright подключите Deep Engine.`;
      return;
    }

    currentEngineMode = "deep";
    const caps = resp.data?.capabilities || {};
    const feeds = caps.feeds || {};
    const trancoPart = feeds.tranco_count ? ` • Tranco ${Math.round(feeds.tranco_count / 1000)}k` : "";
    hostStatusBar.dataset.state = "ok";
    hostStatusBar.textContent = `● Защита активна${trancoPart}`;
    hostStatusBar.title = `DNS: ${caps.aiodns ? "aiodns" : "stdlib"} • Chromium: ${caps.playwright ? "активен" : "не установлен"}`;
  } else {
    currentEngineMode = "lite";
    hostStatusBar.dataset.state = "error";
    hostStatusBar.textContent = `⚠️ Выполните 1 раз: python3 install_native_host.py ${chrome.runtime.id}`;
  }
}

async function triggerScan(url, renderedHtml = null, forceRescan = true, tabId = null) {
  resultSection.hidden = true;
  showStatus(
    currentEngineMode === "lite"
      ? "Выполняется локальная проверка..."
      : "Выполняется глубокий анализ ссылки и контента..."
  );

  const response = await chrome.runtime.sendMessage({
    type: "URL_CHECKER_RUN_SCAN",
    url,
    renderedHtml,
    forceRescan,
    tabId
  });

  if (!response?.ok) {
    showStatus(response?.error || "Ошибка связи с Native Messaging Host.");
    return;
  }

  renderPopupReport(response.report);
}

autoGuardCheckbox.addEventListener("change", async () => {
  const enabled = autoGuardCheckbox.checked;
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
  await chrome.storage.local.set({ autoGuardEnabled: enabled });
  if (enabled && !hostAccessGranted) {
    showStatus("Автозащита DNR включена, но без доступа к сайтам Runtime Guard на подозрительных страницах работать не сможет.");
  }
});

openSettingsBtn.addEventListener("click", async () => {
  await chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html#settings") });
});

openDashboardBtn.addEventListener("click", async () => {
  await chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
});

if (chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.autoGuardEnabled) {
      autoGuardCheckbox.checked = Boolean(changes.autoGuardEnabled.newValue);
    }
  });
}

openFullReportBtn.addEventListener("click", async () => {
  const safeScanId =
    typeof currentReportScanId === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(currentReportScanId)
      ? currentReportScanId
      : "";
  const url = safeScanId
    ? chrome.runtime.getURL(`dashboard.html?scan_id=${encodeURIComponent(safeScanId)}`)
    : chrome.runtime.getURL("dashboard.html");
  await chrome.tabs.create({ url });
});

scanCurrentTabBtn.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) {
    showStatus("Не удалось определить активную вкладку.");
    return;
  }

  let tabUrl = tab.url || "";
  let renderedHtml = null;

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ["content.js"]
    });
    const snap = await chrome.tabs.sendMessage(tab.id, {
      type: "URL_CHECKER_GET_DOM_SNAPSHOT"
    });
    if (snap?.html) {
      renderedHtml = snap.html;
    }
    if (!tabUrl) {
      const [locRes] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => window.location.href
      });
      tabUrl = locRes?.result || "";
    }
  } catch (_err) {
    renderedHtml = null;
  }

  if (!tabUrl) {
    showStatus("На системных страницах браузера (chrome://) чтение вкладки недоступно. Вставьте URL вручную.");
    return;
  }

  await triggerScan(tabUrl, renderedHtml, true, tab.id);
});

customUrlForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const target = customUrlInput.value.trim();
  if (target) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    await triggerScan(target, null, true, tab?.id || null);
  }
});

(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const [{ autoGuardEnabled = false, lastScanReport }, { tabReports = {} }] = await Promise.all([
    chrome.storage.local.get(["autoGuardEnabled", "lastScanReport"]),
    chrome.storage.session ? chrome.storage.session.get("tabReports") : Promise.resolve({})
  ]);
  autoGuardCheckbox.checked = Boolean(autoGuardEnabled);

  const currentTabReport = tab?.id ? tabReports[String(tab.id)] : null;
  if (currentTabReport) {
    renderPopupReport(currentTabReport);
  } else if (lastScanReport) {
    renderPopupReport(lastScanReport);
  }

  await checkNativeHostStatus();
})();
