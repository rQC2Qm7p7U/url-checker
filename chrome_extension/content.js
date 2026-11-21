(() => {
  if (globalThis.__urlCheckerContentScriptLoaded) {
    return;
  }
  globalThis.__urlCheckerContentScriptLoaded = true;

  let shadowRootRef = null;
  let hostElementRef = null;

  function ensureClosedShadowContainer() {
    if (shadowRootRef && hostElementRef && document.documentElement.contains(hostElementRef)) {
      return shadowRootRef;
    }

    hostElementRef = document.createElement("div");
    hostElementRef.setAttribute("data-url-checker-widget", "true");
    hostElementRef.style.all = "initial";
    hostElementRef.style.position = "fixed";
    hostElementRef.style.right = "20px";
    hostElementRef.style.bottom = "20px";
    hostElementRef.style.zIndex = "2147483647";

    shadowRootRef = hostElementRef.attachShadow({ mode: "closed" });
    document.documentElement.appendChild(hostElementRef);
    return shadowRootRef;
  }

  function getBaseStyles() {
    return `
      .toast-card {
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        width: 360px;
        max-width: calc(100vw - 40px);
        background: #0f172a;
        color: #f8fafc;
        border: 1px solid #334155;
        border-radius: 12px;
        box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.65);
        padding: 14px 16px;
        line-height: 1.45;
        font-size: 13px;
      }
      .header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 8px;
      }
      .brand {
        font-weight: 700;
        font-size: 13px;
        color: #38bdf8;
      }
      .close-btn {
        background: transparent;
        border: none;
        color: #94a3b8;
        cursor: pointer;
        font-size: 16px;
        padding: 2px 6px;
        border-radius: 4px;
      }
      .close-btn:hover {
        color: #f8fafc;
        background: #1e293b;
      }
      .verdict-row {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-bottom: 6px;
      }
      .badge {
        display: inline-block;
        padding: 2px 8px;
        border-radius: 6px;
        font-weight: 800;
        font-size: 12px;
      }
      .badge-SAFE { background: rgba(34, 197, 94, 0.2); color: #4ade80; }
      .badge-UNKNOWN, .badge-UNVERIFIED { background: rgba(148, 163, 184, 0.22); color: #cbd5e1; }
      .badge-SUSPICIOUS { background: rgba(245, 158, 11, 0.22); color: #fbbf24; }
      .badge-DANGEROUS { background: rgba(249, 115, 22, 0.22); color: #fb923c; }
      .badge-CRITICAL { background: rgba(239, 68, 68, 0.25); color: #fca5a5; }
      .url-box {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 11px;
        color: #94a3b8;
        background: #020617;
        padding: 5px 8px;
        border-radius: 6px;
        word-break: break-all;
        margin-bottom: 8px;
      }
      .summary {
        color: #e2e8f0;
        font-size: 12.5px;
        margin-bottom: 8px;
      }
      .findings {
        margin: 0 0 10px 0;
        padding-left: 16px;
        color: #cbd5e1;
        font-size: 12px;
      }
      .findings li {
        margin-bottom: 3px;
      }
      .actions {
        display: flex;
        justify-content: flex-end;
        gap: 8px;
      }
      .link-btn {
        display: inline-block;
        background: #38bdf8;
        color: #082f49;
        border: none;
        cursor: pointer;
        font-weight: 700;
        font-size: 12px;
        text-decoration: none;
        padding: 6px 10px;
        border-radius: 6px;
      }
      .link-btn:hover {
        background: #7dd3fc;
      }
    `;
  }

  function removeWidget() {
    if (hostElementRef && hostElementRef.parentNode) {
      hostElementRef.parentNode.removeChild(hostElementRef);
    }
    hostElementRef = null;
    shadowRootRef = null;
  }

  function renderLoadingToast(targetUrl) {
    const root = ensureClosedShadowContainer();
    root.replaceChildren();

    const style = document.createElement("style");
    style.textContent = getBaseStyles();

    const card = document.createElement("div");
    card.className = "toast-card";

    const header = document.createElement("div");
    header.className = "header";
    const brand = document.createElement("span");
    brand.className = "brand";
    brand.textContent = "🛡️ URL Checker — Сканирование...";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "close-btn";
    closeBtn.setAttribute("aria-label", "Закрыть");
    closeBtn.textContent = "✕";
    closeBtn.addEventListener("click", removeWidget);
    header.append(brand, closeBtn);

    const urlBox = document.createElement("div");
    urlBox.className = "url-box";
    urlBox.textContent = targetUrl;

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent = "Проверка DOM, внешних JS-скриптов, редиректов и сигнатур эксплойтов...";

    card.append(header, urlBox, summary);
    root.append(style, card);
  }

  function renderResultToast(report) {
    const root = ensureClosedShadowContainer();
    root.replaceChildren();

    const style = document.createElement("style");
    style.textContent = getBaseStyles();

    const card = document.createElement("div");
    card.className = "toast-card";

    const header = document.createElement("div");
    header.className = "header";
    const brand = document.createElement("span");
    brand.className = "brand";
    brand.textContent = "🛡️ URL Checker — Результат";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "close-btn";
    closeBtn.setAttribute("aria-label", "Закрыть");
    closeBtn.textContent = "✕";
    closeBtn.addEventListener("click", removeWidget);
    header.append(brand, closeBtn);

    const verdictRow = document.createElement("div");
    verdictRow.className = "verdict-row";
    const allowedVerdicts = new Set(["SAFE", "UNKNOWN", "UNVERIFIED", "SUSPICIOUS", "DANGEROUS", "CRITICAL"]);
    const safeVerdict = allowedVerdicts.has(report?.verdict) ? report.verdict : "UNKNOWN";
    const badge = document.createElement("span");
    badge.className = `badge badge-${safeVerdict}`;
    badge.textContent = `${safeVerdict} • Риск ${report.risk_score}/100`;
    verdictRow.appendChild(badge);

    const urlBox = document.createElement("div");
    urlBox.className = "url-box";
    urlBox.textContent = report.final_url || report.target_url;

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent = report.summary;

    card.append(header, verdictRow, urlBox, summary);

    if (Array.isArray(report.findings) && report.findings.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "findings";
      for (const f of report.findings.slice(0, 3)) {
        const li = document.createElement("li");
        li.textContent = `${f.title} (+${f.score_impact})`;
        ul.appendChild(li);
      }
      card.appendChild(ul);
    }

    const actions = document.createElement("div");
    actions.className = "actions";
    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "link-btn";
    openBtn.textContent = "Открыть полный отчет →";
    openBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({
        type: "URL_CHECKER_OPEN_DASHBOARD",
        scanId: report?.scan_id || ""
      });
    });
    actions.appendChild(openBtn);

    card.appendChild(actions);
    root.append(style, card);
  }

  function renderErrorToast(targetUrl, errorMessage) {
    const root = ensureClosedShadowContainer();
    root.replaceChildren();

    const style = document.createElement("style");
    style.textContent = getBaseStyles();

    const card = document.createElement("div");
    card.className = "toast-card";

    const header = document.createElement("div");
    header.className = "header";
    const brand = document.createElement("span");
    brand.className = "brand";
    brand.textContent = "⚠️ URL Checker — Ошибка связи";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "close-btn";
    closeBtn.setAttribute("aria-label", "Закрыть");
    closeBtn.textContent = "✕";
    closeBtn.addEventListener("click", removeWidget);
    header.append(brand, closeBtn);

    const urlBox = document.createElement("div");
    urlBox.className = "url-box";
    urlBox.textContent = targetUrl;

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent = errorMessage;

    card.append(header, urlBox, summary);
    root.append(style, card);
  }

  const MAX_SNAPSHOT_CHARS = 1500000;

  function captureSanitizedDomSnapshot() {
    if (!document.documentElement) return "";
    const clone = document.documentElement.cloneNode(true);
    // Удаляем собственный виджет сканера из слепка
    const ownWidgets = clone.querySelectorAll("[data-url-checker-widget]");
    for (const widget of ownWidgets) {
      widget.remove();
    }
    // Очищаем любые введенные пользователем значения (включая contenteditable-редакторы)
    const sensitiveFields = clone.querySelectorAll("input, textarea, [contenteditable]");
    for (const el of sensitiveFields) {
      el.removeAttribute("value");
      const tag = el.tagName.toLowerCase();
      if (tag === "textarea" || el.hasAttribute("contenteditable")) {
        el.textContent = "";
      }
    }
    const html = clone.outerHTML || "";
    return html.length > MAX_SNAPSHOT_CHARS ? html.slice(0, MAX_SNAPSHOT_CHARS) : html;
  }

  const RUNTIME_SHELL_CMD_RE =
    /\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|mshta(?:\.exe)?|cmd(?:\.exe)?\s+\/c|Invoke-WebRequest|Invoke-Expression|iex\s*\(|-EncodedCommand|certutil(?:\.exe)?\s+-urlcache|curl\s+-[A-Za-z]+\s+https?:\/\/\S+\s*\|\s*(?:ba)?sh|wget\s+[^\n|]+\|\s*(?:ba)?sh)/i;
  const RUNTIME_SEED_HINT_RE =
    /\b(?:seed|mnemonic|recovery\s*phrase|12[\s-]*words|24[\s-]*words|private\s*key|сид|мнемоник)/i;

  let runtimeGuardConfig = null;
  let runtimeGuardInstalled = false;
  let passwordAlertShown = false;

  function renderRuntimeGuardAlert({ title, badgeText, badgeClass, detailText, scanId, topFindings = [] }) {
    const root = ensureClosedShadowContainer();
    root.replaceChildren();

    const style = document.createElement("style");
    style.textContent = getBaseStyles();

    const card = document.createElement("div");
    card.className = "toast-card";

    const header = document.createElement("div");
    header.className = "header";
    const brand = document.createElement("span");
    brand.className = "brand";
    brand.textContent = title;
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "close-btn";
    closeBtn.setAttribute("aria-label", "Закрыть");
    closeBtn.textContent = "✕";
    closeBtn.addEventListener("click", removeWidget);
    header.append(brand, closeBtn);

    const verdictRow = document.createElement("div");
    verdictRow.className = "verdict-row";
    const badge = document.createElement("span");
    badge.className = `badge ${badgeClass}`;
    badge.textContent = badgeText;
    verdictRow.appendChild(badge);

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent = detailText;

    card.append(header, verdictRow, summary);

    if (Array.isArray(topFindings) && topFindings.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "findings";
      for (const fTitle of topFindings.slice(0, 3)) {
        const li = document.createElement("li");
        li.textContent = String(fTitle);
        ul.appendChild(li);
      }
      card.appendChild(ul);
    }

    const actions = document.createElement("div");
    actions.className = "actions";
    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "link-btn";
    openBtn.textContent = "Открыть отчет →";
    openBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({
        type: "URL_CHECKER_OPEN_DASHBOARD",
        scanId: scanId || ""
      });
    });
    actions.appendChild(openBtn);
    card.appendChild(actions);
    root.append(style, card);
  }

  function isSensitiveCredentialField(el) {
    if (!el || !(el instanceof HTMLElement)) return false;
    const tag = el.tagName.toLowerCase();
    if (tag !== "input" && tag !== "textarea") return false;
    if (tag === "input" && (el.type || "").toLowerCase() === "password") {
      return true;
    }
    try {
      const cs = window.getComputedStyle(el);
      const textSec = cs.getPropertyValue("-webkit-text-security") || "";
      if (textSec && textSec !== "none") {
        return true;
      }
    } catch (_e) {
      // Ignore computedStyle errors
    }
    const attrs = `${el.getAttribute("name") || ""} ${el.getAttribute("id") || ""} ${el.getAttribute("placeholder") || ""} ${el.getAttribute("aria-label") || ""}`;
    return RUNTIME_SEED_HINT_RE.test(attrs);
  }

  function installRuntimeGuardListeners() {
    if (runtimeGuardInstalled) return;
    runtimeGuardInstalled = true;

    document.addEventListener(
      "focusin",
      (ev) => {
        if (!runtimeGuardConfig || passwordAlertShown) return;
        if (isSensitiveCredentialField(ev.target)) {
          passwordAlertShown = true;
          renderRuntimeGuardAlert({
            title: "🛡️ URL Checker — Защита ввода данных",
            badgeText: `${runtimeGuardConfig.verdict || "SUSPICIOUS"} • Риск ${runtimeGuardConfig.risk_score ?? 0}/100`,
            badgeClass: "badge-SUSPICIOUS",
            detailText:
              "Вы перешли к полю ввода пароля или секретной фразы на подозрительном сайте. Убедитесь, что адрес в адресной строке подлинный.",
            scanId: runtimeGuardConfig.scan_id,
            topFindings: runtimeGuardConfig.top_findings || []
          });
        }
      },
      true
    );

    document.addEventListener(
      "copy",
      (ev) => {
        if (!runtimeGuardConfig) return;
        let copiedText = "";
        try {
          copiedText = ev.clipboardData?.getData("text/plain") || "";
        } catch (_e) {
          copiedText = "";
        }
        if (!copiedText && window.getSelection) {
          copiedText = String(window.getSelection() || "");
        }
        if (copiedText && RUNTIME_SHELL_CMD_RE.test(copiedText)) {
          renderRuntimeGuardAlert({
            title: "🚨 URL Checker — Обнаружен ClickFix / Pastejacking",
            badgeText: "CRITICAL • Буфер обмена",
            badgeClass: "badge-CRITICAL",
            detailText:
              "В буфер обмена скопирована команда системного терминала (PowerShell / mshta / cURL). Не вставляйте её в Win+R или терминал!",
            scanId: runtimeGuardConfig.scan_id,
            topFindings: [copiedText.slice(0, 120)]
          });
        }
      },
      true
    );
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) {
      return false;
    }
    if (message?.type === "URL_CHECKER_GET_DOM_SNAPSHOT") {
      sendResponse({
        html: captureSanitizedDomSnapshot()
      });
      return false;
    }

    if (message?.type === "URL_CHECKER_ENABLE_RUNTIME_GUARD" && message.guard) {
      runtimeGuardConfig = message.guard;
      passwordAlertShown = false;
      installRuntimeGuardListeners();
      return false;
    }

    if (message?.type === "URL_CHECKER_TOAST_LOADING") {
      renderLoadingToast(message.url);
    } else if (message?.type === "URL_CHECKER_TOAST_RESULT") {
      renderResultToast(message.report);
    } else if (message?.type === "URL_CHECKER_TOAST_ERROR") {
      renderErrorToast(message.url, message.error);
    }
    return false;
  });
})();
