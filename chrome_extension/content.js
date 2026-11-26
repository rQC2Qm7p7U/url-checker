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
        width: 380px;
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
      .toast-card-critical {
        border-color: #ef4444;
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
      .brand-danger {
        color: #fca5a5;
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
        padding: 6px 8px;
        border-radius: 6px;
        word-break: break-all;
        max-height: 96px;
        overflow-y: auto;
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
        flex-wrap: wrap;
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
      .reject-btn {
        display: inline-block;
        background: #dc2626;
        color: #ffffff;
        border: none;
        cursor: pointer;
        font-weight: 700;
        font-size: 12px;
        padding: 7px 11px;
        border-radius: 6px;
      }
      .reject-btn:hover {
        background: #ef4444;
      }
      .secondary-btn {
        display: inline-block;
        background: #1e293b;
        color: #cbd5e1;
        border: 1px solid #475569;
        cursor: pointer;
        font-weight: 600;
        font-size: 12px;
        padding: 6px 10px;
        border-radius: 6px;
      }
      .secondary-btn:hover:not(:disabled) {
        background: #334155;
        color: #f8fafc;
      }
      .secondary-btn:disabled {
        opacity: 0.7;
        cursor: default;
      }
      .offscreen-copy-ta {
        position: fixed;
        left: -9999px;
        top: 0;
        width: 1px;
        height: 1px;
        opacity: 0;
        pointer-events: none;
      }
    `;
  }

  function truncateUntrustedText(val, maxLen = 500) {
    const str = typeof val === "string" ? val : String(val ?? "");
    return str.length > maxLen ? str.slice(0, maxLen) : str;
  }

  function removeWidget() {
    if (hostElementRef && hostElementRef.parentNode) {
      hostElementRef.parentNode.removeChild(hostElementRef);
    }
    hostElementRef = null;
    shadowRootRef = null;
  }

  function renderLoadingToast(targetUrl) {
    if (activeWeb3GateReq) return;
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
    urlBox.textContent = truncateUntrustedText(targetUrl, 500);

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent = "Проверка DOM, внешних JS-скриптов, редиректов и сигнатур эксплойтов...";

    card.append(header, urlBox, summary);
    root.append(style, card);
  }

  function renderResultToast(report) {
    if (activeWeb3GateReq) return;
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
    urlBox.textContent = truncateUntrustedText(report.final_url || report.target_url, 500);

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent = truncateUntrustedText(report.summary, 500);

    card.append(header, verdictRow, urlBox, summary);

    if (Array.isArray(report.findings) && report.findings.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "findings";
      for (const f of report.findings.slice(0, 3)) {
        const li = document.createElement("li");
        li.textContent = `${truncateUntrustedText(f.title, 180)} (+${f.score_impact})`;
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
    if (activeWeb3GateReq) return;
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
    urlBox.textContent = truncateUntrustedText(targetUrl, 500);

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent = truncateUntrustedText(errorMessage, 500);

    card.append(header, urlBox, summary);
    root.append(style, card);
  }

  const MAX_SNAPSHOT_CHARS = 1500000;
  const MAX_QR_CANVAS_CAPTURES = 3;
  const MAX_QR_CANVAS_DATA_URL_LEN = 350000;

  function captureVisibleQrCanvases(origRoot, cloneRoot) {
    const origCanvases = origRoot.querySelectorAll("canvas");
    const cloneCanvases = cloneRoot.querySelectorAll("canvas");
    const pairCount = Math.min(origCanvases.length, cloneCanvases.length);
    let captured = 0;

    for (let i = 0; i < pairCount && captured < MAX_QR_CANVAS_CAPTURES; i += 1) {
      const origCanvas = origCanvases[i];
      const cloneCanvas = cloneCanvases[i];
      if (!origCanvas || !cloneCanvas) continue;
      if (
        (typeof origCanvas.hasAttribute === "function" && origCanvas.hasAttribute("hidden")) ||
        (typeof origCanvas.getAttribute === "function" && origCanvas.getAttribute("aria-hidden") === "true")
      ) {
        continue;
      }

      try {
        if (typeof window.getComputedStyle === "function") {
          const cs = window.getComputedStyle(origCanvas);
          if (
            cs &&
            (cs.display === "none" ||
              cs.visibility === "hidden" ||
              (cs.opacity !== "" && cs.opacity !== undefined && Number(cs.opacity) === 0))
          ) {
            continue;
          }
        }
      } catch (_styleErr) {
        // Ignore computed style errors
      }

      let w = 0;
      let h = 0;
      if (typeof origCanvas.getBoundingClientRect === "function") {
        const rect = origCanvas.getBoundingClientRect();
        w = Number(rect?.width || 0);
        h = Number(rect?.height || 0);
      } else {
        w = Number(origCanvas.width || (origCanvas.getAttribute && origCanvas.getAttribute("width")) || 0);
        h = Number(origCanvas.height || (origCanvas.getAttribute && origCanvas.getAttribute("height")) || 0);
      }
      if (!(w >= 64 && w <= 600 && h >= 64 && h <= 600)) continue;
      const ratio = w / h;
      if (ratio < 0.8 || ratio > 1.25) continue;

      const bufW = Number(origCanvas.width || w);
      const bufH = Number(origCanvas.height || h);
      if (!(bufW >= 21 && bufW <= 600 && bufH >= 21 && bufH <= 600)) continue;

      try {
        if (typeof origCanvas.toDataURL === "function") {
          const dataUrl = origCanvas.toDataURL("image/png");
          if (
            typeof dataUrl === "string" &&
            dataUrl.startsWith("data:image/png;base64,") &&
            dataUrl.length <= MAX_QR_CANVAS_DATA_URL_LEN
          ) {
            cloneCanvas.setAttribute("data-uc-qr-png", dataUrl);
            captured += 1;
          }
        }
      } catch (_taintedErr) {
        // Ignore SecurityError on cross-origin tainted canvases
      }
    }
  }

  function captureSanitizedDomSnapshot() {
    if (!document.documentElement) return "";
    const clone = document.documentElement.cloneNode(true);
    // Очищаем любые поддельные атрибуты data-uc-qr-png со страницы до снятия реальных <canvas>
    const preExistingQrAttrs = clone.querySelectorAll("[data-uc-qr-png]");
    for (const el of preExistingQrAttrs) {
      el.removeAttribute("data-uc-qr-png");
    }
    captureVisibleQrCanvases(document.documentElement, clone);
    // Удаляем собственные виджеты сканера и hover-тултипа из слепка
    const ownWidgets = clone.querySelectorAll("[data-url-checker-widget], [data-url-checker-hover]");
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
    /(?:\b(?:powershell|pwsh|mshta|certutil|bitsadmin|regsvr32|rundll32|msiexec)(?:\.exe)?\b|\bcmd(?:\.exe)?\s+\/[ck]\b|\b(?:Invoke-WebRequest|Invoke-Expression|Invoke-RestMethod|iwr|iex)\b|(?:^|[\s;|&(])-(?:EncodedCommand|enc)\b|\b(?:curl|wget)\b[^\r\n|]{1,400}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\bosascript\s+-e\b|\bbase64\s+(?:-d|-D|--decode)\b[^\r\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b)/i;
  const RUNTIME_SEED_HINT_RE =
    /\b(?:seed|mnemonic|recovery\s*phrase|12[\s-]*words|24[\s-]*words|private\s*key|сид|мнемоник)/i;

  let runtimeGuardConfig = null;
  let runtimeGuardInstalled = false;
  let passwordAlertShown = false;
  let bypassCopyGuardOnce = false;

  // Private MessageChannel state (ISOLATED <-> MAIN)
  let runtimePort = null;
  let pendingBootstrapCleanup = null;
  const pendingWeb3Queue = [];
  const MAX_WEB3_QUEUE = 10;
  let activeWeb3GateReq = null;

  async function copyTextIntentionally(rawText) {
    const safeText = truncateUntrustedText(rawText, 500);
    if (!safeText) return false;

    bypassCopyGuardOnce = true;
    try {
      if (
        window.isSecureContext &&
        navigator.clipboard &&
        typeof navigator.clipboard.writeText === "function"
      ) {
        await navigator.clipboard.writeText(safeText);
        bypassCopyGuardOnce = false;
        return true;
      }
    } catch (_clipErr) {
      // Fall through to Shadow DOM textarea + execCommand('copy') fallback
    }

    try {
      const root = ensureClosedShadowContainer();
      const ta = document.createElement("textarea");
      ta.className = "offscreen-copy-ta";
      ta.setAttribute("readonly", "");
      ta.value = safeText;
      root.appendChild(ta);
      if (typeof ta.focus === "function") ta.focus();
      if (typeof ta.select === "function") ta.select();
      if (typeof ta.setSelectionRange === "function") {
        ta.setSelectionRange(0, safeText.length);
      }
      const ok = Boolean(document.execCommand && document.execCommand("copy"));
      ta.remove();
      return ok;
    } catch (_execErr) {
      return false;
    } finally {
      bypassCopyGuardOnce = false;
    }
  }

  function renderRuntimeGuardAlert({ title, badgeText, badgeClass, detailText, scanId, topFindings = [] }) {
    if (activeWeb3GateReq) return;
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
        li.textContent = truncateUntrustedText(fTitle, 200);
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

  function renderClipboardBlockedAlert(rawBlockedCommand) {
    if (activeWeb3GateReq) return;
    const safeCmd = truncateUntrustedText(rawBlockedCommand, 500);
    const root = ensureClosedShadowContainer();
    root.replaceChildren();

    const style = document.createElement("style");
    style.textContent = getBaseStyles();

    const card = document.createElement("div");
    card.className = "toast-card toast-card-critical";

    const header = document.createElement("div");
    header.className = "header";
    const brand = document.createElement("span");
    brand.className = "brand brand-danger";
    brand.textContent = "🚨 URL Checker — Заблокирован ClickFix";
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
    badge.className = "badge badge-CRITICAL";
    badge.textContent = "CRITICAL • Буфер обмена защищён";
    verdictRow.appendChild(badge);

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent =
      "Скрытая запись системной команды (PowerShell / mshta / cURL) в буфер обмена заблокирована. Не вставляйте команды с сайтов в Win+R или терминал!";

    const cmdBox = document.createElement("div");
    cmdBox.className = "url-box";
    cmdBox.textContent = safeCmd;

    const actions = document.createElement("div");
    actions.className = "actions";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "secondary-btn";
    copyBtn.setAttribute("data-action", "copy-intentionally");
    copyBtn.textContent = "Скопировать осознанно";
    copyBtn.addEventListener("click", async () => {
      const ok = await copyTextIntentionally(safeCmd);
      if (ok) {
        copyBtn.textContent = "✓ Скопировано";
        copyBtn.disabled = true;
      } else {
        copyBtn.textContent = "Не удалось скопировать";
      }
    });

    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "link-btn";
    openBtn.textContent = "Открыть отчет →";
    openBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({
        type: "URL_CHECKER_OPEN_DASHBOARD",
        scanId: runtimeGuardConfig?.scan_id || ""
      });
    });

    actions.append(copyBtn, openBtn);
    card.append(header, verdictRow, summary, cmdBox, actions);
    root.append(style, card);
  }

  function resolveActiveWeb3Gate(decision) {
    const current = activeWeb3GateReq;
    activeWeb3GateReq = null;
    if (current && runtimePort) {
      try {
        runtimePort.postMessage({
          reqId: current.reqId,
          decision: decision === "allow" ? "allow" : "reject"
        });
      } catch (_err) {
        // Ignore closed port
      }
    }
    if (pendingWeb3Queue.length > 0) {
      showNextWeb3DecisionGate();
    } else {
      removeWidget();
    }
  }

  function showNextWeb3DecisionGate() {
    if (activeWeb3GateReq || pendingWeb3Queue.length === 0) return;
    const reqItem = pendingWeb3Queue.shift();
    activeWeb3GateReq = reqItem;

    const root = ensureClosedShadowContainer();
    root.replaceChildren();

    const style = document.createElement("style");
    style.textContent = getBaseStyles();

    const card = document.createElement("div");
    card.className = "toast-card toast-card-critical";

    const header = document.createElement("div");
    header.className = "header";
    const brand = document.createElement("span");
    brand.className = "brand brand-danger";
    brand.textContent = "🛑 URL Checker — Защита Web3-кошелька";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "close-btn";
    closeBtn.setAttribute("aria-label", "Отклонить и закрыть");
    closeBtn.textContent = "✕";
    closeBtn.addEventListener("click", () => resolveActiveWeb3Gate("reject"));
    header.append(brand, closeBtn);

    const verdictRow = document.createElement("div");
    verdictRow.className = "verdict-row";
    const isCritical = reqItem.severity === "CRITICAL";
    const badge = document.createElement("span");
    badge.className = isCritical ? "badge badge-CRITICAL" : "badge badge-DANGEROUS";
    badge.textContent = `${isCritical ? "CRITICAL" : "HIGH"} • ${reqItem.method}`;
    verdictRow.appendChild(badge);

    const summary = document.createElement("div");
    summary.className = "summary";
    summary.textContent =
      reqItem.reason ||
      "Подозрительный сайт запрашивает опасную операцию в криптокошельке.";

    const previewBox = document.createElement("div");
    previewBox.className = "url-box";
    previewBox.textContent = reqItem.preview || reqItem.method;

    const actions = document.createElement("div");
    actions.className = "actions";

    const allowBtn = document.createElement("button");
    allowBtn.type = "button";
    allowBtn.className = "secondary-btn";
    allowBtn.setAttribute("data-action", "web3-allow");
    allowBtn.textContent = "Продолжить в кошельке";
    allowBtn.addEventListener("click", () => resolveActiveWeb3Gate("allow"));

    const rejectBtn = document.createElement("button");
    rejectBtn.type = "button";
    rejectBtn.className = "reject-btn";
    rejectBtn.setAttribute("data-action", "web3-reject");
    rejectBtn.textContent = "🛑 Отклонить запрос (рекомендуется)";
    rejectBtn.addEventListener("click", () => resolveActiveWeb3Gate("reject"));

    actions.append(allowBtn, rejectBtn);
    card.append(header, verdictRow, summary, previewBox, actions);
    root.append(style, card);
  }

  function attachRuntimePort(port) {
    if (runtimePort && runtimePort !== port) {
      if (activeWeb3GateReq) {
        try {
          runtimePort.postMessage({ reqId: activeWeb3GateReq.reqId, decision: "reject" });
        } catch (_e) {
          // Ignore
        }
        activeWeb3GateReq = null;
      }
      while (pendingWeb3Queue.length > 0) {
        const queued = pendingWeb3Queue.shift();
        try {
          runtimePort.postMessage({ reqId: queued.reqId, decision: "reject" });
        } catch (_e) {
          // Ignore
        }
      }
      try {
        if (typeof runtimePort.close === "function") {
          runtimePort.close();
        }
      } catch (_e) {
        // Ignore
      }
    }

    runtimePort = port;
    port.onmessage = (ev) => {
      const data = ev && ev.data;
      if (!data || typeof data !== "object") return;

      if (data.kind === "CLIPBOARD_SHELL_BLOCKED") {
        renderClipboardBlockedAlert(truncateUntrustedText(data.text, 500));
        return;
      }

      if (data.kind === "WEB3_DECISION_REQUEST") {
        const reqId = typeof data.reqId === "string" ? data.reqId.slice(0, 120) : "";
        if (!reqId) return;
        if (pendingWeb3Queue.length >= MAX_WEB3_QUEUE) {
          try {
            port.postMessage({ reqId, decision: "reject" });
          } catch (_e) {
            // Ignore
          }
          return;
        }
        pendingWeb3Queue.push({
          reqId,
          severity: data.severity === "CRITICAL" ? "CRITICAL" : "HIGH",
          chain: truncateUntrustedText(data.chain || "evm", 32),
          method: truncateUntrustedText(data.method || "unknown", 80),
          reason: truncateUntrustedText(data.reason || "", 300),
          preview: truncateUntrustedText(data.preview || "", 500)
        });
        showNextWeb3DecisionGate();
      }
    };

    if (typeof port.start === "function") {
      port.start();
    }
  }

  function prepareBootstrapChannelListener(expectedInitToken) {
    if (typeof pendingBootstrapCleanup === "function") {
      pendingBootstrapCleanup();
    }

    const cleanupTimer = setTimeout(() => {
      if (typeof pendingBootstrapCleanup === "function") {
        pendingBootstrapCleanup();
      }
    }, 10000);

    function onBootstrapMessage(ev) {
      if (ev.source !== window) return;
      const payload = ev.data;
      if (!payload || typeof payload !== "object" || payload.__uc_init !== expectedInitToken) {
        return;
      }
      const transferredPort = ev.ports && ev.ports[0];
      if (!transferredPort) return;

      if (typeof ev.stopImmediatePropagation === "function") {
        ev.stopImmediatePropagation();
      }
      cleanup();
      attachRuntimePort(transferredPort);
    }

    function cleanup() {
      clearTimeout(cleanupTimer);
      window.removeEventListener("message", onBootstrapMessage, true);
      if (pendingBootstrapCleanup === cleanup) {
        pendingBootstrapCleanup = null;
      }
    }

    pendingBootstrapCleanup = cleanup;
    window.addEventListener("message", onBootstrapMessage, true);
  }

  function isSensitiveCredentialField(el) {
    if (!el || typeof el !== "object" || typeof el.tagName !== "string") return false;
    const tag = el.tagName.toLowerCase();
    if (tag !== "input" && tag !== "textarea") return false;
    if (tag === "input" && String(el.type || "").toLowerCase() === "password") {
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
    const getAttr = typeof el.getAttribute === "function" ? (k) => el.getAttribute(k) || "" : () => "";
    const attrs = `${getAttr("name")} ${getAttr("id")} ${getAttr("placeholder")} ${getAttr("aria-label")}`;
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
        if (bypassCopyGuardOnce) {
          bypassCopyGuardOnce = false;
          return;
        }
        if (!runtimeGuardConfig) return;
        let copiedText = "";
        try {
          copiedText = ev.clipboardData?.getData("text/plain") || "";
        } catch (_e) {
          copiedText = "";
        }
        if (!copiedText) {
          try {
            const active = document.activeElement;
            const tag = active && active.tagName ? active.tagName.toLowerCase() : "";
            if ((tag === "input" || tag === "textarea") && typeof active.value === "string") {
              const start = typeof active.selectionStart === "number" ? active.selectionStart : 0;
              const end = typeof active.selectionEnd === "number" ? active.selectionEnd : active.value.length;
              copiedText = end > start ? active.value.slice(start, end) : active.value;
            }
          } catch (_e) {
            copiedText = "";
          }
        }
        if (!copiedText && window.getSelection) {
          copiedText = String(window.getSelection() || "");
        }
        if (copiedText && RUNTIME_SHELL_CMD_RE.test(copiedText.slice(0, 4096))) {
          try {
            ev.clipboardData?.setData("text/plain", "");
            if (typeof ev.preventDefault === "function") {
              ev.preventDefault();
            }
          } catch (_e) {
            // Ignore read-only clipboardData
          }
          renderClipboardBlockedAlert(copiedText.slice(0, 500));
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

    if (message?.type === "URL_CHECKER_PREPARE_RUNTIME_CHANNEL") {
      const initToken = typeof message.initToken === "string" ? message.initToken : "";
      if (!initToken) {
        sendResponse({ ready: false });
        return false;
      }
      if (message.guard && typeof message.guard === "object") {
        runtimeGuardConfig = message.guard;
        passwordAlertShown = false;
      }
      installRuntimeGuardListeners();
      prepareBootstrapChannelListener(initToken);
      sendResponse({ ready: true });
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
