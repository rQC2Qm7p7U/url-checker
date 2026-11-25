/**
 * Pre-Click / Hover Link Guard (ISOLATED world content script).
 * Zero MutationObserver, zero DOM walk, zero network on hover.
 * Shows a compact closed-Shadow-DOM tooltip only for risky, mismatched, or shortened links.
 */
(function initHoverGuardModule(root) {
  "use strict";

  const HOVER_DEBOUNCE_MS = 180;
  const HIDE_GRACE_MS = 220;
  const DETACH_POLL_MS = 250;
  const MAX_TEXT_SNIPPET = 1024;
  const MAX_URL_DISPLAY = 360;

  function truncateText(val, maxLen = MAX_URL_DISPLAY) {
    const str = typeof val === "string" ? val : String(val ?? "");
    return str.length > maxLen ? str.slice(0, maxLen) + "…" : str;
  }

  function getTooltipStyles() {
    return `
      :host {
        all: initial;
      }
      .hg-card {
        box-sizing: border-box;
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        width: 340px;
        max-width: calc(100vw - 24px);
        background: #0f172a;
        color: #f8fafc;
        border: 1px solid #334155;
        border-radius: 12px;
        box-shadow: 0 18px 30px -6px rgba(2, 6, 23, 0.72), 0 0 0 1px rgba(255, 255, 255, 0.04);
        padding: 11px 13px;
        line-height: 1.4;
        font-size: 12.5px;
        pointer-events: auto;
        opacity: 1;
        transform: translateY(0);
      }
      @media (prefers-reduced-motion: no-preference) {
        .hg-card {
          transition: opacity 0.14s ease, transform 0.14s ease;
        }
        @starting-style {
          .hg-card {
            opacity: 0;
            transform: translateY(4px);
          }
        }
      }
      .hg-card[data-verdict="CRITICAL"] {
        border-color: #ef4444;
      }
      .hg-card[data-verdict="DANGEROUS"] {
        border-color: #f97316;
      }
      .hg-card[data-verdict="SUSPICIOUS"] {
        border-color: #f59e0b;
      }
      .hg-top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 6px;
      }
      .hg-badge {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 2px 8px;
        border-radius: 999px;
        font-weight: 700;
        font-size: 11.5px;
        letter-spacing: 0.01em;
      }
      .hg-badge-CRITICAL {
        background: rgba(239, 68, 68, 0.22);
        color: #fca5a5;
      }
      .hg-badge-DANGEROUS {
        background: rgba(249, 115, 22, 0.22);
        color: #fdba74;
      }
      .hg-badge-SUSPICIOUS {
        background: rgba(245, 158, 11, 0.22);
        color: #fde68a;
      }
      .hg-badge-UNVERIFIED, .hg-badge-UNKNOWN {
        background: rgba(56, 189, 248, 0.18);
        color: #7dd3fc;
      }
      .hg-badge-SAFE {
        background: rgba(34, 197, 94, 0.2);
        color: #86efac;
      }
      .hg-close {
        background: transparent;
        border: none;
        color: #94a3b8;
        cursor: pointer;
        font-size: 14px;
        line-height: 1;
        padding: 3px 6px;
        border-radius: 6px;
      }
      .hg-close:hover, .hg-close:focus-visible {
        color: #f8fafc;
        background: #1e293b;
        outline: none;
      }
      .hg-summary {
        color: #e2e8f0;
        font-size: 12px;
        margin-bottom: 6px;
      }
      .hg-dest-label {
        font-size: 11px;
        color: #94a3b8;
        margin-bottom: 3px;
      }
      .hg-url {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 11px;
        color: #cbd5e1;
        background: #020617;
        border: 1px solid #1e293b;
        border-radius: 7px;
        padding: 5px 7px;
        word-break: break-all;
        max-height: 68px;
        overflow-y: auto;
        margin-bottom: 7px;
      }
      .hg-findings {
        margin: 0 0 8px 0;
        padding-left: 15px;
        color: #cbd5e1;
        font-size: 11.5px;
      }
      .hg-findings li {
        margin-bottom: 2px;
      }
      .hg-note {
        font-size: 11.5px;
        color: #bae6fd;
        background: rgba(14, 116, 144, 0.24);
        border: 1px solid rgba(56, 189, 248, 0.3);
        border-radius: 7px;
        padding: 5px 8px;
        margin-bottom: 7px;
      }
      .hg-actions {
        display: flex;
        align-items: center;
        justify-content: flex-end;
        flex-wrap: wrap;
        gap: 6px;
      }
      .hg-btn {
        font-family: inherit;
        font-size: 11.5px;
        font-weight: 600;
        border-radius: 7px;
        padding: 5px 9px;
        cursor: pointer;
        border: 1px solid transparent;
      }
      .hg-btn:disabled {
        opacity: 0.68;
        cursor: default;
      }
      .hg-btn-primary {
        background: #38bdf8;
        color: #082f49;
      }
      .hg-btn-primary:hover:not(:disabled), .hg-btn-primary:focus-visible {
        background: #7dd3fc;
        outline: none;
      }
      .hg-btn-secondary {
        background: #1e293b;
        color: #cbd5e1;
        border-color: #475569;
      }
      .hg-btn-secondary:hover:not(:disabled), .hg-btn-secondary:focus-visible {
        background: #334155;
        color: #f8fafc;
        outline: none;
      }
    `;
  }

  function formatBadgeLabel(verdict, riskScore, isShortener) {
    if (verdict === "CRITICAL") return `🔴 ОПАСНО • Риск ${riskScore}/100`;
    if (verdict === "DANGEROUS") return `🟠 Высокий риск • ${riskScore}/100`;
    if (verdict === "SUSPICIOUS") return `🟡 Подозрительно • ${riskScore}/100`;
    if (verdict === "SAFE") return `🟢 Проверено • Риск ${riskScore}/100`;
    if (isShortener) return "🔍 Сокращённая ссылка";
    return "⚪ Требует внимания";
  }

  function mountHoverGuard({ win = window, doc = document, chromeApi = globalThis.chrome } = {}) {
    let pendingAnchor = null;
    let activeAnchor = null;
    let hoverTimer = null;
    let hideGraceTimer = null;
    let detachCheckTimer = null;
    let pointerInsideTooltip = false;
    let inspectSeq = 0;

    let hostEl = null;
    let shadowRoot = null;

    function clearHoverTimer() {
      if (hoverTimer !== null) {
        win.clearTimeout(hoverTimer);
        hoverTimer = null;
      }
      pendingAnchor = null;
    }

    function clearHideGraceTimer() {
      if (hideGraceTimer !== null) {
        win.clearTimeout(hideGraceTimer);
        hideGraceTimer = null;
      }
    }

    function stopDetachGuard() {
      if (detachCheckTimer !== null) {
        win.clearInterval(detachCheckTimer);
        detachCheckTimer = null;
      }
    }

    function hideTooltip() {
      inspectSeq += 1;
      clearHoverTimer();
      clearHideGraceTimer();
      stopDetachGuard();
      pointerInsideTooltip = false;
      activeAnchor = null;
      if (hostEl && hostEl.parentNode) {
        hostEl.parentNode.removeChild(hostEl);
      }
      hostEl = null;
      shadowRoot = null;
    }

    function scheduleHideWithGrace() {
      clearHideGraceTimer();
      hideGraceTimer = win.setTimeout(() => {
        hideGraceTimer = null;
        if (!pointerInsideTooltip) {
          hideTooltip();
        }
      }, HIDE_GRACE_MS);
    }

    function startDetachGuard() {
      stopDetachGuard();
      detachCheckTimer = win.setInterval(() => {
        if (!activeAnchor || !activeAnchor.isConnected || doc.hidden) {
          hideTooltip();
        }
      }, DETACH_POLL_MS);
    }

    function ensureShadowHost() {
      if (hostEl && shadowRoot && doc.documentElement && doc.documentElement.contains(hostEl)) {
        return { host: hostEl, root: shadowRoot };
      }
      hostEl = doc.createElement("div");
      hostEl.setAttribute("data-url-checker-hover", "true");
      hostEl.style.all = "initial";
      hostEl.style.position = "fixed";
      hostEl.style.left = "12px";
      hostEl.style.top = "12px";
      hostEl.style.zIndex = "2147483647";
      hostEl.style.pointerEvents = "none";

      shadowRoot = hostEl.attachShadow({ mode: "closed" });
      if (doc.documentElement) {
        doc.documentElement.appendChild(hostEl);
      }
      return { host: hostEl, root: shadowRoot };
    }

    function positionTooltipNearAnchor(anchor, cardEl) {
      if (!hostEl || !anchor || typeof anchor.getBoundingClientRect !== "function") return;
      const anchorRect = anchor.getBoundingClientRect();
      if (anchorRect.width === 0 && anchorRect.height === 0) {
        hideTooltip();
        return;
      }
      const vw = Math.max(320, Number(win.innerWidth) || 1024);
      const vh = Math.max(240, Number(win.innerHeight) || 768);
      const cardRect =
        cardEl && typeof cardEl.getBoundingClientRect === "function"
          ? cardEl.getBoundingClientRect()
          : { width: 340, height: 150 };
      const cardW = Math.min(cardRect.width || 340, vw - 24);
      const cardH = cardRect.height || 150;

      const gap = 8;
      const margin = 12;
      let top = anchorRect.bottom + gap;
      if (top + cardH > vh - margin && anchorRect.top > vh - anchorRect.bottom) {
        top = Math.max(margin, anchorRect.top - cardH - gap);
      } else if (top + cardH > vh - margin) {
        top = Math.max(margin, vh - cardH - margin);
      }

      let left = anchorRect.left;
      if (left + cardW > vw - margin) {
        left = Math.max(margin, vw - cardW - margin);
      }
      if (left < margin) {
        left = margin;
      }

      hostEl.style.left = `${Math.round(left)}px`;
      hostEl.style.top = `${Math.round(top)}px`;
    }

    function safeSendMessage(payload) {
      if (!chromeApi?.runtime?.id || typeof chromeApi.runtime.sendMessage !== "function") {
        return Promise.resolve(null);
      }
      try {
        return Promise.resolve(chromeApi.runtime.sendMessage(payload)).catch(() => null);
      } catch (_err) {
        return Promise.resolve(null);
      }
    }

    function renderTooltip(anchor, result) {
      if (!anchor || !anchor.isConnected) return;
      activeAnchor = anchor;

      const { root } = ensureShadowHost();
      root.replaceChildren();

      const styleEl = doc.createElement("style");
      styleEl.textContent = getTooltipStyles();

      const allowedVerdicts = new Set(["SAFE", "UNVERIFIED", "UNKNOWN", "SUSPICIOUS", "DANGEROUS", "CRITICAL"]);
      const verdict = allowedVerdicts.has(result?.verdict) ? result.verdict : "UNVERIFIED";
      const riskScore = Number(result?.risk_score) || 0;

      const card = doc.createElement("div");
      card.className = "hg-card";
      card.setAttribute("role", "tooltip");
      card.dataset.verdict = verdict;

      card.addEventListener("pointerenter", () => {
        pointerInsideTooltip = true;
        clearHideGraceTimer();
      });
      card.addEventListener("pointerleave", () => {
        pointerInsideTooltip = false;
        scheduleHideWithGrace();
      });

      const topRow = doc.createElement("div");
      topRow.className = "hg-top";

      const badge = doc.createElement("span");
      badge.className = `hg-badge hg-badge-${verdict}`;
      badge.textContent = formatBadgeLabel(verdict, riskScore, Boolean(result?.is_shortener));

      const closeBtn = doc.createElement("button");
      closeBtn.type = "button";
      closeBtn.className = "hg-close";
      closeBtn.setAttribute("aria-label", "Закрыть предупреждение");
      closeBtn.textContent = "✕";
      closeBtn.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        hideTooltip();
      });

      topRow.append(badge, closeBtn);
      card.appendChild(topRow);

      const summaryEl = doc.createElement("div");
      summaryEl.className = "hg-summary";
      summaryEl.textContent = truncateText(
        result?.summary || "Обнаружены признаки маскировки или риска в адресе ссылки.",
        260
      );
      card.appendChild(summaryEl);

      const destLabel = doc.createElement("div");
      destLabel.className = "hg-dest-label";
      destLabel.textContent = result?.was_unwrapped
        ? `Целевой адрес (распаковано из ${truncateText((result.wrapper_hosts || [])[0] || "редиректора", 48)}):`
        : "Реальный адрес перехода:";
      card.appendChild(destLabel);

      const urlBox = doc.createElement("div");
      urlBox.className = "hg-url";
      urlBox.textContent = truncateText(result?.target_url || result?.original_url || "", MAX_URL_DISPLAY);
      card.appendChild(urlBox);

      const findingsList = doc.createElement("ul");
      findingsList.className = "hg-findings";
      const initialFindings = Array.isArray(result?.findings) ? result.findings.slice(0, 3) : [];
      for (const f of initialFindings) {
        if (!f?.title) continue;
        const li = doc.createElement("li");
        li.textContent = truncateText(f.title, 150);
        findingsList.appendChild(li);
      }
      if (findingsList.childNodes.length > 0) {
        card.appendChild(findingsList);
      } else {
        findingsList.hidden = true;
        card.appendChild(findingsList);
      }

      const noteBox = doc.createElement("div");
      noteBox.className = "hg-note";
      noteBox.hidden = true;
      card.appendChild(noteBox);

      const actions = doc.createElement("div");
      actions.className = "hg-actions";

      let currentInspectUrl = result?.target_url || result?.original_url || "";

      if (result?.can_unshorten) {
        const unshortenBtn = doc.createElement("button");
        unshortenBtn.type = "button";
        unshortenBtn.className = "hg-btn hg-btn-primary";
        unshortenBtn.setAttribute("data-action", "unshorten");
        unshortenBtn.textContent = "🔍 Раскрыть адрес";

        unshortenBtn.addEventListener("click", async (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          if (unshortenBtn.disabled) return;

          unshortenBtn.disabled = true;
          unshortenBtn.textContent = "⏳ Раскрываем...";
          noteBox.hidden = true;

          const resp = await safeSendMessage({
            type: "URL_CHECKER_UNSHORTEN_URL",
            url: currentInspectUrl
          });

          if (!activeAnchor || activeAnchor !== anchor || !anchor.isConnected) {
            return;
          }

          if (!resp || !resp.ok) {
            noteBox.hidden = false;
            noteBox.textContent = truncateText(
              resp?.error || "Не удалось раскрыть короткую ссылку.",
              220
            );
            unshortenBtn.disabled = false;
            unshortenBtn.textContent = "🔍 Раскрыть адрес";
            positionTooltipNearAnchor(anchor, card);
            return;
          }

          if (resp.mode === "lite_fallback") {
            noteBox.hidden = false;
            noteBox.textContent =
              resp.message ||
              "Открыта панель проверки. Подключите Deep Engine для серверного раскрытия редиректов.";
            unshortenBtn.textContent = "↗ Открыто в панели";
            positionTooltipNearAnchor(anchor, card);
            return;
          }

          const data = resp.data || {};
          if (resp.mode === "one_time_blocked" || (data.one_time_protected && !data.hops_count)) {
            noteBox.hidden = false;
            noteBox.textContent =
              data.summary ||
              "Ссылка содержит одноразовый токен — сетевой запрос пропущен, чтобы ссылка не сгорела.";
            unshortenBtn.textContent = "🔒 Одноразовая ссылка";
            positionTooltipNearAnchor(anchor, card);
            return;
          }

          // Update card with unshortened destination + evaluated verdict
          const nextVerdict = allowedVerdicts.has(data.verdict) ? data.verdict : "UNVERIFIED";
          const nextScore = Number(data.risk_score) || 0;
          card.dataset.verdict = nextVerdict;
          badge.className = `hg-badge hg-badge-${nextVerdict}`;
          badge.textContent = formatBadgeLabel(nextVerdict, nextScore, false);

          currentInspectUrl = data.final_url || currentInspectUrl;
          const hopsLabel = Number(data.hops_count) > 0 ? ` (переходов: ${data.hops_count})` : "";
          destLabel.textContent = `Конечный домен: ${truncateText(data.final_domain || data.final_host || "неизвестен", 80)}${hopsLabel}`;
          urlBox.textContent = truncateText(currentInspectUrl, MAX_URL_DISPLAY);
          summaryEl.textContent = truncateText(
            data.summary || `Конечный адрес: ${data.final_domain || currentInspectUrl}`,
            260
          );

          findingsList.replaceChildren();
          const nextFindings = Array.isArray(data.findings) ? data.findings.slice(0, 3) : [];
          for (const f of nextFindings) {
            if (!f?.title) continue;
            const li = doc.createElement("li");
            li.textContent = truncateText(f.title, 150);
            findingsList.appendChild(li);
          }
          findingsList.hidden = findingsList.childNodes.length === 0;

          if (data.one_time_protected) {
            noteBox.hidden = false;
            noteBox.textContent = "Обнаружен одноразовый токен — переход остановлен до погашения ссылки.";
          }

          unshortenBtn.remove();
          positionTooltipNearAnchor(anchor, card);
        });

        actions.appendChild(unshortenBtn);
      }

      const openReportBtn = doc.createElement("button");
      openReportBtn.type = "button";
      openReportBtn.className = "hg-btn hg-btn-secondary";
      openReportBtn.setAttribute("data-action", "open-dashboard");
      openReportBtn.textContent = "Проверить в панели ↗";
      openReportBtn.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        void safeSendMessage({
          type: "URL_CHECKER_OPEN_DASHBOARD",
          url: currentInspectUrl
        });
        hideTooltip();
      });
      actions.appendChild(openReportBtn);

      card.appendChild(actions);
      root.append(styleEl, card);

      positionTooltipNearAnchor(anchor, card);
      startDetachGuard();
    }

    async function inspectAnchorNow(anchor) {
      if (!anchor || !anchor.isConnected) return;
      const rawHrefAttr = typeof anchor.getAttribute === "function" ? anchor.getAttribute("href") || "" : "";
      if (!rawHrefAttr || rawHrefAttr.trim().startsWith("#")) return;

      const resolvedHref = String(anchor.href || rawHrefAttr).trim();
      if (!resolvedHref || resolvedHref.length > 8192) return;

      const seq = ++inspectSeq;
      const visibleText = String(anchor.textContent || "").slice(0, MAX_TEXT_SNIPPET);
      const pageHost = String(win.location?.hostname || "");

      const resp = await safeSendMessage({
        type: "URL_CHECKER_HOVER_INSPECT",
        href: resolvedHref,
        visibleText,
        pageHost
      });

      if (seq !== inspectSeq || !anchor.isConnected) return;
      if (!resp || !resp.ok || !resp.result || !resp.result.shouldShowTooltip) {
        if (activeAnchor === anchor) {
          hideTooltip();
        }
        return;
      }

      renderTooltip(anchor, resp.result);
    }

    function scheduleInspectForAnchor(anchor) {
      if (activeAnchor === anchor) {
        clearHideGraceTimer();
        return;
      }
      if (pendingAnchor === anchor && hoverTimer !== null) {
        return;
      }
      clearHoverTimer();
      pendingAnchor = anchor;
      hoverTimer = win.setTimeout(() => {
        hoverTimer = null;
        const targetAnchor = pendingAnchor;
        pendingAnchor = null;
        void inspectAnchorNow(targetAnchor);
      }, HOVER_DEBOUNCE_MS);
    }

    function findAnchorFromEvent(ev) {
      const t = ev?.target;
      if (!t || typeof t.closest !== "function") return null;
      if (hostEl && (t === hostEl || (typeof hostEl.contains === "function" && hostEl.contains(t)))) {
        return null;
      }
      return t.closest("a[href]");
    }

    function onPointerOver(ev) {
      const anchor = findAnchorFromEvent(ev);
      if (!anchor) return;
      scheduleInspectForAnchor(anchor);
    }

    function onPointerOut(ev) {
      const anchor = findAnchorFromEvent(ev);
      if (!anchor) return;
      const rel = ev.relatedTarget;
      if (rel && typeof anchor.contains === "function" && anchor.contains(rel)) {
        return;
      }
      if (pendingAnchor === anchor) {
        clearHoverTimer();
      }
      if (activeAnchor === anchor) {
        if (hostEl && rel && (rel === hostEl || (typeof hostEl.contains === "function" && hostEl.contains(rel)))) {
          return;
        }
        scheduleHideWithGrace();
      }
    }

    function onFocusIn(ev) {
      const anchor = findAnchorFromEvent(ev);
      if (!anchor) return;
      scheduleInspectForAnchor(anchor);
    }

    function onFocusOut(ev) {
      const anchor = findAnchorFromEvent(ev);
      if (!anchor) return;
      if (pendingAnchor === anchor) {
        clearHoverTimer();
      }
      if (activeAnchor === anchor) {
        scheduleHideWithGrace();
      }
    }

    function onMousedown(ev) {
      const t = ev?.target;
      if (hostEl && t && (t === hostEl || (typeof hostEl.contains === "function" && hostEl.contains(t)))) {
        return;
      }
      clearHoverTimer();
      if (activeAnchor) {
        hideTooltip();
      }
    }

    function onKeydown(ev) {
      if (ev?.key === "Escape") {
        hideTooltip();
      }
    }

    function onImmediateDismiss() {
      if (hoverTimer !== null || activeAnchor !== null) {
        hideTooltip();
      }
    }

    doc.addEventListener("pointerover", onPointerOver, { capture: true, passive: true });
    doc.addEventListener("pointerout", onPointerOut, { capture: true, passive: true });
    doc.addEventListener("focusin", onFocusIn, { capture: true, passive: true });
    doc.addEventListener("focusout", onFocusOut, { capture: true, passive: true });
    doc.addEventListener("scroll", onImmediateDismiss, { capture: true, passive: true });
    doc.addEventListener("wheel", onImmediateDismiss, { capture: true, passive: true });
    doc.addEventListener("mousedown", onMousedown, { capture: true, passive: true });
    doc.addEventListener("keydown", onKeydown, { capture: true, passive: true });
    win.addEventListener("blur", onImmediateDismiss, { passive: true });
    win.addEventListener("popstate", onImmediateDismiss, { passive: true });
    win.addEventListener("hashchange", onImmediateDismiss, { passive: true });

    return {
      hideTooltip,
      getActiveAnchor: () => activeAnchor,
      isTooltipVisible: () => Boolean(hostEl && hostEl.parentNode),
      getHostElement: () => hostEl
    };
  }

  root.UrlCheckerHoverGuard = { mountHoverGuard };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { mountHoverGuard };
  }

  if (typeof document !== "undefined" && typeof window !== "undefined" && !root.__urlCheckerHoverGuardDisableAutoMount) {
    if (!root.__urlCheckerHoverGuardLoaded) {
      root.__urlCheckerHoverGuardLoaded = true;
      mountHoverGuard();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
