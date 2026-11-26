/**
 * Scan Report DOM renderer module for URL Checker Dashboard.
 * Loaded via <script src="ui/report_renderer.js" defer> in dashboard.html.
 */
(function initReportRenderer(root) {
  function createReportRenderer({ els, formatters }) {
    const { VERDICT_COPY, SEVERITY_LABELS, formatDomainAge, deriveFallbackChecks } = formatters;

    function addFactPill(text, tone = "neutral") {
      const pill = document.createElement("span");
      pill.className = "fact-pill";
      pill.dataset.tone = tone;
      pill.textContent = text;
      els.trustFacts.appendChild(pill);
    }

    function renderChecksSection(report) {
      if (!els.checksSection) return;
      const rawChecks =
        Array.isArray(report.checks) && report.checks.length > 0
          ? report.checks
          : deriveFallbackChecks(report);

      if (!rawChecks.length) {
        els.checksSection.hidden = true;
        return;
      }

      els.checksSection.hidden = false;
      els.checksSummaryBadges.replaceChildren();
      els.checksActiveGrid.replaceChildren();
      els.checksSkippedList.replaceChildren();
      els.checksSkippedDetails.open = false;

      const failed = rawChecks.filter((c) => c.status === "fail");
      const warned = rawChecks.filter((c) => c.status === "warn");
      const passed = rawChecks.filter((c) => c.status === "pass");
      const skipped = rawChecks.filter((c) => c.status === "skipped");

      const addCounter = (status, text) => {
        const badge = document.createElement("span");
        badge.className = "checks-counter";
        badge.dataset.status = status;
        badge.textContent = text;
        els.checksSummaryBadges.appendChild(badge);
      };

      if (failed.length > 0) addCounter("fail", `✕ ${failed.length} не пройдено`);
      if (warned.length > 0) addCounter("warn", `! ${warned.length} внимание`);
      if (passed.length > 0) addCounter("pass", `✓ ${passed.length} пройдено`);

      const orderedActive = [...failed, ...warned, ...passed];
      const iconByStatus = { pass: "✓", warn: "!", fail: "✕" };
      const statusLabelRu = { pass: "пройдено", warn: "внимание", fail: "не пройдено" };

      for (const item of orderedActive) {
        const chip = document.createElement("span");
        chip.className = "check-chip";
        chip.dataset.status = item.status;
        chip.setAttribute("role", "listitem");
        const detailText = item.detail ? `${item.label} — ${item.detail}` : item.label;
        chip.title = detailText;
        chip.setAttribute(
          "aria-label",
          `${item.label}: ${statusLabelRu[item.status] || item.status}${item.detail ? ` — ${item.detail}` : ""}`
        );

        const icon = document.createElement("span");
        icon.className = "check-chip-icon";
        icon.setAttribute("aria-hidden", "true");
        icon.textContent = iconByStatus[item.status] || "•";

        const label = document.createElement("span");
        label.textContent = item.label;

        chip.append(icon, label);
        els.checksActiveGrid.appendChild(chip);
      }

      if (skipped.length > 0) {
        els.checksSkippedDetails.hidden = false;
        const previewNames = skipped.map((c) => c.label).join(", ");
        els.checksSkippedSummary.textContent = `Не выполнялись (${skipped.length}): ${previewNames}`;

        let needsApiKey = false;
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
          els.checksSkippedList.appendChild(row);

          if (item.detail && /API-ключ|Auth-Key/i.test(item.detail)) {
            needsApiKey = true;
          }
        }
        els.checksConfigHint.hidden = !needsApiKey;
      } else {
        els.checksSkippedDetails.hidden = true;
        els.checksConfigHint.hidden = true;
      }
    }

    function renderReport(report) {
      els.welcomeState.hidden = true;
      els.loadingState.hidden = true;
      els.reportContainer.hidden = false;

      const copy = VERDICT_COPY[report.verdict] || VERDICT_COPY.UNKNOWN;
      els.verdictBanner.dataset.verdict = report.verdict;
      els.verdictEmoji.textContent = copy.emoji;
      els.verdictHeadline.textContent = copy.headline;
      els.verdictAdvice.textContent = copy.advice;
      els.scoreChip.textContent = `Риск ${report.risk_score}/100 • ${report.duration_ms} мс`;
      els.reportTargetUrl.textContent = report.target_url;

      els.trustFacts.replaceChildren();
      if (report.engine_mode === "lite") {
        addFactPill("⚡ Lite-анализ в браузере", "neutral");
      }
      if (report.network.is_trusted_domain) {
        addFactPill("✅ Известный официальный сайт", "good");
      }
      if (report.network.ssl_valid === true) {
        addFactPill("🔒 Защищённое соединение", "good");
      } else if (report.network.ssl_valid === false) {
        addFactPill("⚠️ Проблема с SSL-сертификатом", "bad");
      }
      const ageLabel = formatDomainAge(report.network.domain_age_days);
      if (ageLabel) {
        const tone = report.network.domain_age_days <= 30 ? "warn" : "good";
        addFactPill(ageLabel, tone);
      }
      if (report.cached) {
        addFactPill("⚡ Быстрый ответ из кэша", "neutral");
      }

      let safeHref = "";
      if (report.verdict === "SAFE") {
        try {
          const u = new URL(report.final_url || report.target_url);
          if (u.protocol === "http:" || u.protocol === "https:") {
            safeHref = u.href;
          }
        } catch (_e) {
          safeHref = "";
        }
      }
      if (safeHref) {
        els.openSafeLinkBtn.href = safeHref;
        els.openSafeLinkBtn.hidden = false;
      } else {
        els.openSafeLinkBtn.hidden = true;
      }

      if (report.network.fetch_error) {
        els.fetchErrorBanner.hidden = false;
        els.fetchErrorBanner.textContent = `Примечание при загрузке: ${report.network.fetch_error}`;
      } else {
        els.fetchErrorBanner.hidden = true;
      }

      renderChecksSection(report);

      els.findingsList.replaceChildren();
      if (!report.findings || report.findings.length === 0) {
        els.findingsHeading.textContent = "Результаты проверки";
        const okMsg = document.createElement("p");
        okMsg.className = "muted";
        const domCheck = Array.isArray(report.checks)
          ? report.checks.find((c) => c.id === "dom_content")
          : null;
        if (domCheck && domCheck.status === "skipped") {
          okMsg.textContent = "Признаков подделки в URL не найдено; содержимое страницы не проверялось.";
        } else {
          okMsg.textContent = "Никаких подозрительных элементов, скрытых скриптов или попыток обмана не найдено.";
        }
        els.findingsList.appendChild(okMsg);
      } else {
        els.findingsHeading.textContent = `На что обратить внимание (${report.findings.length})`;
        for (const f of report.findings) {
          const card = document.createElement("div");
          card.className = "finding-card";
          card.dataset.severity = f.severity;

          const top = document.createElement("div");
          top.className = "finding-top";

          const title = document.createElement("span");
          title.className = "finding-title";
          title.textContent = f.title;

          const sev = document.createElement("span");
          sev.className = "severity-tag";
          sev.textContent = SEVERITY_LABELS[f.severity] || f.severity;

          top.append(title, sev);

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
          els.findingsList.appendChild(card);
        }
      }

      els.reportFinalUrl.textContent = report.final_url || report.target_url;
      const statusStr = report.network.status_code ? `HTTP ${report.network.status_code}` : "Без сети";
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
      els.metricHttpIp.textContent = `${statusStr} (${ipStr})${sslTag}`;
      els.metricPasswords.textContent = `${report.dom_stats.forms_count || 0} форм • ${report.dom_stats.password_inputs} пар. • ${report.dom_stats.seed_phrase_inputs} seed`;
      els.metricScripts.textContent = `${report.dom_stats.external_scripts_scanned}/${report.dom_stats.external_scripts_total} JS • ${report.dom_stats.unpacked_blocks || 0} расп. • ${report.dom_stats.hidden_iframes} фрейм.`;

      els.redirectChainList.replaceChildren();
      const chain = report.network.redirect_chain?.length
        ? report.network.redirect_chain
        : [report.target_url];
      for (const hop of chain) {
        const li = document.createElement("li");
        li.textContent = hop;
        els.redirectChainList.appendChild(li);
      }
    }

    return { renderReport, renderChecksSection };
  }

  root.UrlCheckerReportRenderer = { createReportRenderer };
})(globalThis);
