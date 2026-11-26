/**
 * Pure UI formatting helpers & copy constants for URL Checker Dashboard.
 * Works both in Chrome Extension pages (globalThis.UrlCheckerFormatters) and Node tests (module.exports).
 */
(function initFormatters(root) {
  const VERDICT_COPY = {
    SAFE: {
      emoji: "🟢",
      headline: "Безопасно — можно открывать",
      advice: "Признаков фишинга, обмана или вредоносного кода не обнаружено.",
      short: "Безопасно",
    },
    SUSPICIOUS: {
      emoji: "🟡",
      headline: "Будьте осторожны",
      advice: "Есть сомнительные признаки. Убедитесь, что доверяете отправителю, и не вводите пароли.",
      short: "Осторожно",
    },
    DANGEROUS: {
      emoji: "🟠",
      headline: "Опасно — высокий риск",
      advice: "Сайт похож на фишинг или содержит опасные скрипты. Не вводите личные данные.",
      short: "Опасно",
    },
    CRITICAL: {
      emoji: "🔴",
      headline: "Критическая угроза — не переходите",
      advice: "Обнаружены явные признаки атаки, кражи данных или вредоносного ПО.",
      short: "Угроза",
    },
    UNKNOWN: {
      emoji: "⚪",
      headline: "Не удалось проверить сайт",
      advice: "Страница не ответила на запрос. Будьте осторожны при переходе.",
      short: "Не проверено",
    },
    UNVERIFIED: {
      emoji: "⚪",
      headline: "Источник не подтверждён",
      advice: "Недостаточно данных о сайте. Переходите с осторожностью.",
      short: "Не проверено",
    },
  };

  const SEVERITY_LABELS = {
    critical: "Критично",
    high: "Высокий риск",
    medium: "Внимание",
    low: "Инфо",
  };

  const FEED_DISPLAY_NAMES = {
    tranco: "Tranco Top-100k",
    openphish: "OpenPhish",
    urlhaus: "URLhaus",
    threatfox: "ThreatFox",
    scamsniffer: "ScamSniffer Web3",
    metamask: "MetaMask Web3",
  };

  function formatDomainAge(days) {
    if (days == null) return null;
    if (days >= 365) {
      return `📅 Домену ${Math.floor(days / 365)} г.`;
    }
    if (days >= 30) {
      return `📅 Домену ${Math.floor(days / 30)} мес.`;
    }
    return `⚠️ Молодой домен (${days} дн.)`;
  }

  function formatRelativeTime(isoOrEpochSec, nowMs = Date.now()) {
    let tsMs = 0;
    if (typeof isoOrEpochSec === "number") {
      if (!isoOrEpochSec) return "не обновлялась";
      tsMs = isoOrEpochSec * 1000;
    } else {
      tsMs = new Date(isoOrEpochSec).getTime();
    }
    const diffSec = Math.max(0, Math.floor((nowMs - tsMs) / 1000));
    if (diffSec < 60) return "только что";
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)} мин назад`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} ч назад`;
    return new Date(tsMs).toLocaleDateString("ru-RU", { day: "numeric", month: "short" });
  }

  function formatBytes(bytes) {
    const b = Number(bytes || 0);
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} МБ`;
    if (b >= 1024) return `${Math.round(b / 1024)} КБ`;
    return `${b} Б`;
  }

  function deriveFallbackChecks(report) {
    const items = [];
    const findings = Array.isArray(report?.findings) ? report.findings : [];
    const hasCat = (cat) => findings.filter((f) => f.category === cat);
    const statusOf = (list) => {
      if (!list.length) return "pass";
      return list.some((f) => f.severity === "critical" || f.severity === "high") ? "fail" : "warn";
    };

    if (report?.network?.ssl_valid === true) {
      const meta = [];
      if (report.network.ssl_issuer) meta.push(String(report.network.ssl_issuer));
      if (report.network.ssl_cert_age_hours != null) meta.push(`возраст: ${report.network.ssl_cert_age_hours} ч.`);
      if (report.network.ssl_san_count > 0) meta.push(`SAN: ${report.network.ssl_san_count}`);
      const detail = meta.length ? `Действительный HTTPS (${meta.join(" • ")})` : "Действительный HTTPS-сертификат";
      items.push({ id: "ssl_tls", label: "SSL / HTTPS", status: "pass", group: "network", detail });
    } else if (report?.network?.ssl_valid === false) {
      items.push({ id: "ssl_tls", label: "SSL / HTTPS", status: "fail", group: "network", detail: report.network.ssl_error || "Ошибка SSL" });
    }
    if (report?.network?.domain_age_days != null) {
      const days = report.network.domain_age_days;
      items.push({
        id: "domain_age",
        label: "Возраст домена",
        status: days <= 14 ? "fail" : days <= 30 ? "warn" : "pass",
        group: "network",
        detail: `Возраст домена: ${days} дн.`,
      });
    }
    const urlF = hasCat("url_spoofing");
    items.push({ id: "url_heuristics", label: "Структура URL", status: statusOf(urlF), group: "content", detail: urlF[0]?.title || "Признаков спуфинга нет" });
    const domF = hasCat("phishing");
    items.push({ id: "dom_phishing", label: "DOM и формы", status: statusOf(domF), group: "content", detail: domF[0]?.title || "Фишинговых форм нет" });
    const jsF = hasCat("exploit_js");
    items.push({ id: "js_exploit", label: "JS и скрипты", status: statusOf(jsF), group: "content", detail: jsF[0]?.title || "Опасных скриптов нет" });
    const w3F = hasCat("web3_drainer");
    items.push({ id: "web3_drainer", label: "Web3-дрейнеры", status: statusOf(w3F), group: "content", detail: w3F[0]?.title || "Признаков дрейнеров нет" });
    return items;
  }

  const api = {
    VERDICT_COPY,
    SEVERITY_LABELS,
    FEED_DISPLAY_NAMES,
    formatDomainAge,
    formatRelativeTime,
    formatBytes,
    deriveFallbackChecks,
  };

  root.UrlCheckerFormatters = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(globalThis);
