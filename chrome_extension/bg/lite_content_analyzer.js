/**
 * Offline Lite Content & DOM Analyzer (Zero-Network, Linear O(N)).
 * Analyzes sanitized renderedHtml snapshots from content.js within the MV3 Service Worker.
 */
(function (root) {
  "use strict";

  const MAX_HTML_CHARS = 500000;

  const RE_FORM_TAG = /<form\b[^>]*>/gi;
  const RE_ACTION_ATTR = /\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
  const RE_PASSWORD_INPUT = /<input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password\b)/gi;
  const RE_TEXT_SECURITY = /-webkit-text-security\s*:\s*(?:disc|circle|square)/gi;
  const RE_INPUT_OR_TEXTAREA = /<(?:input|textarea)\b[^>]*>/gi;
  const RE_SEED_ATTR = /(?:seed|mnemonic|recovery|phrase|word[\s_-]*\d+|bip39)/i;
  const RE_SEED_TEXT = /(?:seed\s+phrase|secret\s+recovery\s+phrase|mnemonic\s+phrase|recovery\s+words|12[\s-]+word|24[\s-]+word|сид[\s-]+фраз|секретн(?:ая|ой)\s+фраз)/i;

  const RE_EXFIL_TELEGRAM = /api\.telegram\.org\/bot[0-9]{6,14}:[a-zA-Z0-9_-]{20,}/i;
  const RE_EXFIL_DISCORD = /discord(?:app)?\.com\/api\/webhooks\/\d{15,22}\/[a-zA-Z0-9_-]{20,}/i;
  const RE_EXFIL_SLACK = /hooks\.slack\.com\/services\/[A-Z0-9]{8,}\/[A-Z0-9]{8,}\/[a-zA-Z0-9]{16,}/i;
  const RE_EXFIL_THIRD_PARTY = /https?:\/\/(?:webhook\.site|[\w-]+\.m\.pipedream\.net|pipedream\.net|formspree\.io\/f)\/[^\s"'<>]{4,80}/i;

  const RE_CLICKFIX_LURE = /(?:win(?:dows)?\s*\+\s*r|ctrl\s*\+\s*v|cmd\s*\+\s*v|press\s+windows|я\s+не\s+робот|i\s+am\s+not\s+a\s+robot|verify\s+you\s+are\s+human|verification\s+steps)/i;
  const RE_CLICKFIX_CLIPBOARD = /(?:navigator\.clipboard\.writeText|execCommand\s*\(\s*["']copy["']\s*\))/i;
  const RE_CLICKFIX_CMD = /(?:powershell(?:\.exe)?\b[^\n<]{0,120}(?:-enc|-e\b|-w\s+hidden|iwr|irm|iex|invoke-expression|downloadstring)|mshta(?:\.exe)?\s+https?:|certutil(?:\.exe)?\s+-urlcache|curl\s+[^\n<|]{1,120}\|\s*(?:ba)?sh\b|\biex\s*\(|cmd(?:\.exe)?\s+\/c\s+[^\n<]{1,80}(?:http|powershell|mshta))/i;

  const RE_BITB_CHROME = /(?:title[\s_-]?bar|window[\s_-]?controls|fake[\s_-]?window|bitb|traffic[\s_-]?lights|address[\s_-]?bar|url[\s_-]?bar|browser[\s_-]?header)/i;
  const RE_BITB_BRAND_URL = /https?:\/\/(?:accounts\.google\.com|login\.microsoftonline\.com|login\.live\.com|appleid\.apple\.com|www\.paypal\.com|paypal\.com|steamcommunity\.com|github\.com\/login|www\.facebook\.com|id\.vk\.com|online\.sberbank\.ru|esia\.gosuslugi\.ru|www\.binance\.com|accounts\.binance\.com)/i;

  const RE_WEB3_APPROVAL = /(?:\bsetApprovalForAll\s*\(|\beth_sign\b|\bincreaseAllowance\s*\()/i;
  const RE_WEB3_TYPED_DATA = /\beth_signTypedData(?:_v[34])?\b/i;
  const RE_WEB3_PERMIT_SIG = /(?:\bPermit2?\b|\bSeaport\b|\bOrderComponents\b|\bBlurExchange\b|\bBulkOrder\b|\bdrain(?:er)?\b)/i;

  const RE_IFRAME_TAG = /<iframe\b[^>]*>/gi;
  const RE_SRC_ATTR = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
  const RE_HIDDEN_IFRAME_HINT = /(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s|;|"|')|\bwidth\s*[:=]\s*["']?0(?:px)?["']?|\bheight\s*[:=]\s*["']?0(?:px)?["']?|\bhidden\b)/i;

  const RE_SCRIPT_SRC = /<script\b[^>]*\bsrc\s*=/gi;
  const RE_TITLE_TAG = /<title\b[^>]*>([^<]{1,200})<\/title>/i;

  function makeFinding(id, category, severity, scoreImpact, title, description, evidence) {
    return {
      id,
      category,
      severity,
      score_impact: Math.max(0, Math.min(100, Math.round(scoreImpact))),
      title,
      description,
      evidence: String(evidence || "").slice(0, 200),
    };
  }

  function extractHostFromUrl(rawUrl, baseUrl) {
    try {
      const parsed = baseUrl ? new URL(rawUrl, baseUrl) : new URL(rawUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      return String(parsed.hostname || "").toLowerCase().replace(/\.$/, "");
    } catch (_) {
      return "";
    }
  }

  function getRegDomain(host) {
    if (root.UrlCheckerLiteUrlAnalyzer && root.UrlCheckerLiteUrlAnalyzer.getRegistrableDomain) {
      return root.UrlCheckerLiteUrlAnalyzer.getRegistrableDomain(host);
    }
    const parts = String(host || "").toLowerCase().split(".").filter(Boolean);
    return parts.length >= 2 ? parts.slice(-2).join(".") : parts.join(".");
  }

  function analyzeContent(renderedHtml, urlAnalysis, brandsConfig) {
    const domStats = {
      forms_count: 0,
      password_inputs: 0,
      seed_phrase_inputs: 0,
      hidden_iframes: 0,
      external_scripts_total: 0,
      external_scripts_scanned: 0,
      unpacked_blocks: 0,
    };
    const findings = [];

    if (typeof renderedHtml !== "string" || !renderedHtml.trim()) {
      return { findings, domStats, skipped: true };
    }

    const html = renderedHtml.length > MAX_HTML_CHARS
      ? renderedHtml.slice(0, MAX_HTML_CHARS)
      : renderedHtml;

    const isTrusted = Boolean(urlAnalysis && urlAnalysis.isTrustedDomain);
    const isPrivateOrLocal = Boolean(urlAnalysis && urlAnalysis.isPrivateOrLocal);
    const pageUrl = (urlAnalysis && urlAnalysis.normalizedUrl) || "";
    const pageRegDomain = (urlAnalysis && urlAnalysis.registrableDomain) || "";
    const brandsMap = (brandsConfig && brandsConfig.brands) || {};

    // Count external scripts
    const scriptMatches = html.match(RE_SCRIPT_SRC);
    domStats.external_scripts_total = scriptMatches ? scriptMatches.length : 0;

    // 1. Forms & password inputs
    const formTags = html.match(RE_FORM_TAG) || [];
    domStats.forms_count = formTags.length;

    const pwdMatches = html.match(RE_PASSWORD_INPUT) || [];
    const textSecMatches = html.match(RE_TEXT_SECURITY) || [];
    domStats.password_inputs = pwdMatches.length + textSecMatches.length;

    if (domStats.password_inputs > 0 && !isTrusted && !isPrivateOrLocal) {
      findings.push(
        makeFinding(
          "DOM_PASSWORD_ON_UNTRUSTED",
          "phishing",
          "medium",
          25,
          "Поле ввода пароля на недоверенном домене",
          "Страница запрашивает пароль на домене, не входящем в список доверенных ресурсов.",
          `password_inputs=${domStats.password_inputs}, domain=${pageRegDomain || "unknown"}`
        )
      );
    }

    // Cross-origin form action with password input
    if (domStats.password_inputs > 0 && !isTrusted && !isPrivateOrLocal) {
      for (const formTag of formTags) {
        const m = formTag.match(RE_ACTION_ATTR);
        if (!m) continue;
        const actionVal = (m[1] || m[2] || m[3] || "").trim();
        if (!actionVal || actionVal.startsWith("#") || actionVal.startsWith("javascript:")) continue;
        const actionHost = extractHostFromUrl(actionVal, pageUrl);
        if (!actionHost) continue;
        const actionReg = getRegDomain(actionHost);
        if (actionReg && pageRegDomain && actionReg !== pageRegDomain) {
          findings.push(
            makeFinding(
              "DOM_CROSS_ORIGIN_PASSWORD",
              "phishing",
              "high",
              45,
              "Отправка формы с паролем на сторонний домен",
              `Форма ввода пароля отправляет данные на сторонний домен (${actionReg}), отличный от текущего сайта (${pageRegDomain}).`,
              `action=${actionVal.slice(0, 140)}`
            )
          );
          break;
        }
      }
    }

    // Seed phrase harvesting
    const inputTags = html.match(RE_INPUT_OR_TEXTAREA) || [];
    let seedInputCount = 0;
    for (const tag of inputTags) {
      if (RE_SEED_ATTR.test(tag)) {
        seedInputCount++;
      }
    }
    domStats.seed_phrase_inputs = seedInputCount;
    const hasSeedText = RE_SEED_TEXT.test(html);
    if (!isTrusted && (seedInputCount >= 6 || (hasSeedText && (seedInputCount >= 3 || inputTags.length >= 12)))) {
      findings.push(
        makeFinding(
          "DOM_SEED_PHRASE_HARVEST",
          "web3_drainer",
          "critical",
          75,
          "Сбор мнемонической фразы (Seed Phrase) криптокошелька",
          "Страница запрашивает ввод seed-фразы восстановления кошелька. Легитимные сервисы никогда не просят вводить мнемоническую фразу на сайте.",
          `seed_inputs=${seedInputCount}, total_inputs=${inputTags.length}`
        )
      );
    }

    // 2. Exfiltration channels
    const tgMatch = html.match(RE_EXFIL_TELEGRAM);
    if (tgMatch) {
      findings.push(
        makeFinding(
          "DOM_EXFIL_TELEGRAM",
          "phishing",
          "critical",
          75,
          "Эксфильтрация данных через Telegram Bot API",
          "В коде страницы обнаружен прямой вызов Telegram Bot API — типичный канал отправки украденных учётных данных.",
          tgMatch[0].slice(0, 120)
        )
      );
    }

    const discordMatch = html.match(RE_EXFIL_DISCORD);
    const slackMatch = !discordMatch ? html.match(RE_EXFIL_SLACK) : null;
    if (discordMatch || slackMatch) {
      const hit = discordMatch ? discordMatch[0] : slackMatch[0];
      findings.push(
        makeFinding(
          "DOM_EXFIL_WEBHOOK",
          "phishing",
          "critical",
          75,
          "Эксфильтрация данных через Discord/Slack Webhook",
          "Обнаружен встроенный URL вебхука Discord/Slack для скрытой пересылки введённых пользователем данных.",
          hit.slice(0, 120)
        )
      );
    }

    if (domStats.password_inputs > 0 && !isTrusted) {
      const tpMatch = html.match(RE_EXFIL_THIRD_PARTY);
      if (tpMatch) {
        findings.push(
          makeFinding(
            "DOM_EXFIL_THIRD_PARTY",
            "phishing",
            "critical",
            75,
            "Отправка пароля на сторонний webhook-приёмник",
            "На странице с полем пароля обнаружен адрес стороннего webhook-коллектора.",
            tpMatch[0].slice(0, 120)
          )
        );
      }
    }

    // 3. ClickFix / Pastejacking
    const cmdMatch = html.match(RE_CLICKFIX_CMD);
    if (cmdMatch) {
      const hasClipboard = RE_CLICKFIX_CLIPBOARD.test(html);
      const hasLure = RE_CLICKFIX_LURE.test(html);
      if (hasClipboard) {
        findings.push(
          makeFinding(
            "JS_CLICKFIX_PASTEJACKING",
            "exploit_js",
            "critical",
            70,
            "Атака ClickFix / Pastejacking (подмена буфера обмена)",
            "Скрипт копирует в буфер обмена вредоносную системную команду для запуска через Win+R или терминал.",
            cmdMatch[0].slice(0, 140)
          )
        );
      } else if (hasLure) {
        findings.push(
          makeFinding(
            "DOM_CLICKFIX_TEXT_LURE",
            "exploit_js",
            "critical",
            70,
            "Социальная инженерия ClickFix (приманка Win+R / Ctrl+V)",
            "Страница сочетает инструкцию для пользователя (Win+R / Ctrl+V / фейковая капча) с вредоносной командой оболочки.",
            cmdMatch[0].slice(0, 140)
          )
        );
      }
    }

    // 4. Browser-in-the-Browser (BitB)
    if (!isTrusted && !isPrivateOrLocal) {
      const bitbUrlMatch = html.match(RE_BITB_BRAND_URL);
      if (bitbUrlMatch && RE_BITB_CHROME.test(html)) {
        const fakeHost = extractHostFromUrl(bitbUrlMatch[0], "");
        const fakeReg = getRegDomain(fakeHost);
        if (fakeReg && fakeReg !== pageRegDomain) {
          findings.push(
            makeFinding(
              "DOM_BITB_FAKE_WINDOW",
              "phishing",
              "high",
              60,
              "Имитация окна браузера (Browser-in-the-Browser)",
              "Страница рисует фейковое окно авторизации с адресной строкой стороннего бренда поверх текущего сайта.",
              bitbUrlMatch[0].slice(0, 140)
            )
          );
        }
      }
    }

    // 5. Web3 Drainers (active even on UGC hosts; skip trusted official sites)
    if (!isTrusted && !isPrivateOrLocal) {
      const approvalMatch = html.match(RE_WEB3_APPROVAL);
      if (approvalMatch) {
        findings.push(
          makeFinding(
            "WEB3_DRAINER_APPROVAL",
            "web3_drainer",
            "critical",
            70,
            "Признаки Web3-дрейнера (опасное подтверждение транзакции)",
            "Обнаружен вызов опасного метода подписи или выдачи неограниченных прав на активы кошелька.",
            approvalMatch[0]
          )
        );
      }
      const typedDataMatch = html.match(RE_WEB3_TYPED_DATA);
      const permitMatch = html.match(RE_WEB3_PERMIT_SIG);
      if (typedDataMatch && permitMatch) {
        findings.push(
          makeFinding(
            "WEB3_PERMIT_BLIND_SIGN",
            "web3_drainer",
            "critical",
            70,
            "Web3 Permit / слепая подпись ордера (дрейнер)",
            "Сочетание eth_signTypedData с Permit/Seaport/Blur — частый вектор кражи токенов и NFT без газа.",
            `${typedDataMatch[0]} + ${permitMatch[0]}`
          )
        );
      }
    }

    // 6. Hidden cross-origin iframes
    const iframeTags = html.match(RE_IFRAME_TAG) || [];
    let hiddenCrossOriginSrc = "";
    for (const tag of iframeTags) {
      if (!RE_HIDDEN_IFRAME_HINT.test(tag)) continue;
      domStats.hidden_iframes++;
      if (!hiddenCrossOriginSrc) {
        const srcMatch = tag.match(RE_SRC_ATTR);
        const srcVal = srcMatch ? (srcMatch[1] || srcMatch[2] || srcMatch[3] || "").trim() : "";
        if (srcVal) {
          const iframeHost = extractHostFromUrl(srcVal, pageUrl);
          const iframeReg = getRegDomain(iframeHost);
          if (iframeReg && pageRegDomain && iframeReg !== pageRegDomain) {
            hiddenCrossOriginSrc = srcVal;
          }
        }
      }
    }
    if (hiddenCrossOriginSrc && !isTrusted && !isPrivateOrLocal) {
      findings.push(
        makeFinding(
          "DOM_HIDDEN_IFRAME",
          "exploit_js",
          "medium",
          20,
          "Скрытый iframe на сторонний домен",
          "Страница содержит невидимый iframe, загружающий содержимое со стороннего домена.",
          hiddenCrossOriginSrc.slice(0, 140)
        )
      );
    }

    // 7. Brand mismatch in <title> alongside password form
    if (domStats.password_inputs > 0 && !isTrusted && !isPrivateOrLocal) {
      const titleMatch = html.match(RE_TITLE_TAG);
      if (titleMatch) {
        const titleText = String(titleMatch[1] || "").trim();
        const titleLower = titleText.toLowerCase();
        const titleTokens = new Set(titleLower.split(/[^a-z0-9\u0400-\u04ff]+/).filter(Boolean));
        for (const [brand, officialList] of Object.entries(brandsMap)) {
          const b = String(brand).toLowerCase();
          if (b.length < 4) continue;
          const officialSet = new Set((officialList || []).map((d) => String(d).toLowerCase()));
          if (officialSet.has(pageRegDomain)) continue;
          if (titleTokens.has(b)) {
            findings.push(
              makeFinding(
                "DOM_TITLE_BRAND_MISMATCH",
                "phishing",
                "high",
                40,
                `Заголовок страницы имитирует бренд «${b}»`,
                `В <title> указан защищённый бренд «${b}» при наличии формы входа на стороннем домене (${pageRegDomain}).`,
                titleText.slice(0, 120)
              )
            );
            break;
          }
        }
      }
    }

    return { findings, domStats, skipped: false };
  }

  const api = {
    MAX_HTML_CHARS,
    analyzeContent,
  };

  root.UrlCheckerLiteContentAnalyzer = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
