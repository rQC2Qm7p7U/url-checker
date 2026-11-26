/**
 * Offline Lite Engine Orchestrator (Zero-Network).
 * Produces ScanReport objects with full parity to backend/models.py.
 */
(function (root) {
  "use strict";

  const FALLBACK_BRANDS_CONFIG = {
    brands: {
      google: ["google.com", "google.ru", "youtube.com", "gmail.com"],
      paypal: ["paypal.com", "paypal.me", "paypal.co.uk"],
      apple: ["apple.com", "icloud.com"],
      microsoft: ["microsoft.com", "live.com", "office.com", "microsoftonline.com"],
      github: ["github.com"],
      sberbank: ["sberbank.ru", "sber.ru", "sberbank.com"],
      binance: ["binance.com"],
      metamask: ["metamask.io"],
      telegram: ["telegram.org", "t.me"],
      discord: ["discord.com", "discordapp.com"],
    },
    exact_trusted_hosts: [
      "google.com", "www.google.com", "github.com", "www.github.com",
      "paypal.com", "www.paypal.com", "apple.com", "www.apple.com",
      "microsoft.com", "www.microsoft.com", "sberbank.ru", "www.sberbank.ru",
    ],
    revoked_domains: {},
    generated_from_count: 10,
  };

  const LITE_HIGH_CONFIDENCE_IDS = new Set([
    "URL_DANGEROUS_SCHEME",
    "URL_PUNYCODE_HOMOGRAPH",
    "URL_BRAND_TYPOSQUATTING",
    "URL_USERINFO_SPOOF",
    "URL_OBFUSCATED_IP_HOST",
    "URL_OAUTH_ILLICIT_CONSENT",
    "DOM_DEVICE_CODE_PHISHING_LURE",
    "DOM_CROSS_ORIGIN_PASSWORD",
    "DOM_SEED_PHRASE_HARVEST",
    "DOM_EXFIL_TELEGRAM",
    "DOM_EXFIL_WEBHOOK",
    "DOM_EXFIL_THIRD_PARTY",
    "DOM_CLICKFIX_TEXT_LURE",
    "JS_CLICKFIX_PASTEJACKING",
    "DOM_BITB_FAKE_WINDOW",
    "WEB3_DRAINER_APPROVAL",
    "WEB3_PERMIT_BLIND_SIGN",
    "COMPOUND_CREDENTIAL_PHISHING",
    "COMPOUND_WEB3_DRAINER",
    "USER_BLOCKLIST_MATCH",
  ]);

  const BRAND_SPOOF_IDS = new Set([
    "URL_BRAND_TYPOSQUATTING",
    "URL_BRAND_COMBOSQUATTING",
    "URL_PUNYCODE_HOMOGRAPH",
    "DOM_TITLE_BRAND_MISMATCH",
  ]);

  const WEB3_DRAINER_IDS = new Set([
    "WEB3_DRAINER_APPROVAL",
    "WEB3_PERMIT_BLIND_SIGN",
    "DOM_SEED_PHRASE_HARVEST",
  ]);

  function generateScanId() {
    const bytes = new Uint8Array(6);
    if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
      crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    let hex = "";
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return "lite_" + hex;
  }

  function buildSummary(verdict, findings, contentSkipped, isTrustedDomain) {
    if (findings.length === 0) {
      if (isTrustedDomain) {
        return "Доверенный домен (Lite-анализ): признаков фишинга не обнаружено";
      }
      if (contentSkipped) {
        return "Lite-анализ URL: угроз в структуре адреса не найдено; содержимое страницы не проверялось";
      }
      return "Lite-анализ: явных признаков фишинга и клиентских угроз не обнаружено";
    }
    const topTitles = findings
      .slice()
      .sort((a, b) => (b.score_impact || 0) - (a.score_impact || 0))
      .slice(0, 2)
      .map((f) => f.title.toLowerCase());
    const joined = topTitles.join(" и ");
    if (verdict === "CRITICAL") {
      return `Критическая угроза (Lite-анализ): ${joined}`;
    }
    if (verdict === "DANGEROUS") {
      return `Высокий риск (Lite-анализ): ${joined}`;
    }
    if (verdict === "SUSPICIOUS") {
      return `Подозрительный ресурс (Lite-анализ): ${joined}`;
    }
    return `Незначительные аномалии (Lite-анализ): ${joined}`;
  }

  function worstStatusForFindings(list) {
    if (!list || list.length === 0) return "pass";
    let hasHigh = false;
    for (const f of list) {
      if (f.severity === "critical" || f.severity === "high") {
        hasHigh = true;
        break;
      }
    }
    return hasHigh ? "fail" : "warn";
  }

  function createLiteEngine(options = {}) {
    const brandsConfig =
      options.brandsConfig ||
      root.UrlCheckerLiteBrands ||
      FALLBACK_BRANDS_CONFIG;

    const urlAnalyzer =
      options.urlAnalyzer ||
      root.UrlCheckerLiteUrlAnalyzer ||
      (typeof require === "function" ? require("./lite_url_analyzer.js") : null);

    const contentAnalyzer =
      options.contentAnalyzer ||
      root.UrlCheckerLiteContentAnalyzer ||
      (typeof require === "function" ? require("./lite_content_analyzer.js") : null);

    if (!urlAnalyzer || !contentAnalyzer) {
      throw new Error("Lite Engine dependencies (lite_url_analyzer, lite_content_analyzer) are missing");
    }

    const brandsCount = Object.keys((brandsConfig && brandsConfig.brands) || {}).length;

    function hostMatchesDomainList(host, domains) {
      const h = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
      if (!h || !Array.isArray(domains)) return false;
      for (const raw of domains) {
        const d = String(raw || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
        if (!d) continue;
        if (h === d || h.endsWith("." + d)) return true;
      }
      return false;
    }

    function buildEffectiveBrandsConfig(baseConfig, customBrands) {
      if (!customBrands || typeof customBrands !== "object" || Object.keys(customBrands).length === 0) {
        return baseConfig;
      }
      const mergedBrands = { ...(baseConfig?.brands || {}) };
      for (const [brandKey, doms] of Object.entries(customBrands)) {
        if (!Array.isArray(doms) || doms.length === 0) continue;
        const existing = Array.isArray(mergedBrands[brandKey]) ? mergedBrands[brandKey] : [];
        mergedBrands[brandKey] = Array.from(new Set([...existing, ...doms]));
      }
      return {
        ...(baseConfig || {}),
        brands: mergedBrands,
      };
    }

    function scan({ url, renderedHtml = null, userRules = null } = {}) {
      const startedAt = Date.now();
      const effectiveBrandsConfig = buildEffectiveBrandsConfig(brandsConfig, userRules?.custom_brands);
      const urlRes = urlAnalyzer.analyzeUrl(url, effectiveBrandsConfig, userRules);
      const finalUrl = urlRes.normalizedUrl || String(url || "");
      const host = (urlRes.host || "").toLowerCase().replace(/\.+$/, "");

      // 1. Пользовательский Blocklist (fail-closed, приоритет выше Allowlist)
      if (host && hostMatchesDomainList(host, userRules?.blocklist_domains)) {
        const finding = {
          id: "USER_BLOCKLIST_MATCH",
          category: "url_spoofing",
          severity: "critical",
          score_impact: 100,
          title: "Домен в пользовательском чёрном списке (Blocklist)",
          description: `Хост '${host}' совпал с правилом вашего чёрного списка (Blocklist).`,
          evidence: `Host: ${host}`,
        };
        return {
          scan_id: generateScanId(),
          engine_mode: "lite",
          target_url: finalUrl,
          final_url: finalUrl,
          timestamp: new Date().toISOString(),
          risk_score: 100,
          verdict: "CRITICAL",
          recommended_action: "hard_block",
          summary: "Критическая угроза (Lite-анализ): домен в пользовательском чёрном списке (Blocklist)",
          cached: false,
          duration_ms: Math.max(0, Date.now() - startedAt),
          network: {
            status_code: null,
            content_type: "",
            redirect_chain: finalUrl ? [finalUrl] : [],
            ip_address: "",
            is_trusted_domain: false,
            ssl_valid: null,
            ssl_error: null,
            ssl_cert_age_hours: null,
            ssl_issuer: null,
            ssl_san_count: 0,
            domain_age_days: null,
            fetch_error: null,
          },
          dom_stats: {
            forms_count: 0,
            password_inputs: 0,
            seed_phrase_inputs: 0,
            hidden_iframes: 0,
            external_scripts_total: 0,
            external_scripts_scanned: 0,
            unpacked_blocks: 0,
          },
          findings: [finding],
          checks: [
            {
              id: "user_blocklist",
              label: "Пользовательский чёрный список",
              status: "fail",
              group: "reputation",
              detail: `Заблокирован по правилу: ${host}`,
            },
          ],
        };
      }

      const isUserAllowlisted = Boolean(host && hostMatchesDomainList(host, userRules?.allowlist_domains));
      const hasInvariantUrlThreat = urlRes.findings.some(
        (f) => f.id === "URL_DANGEROUS_SCHEME" || f.id === "URL_OAUTH_ILLICIT_CONSENT"
      );

      // 2. Пользовательский Allowlist (не отключает опасные схемы javascript:/data: и OAuth Illicit Consent на чужой redirect_uri)
      if (isUserAllowlisted && !hasInvariantUrlThreat) {
        return {
          scan_id: generateScanId(),
          engine_mode: "lite",
          target_url: finalUrl,
          final_url: finalUrl,
          timestamp: new Date().toISOString(),
          risk_score: 0,
          verdict: "SAFE",
          recommended_action: "allow",
          summary: "Безопасно (Lite-анализ): домен добавлен в пользовательский список доверия (Allowlist)",
          cached: false,
          duration_ms: Math.max(0, Date.now() - startedAt),
          network: {
            status_code: null,
            content_type: "",
            redirect_chain: finalUrl ? [finalUrl] : [],
            ip_address: "",
            is_trusted_domain: true,
            ssl_valid: null,
            ssl_error: null,
            ssl_cert_age_hours: null,
            ssl_issuer: null,
            ssl_san_count: 0,
            domain_age_days: null,
            fetch_error: null,
          },
          dom_stats: {
            forms_count: 0,
            password_inputs: 0,
            seed_phrase_inputs: 0,
            hidden_iframes: 0,
            external_scripts_total: 0,
            external_scripts_scanned: 0,
            unpacked_blocks: 0,
          },
          findings: [],
          checks: [
            {
              id: "user_allowlist",
              label: "Пользовательский список доверия",
              status: "pass",
              group: "reputation",
              detail: `Домен '${host}' в пользовательском списке доверия`,
            },
          ],
        };
      }

      const hasRenderedHtml = typeof renderedHtml === "string" && renderedHtml.trim().length > 0;
      const contentRes = hasRenderedHtml
        ? contentAnalyzer.analyzeContent(renderedHtml, urlRes, effectiveBrandsConfig)
        : {
            findings: [],
            domStats: {
              forms_count: 0,
              password_inputs: 0,
              seed_phrase_inputs: 0,
              hidden_iframes: 0,
              external_scripts_total: 0,
              external_scripts_scanned: 0,
              unpacked_blocks: 0,
            },
            skipped: true,
          };

      const findings = [...urlRes.findings, ...contentRes.findings];
      const findingIds = new Set(findings.map((f) => f.id));

      // Compound rules
      const hasBrandSpoof = [...findingIds].some((id) => BRAND_SPOOF_IDS.has(id));
      const hasPasswordHarvest =
        findingIds.has("DOM_PASSWORD_ON_UNTRUSTED") ||
        findingIds.has("DOM_CROSS_ORIGIN_PASSWORD");

      if (hasBrandSpoof && hasPasswordHarvest) {
        findings.push({
          id: "COMPOUND_CREDENTIAL_PHISHING",
          category: "compound",
          severity: "critical",
          score_impact: 25,
          title: "Комбинированная атака: фишинг учётных данных",
          description:
            "Сочетание имитации бренда с формой ввода пароля на недоверенном домене указывает на целевую фишинговую страницу.",
          evidence: `brand=${urlRes.matchedBrand || "title_mismatch"}, password_inputs=${contentRes.domStats.password_inputs}`,
        });
        findingIds.add("COMPOUND_CREDENTIAL_PHISHING");
      }

      const hasWeb3Drainer = [...findingIds].some((id) => WEB3_DRAINER_IDS.has(id));
      const hasSuspiciousUrlOrUgc =
        urlRes.isUgcOrShortener ||
        hasBrandSpoof ||
        findingIds.has("URL_HIGH_RISK_TLD");
      if (hasWeb3Drainer && hasSuspiciousUrlOrUgc) {
        findings.push({
          id: "COMPOUND_WEB3_DRAINER",
          category: "compound",
          severity: "critical",
          score_impact: 25,
          title: "Комбинированная атака: Web3-дрейнер на недоверенном ресурсе",
          description:
            "Сигнатуры криптодрейнера или сбора seed-фразы сочетаются с недоверенным доменом/UGC-хостингом.",
          evidence: urlRes.host || urlRes.normalizedUrl.slice(0, 120),
        });
        findingIds.add("COMPOUND_WEB3_DRAINER");
      }

      // Compute risk score with low-severity cap
      let rawScore = 0;
      let hasNonLow = false;
      for (const f of findings) {
        rawScore += Number(f.score_impact || 0);
        if (f.severity !== "low") {
          hasNonLow = true;
        }
      }
      if (!hasNonLow && rawScore > 35) {
        rawScore = 35;
      }
      const riskScore = Math.max(0, Math.min(100, Math.round(rawScore)));

      // Determine verdict
      let verdict;
      if (riskScore >= 80) {
        verdict = "CRITICAL";
      } else if (riskScore >= 55) {
        verdict = "DANGEROUS";
      } else if (riskScore >= 25) {
        verdict = "SUSPICIOUS";
      } else if (findings.length === 0) {
        if (urlRes.isTrustedDomain) {
          verdict = "SAFE";
        } else if (contentRes.skipped) {
          verdict = "UNVERIFIED";
        } else {
          verdict = "SAFE";
        }
      } else if (contentRes.skipped && !urlRes.isTrustedDomain) {
        verdict = "UNVERIFIED";
      } else {
        verdict = "SAFE";
      }

      // Conservative recommended_action
      const hasHighConfidence = [...findingIds].some((id) => LITE_HIGH_CONFIDENCE_IDS.has(id));
      let recommendedAction = "allow";
      if (riskScore >= 80 || (verdict === "DANGEROUS" && hasHighConfidence)) {
        recommendedAction = "hard_block";
      } else if (riskScore >= 50) {
        recommendedAction = "soft_warn";
      } else if (riskScore >= 20) {
        recommendedAction = "runtime_guard";
      }

      // Build clean checks (never emit warn just for running in Lite mode)
      const urlCheckStatus = worstStatusForFindings(urlRes.findings);
      const urlCheckDetail =
        urlRes.findings.length > 0
          ? urlRes.findings[0].title
          : urlRes.isTrustedDomain
          ? "Доверенный домен"
          : urlRes.isPrivateOrLocal
          ? "Локальный / частный адрес"
          : "Структура URL без явных аномалий";

      const domCheckStatus = contentRes.skipped
        ? "skipped"
        : worstStatusForFindings(contentRes.findings);
      const domCheckDetail = contentRes.skipped
        ? "Не проверялось — URL-only скан"
        : contentRes.findings.length > 0
        ? contentRes.findings[0].title
        : "Опасных форм, вебхуков и дрейнеров не найдено";

      const checks = [
        {
          id: "url_structure",
          label: "Структура URL и бренд",
          status: urlCheckStatus,
          group: "network",
          detail: urlCheckDetail,
        },
        {
          id: "dom_content",
          label: "DOM и клиентские угрозы",
          status: domCheckStatus,
          group: "content",
          detail: domCheckDetail,
        },
        {
          id: "reputation_deep",
          label: "RDAP / Threat Feeds / VirusTotal",
          status: "skipped",
          group: "reputation",
          detail: "Доступно в Deep Engine (Native Host)",
        },
        {
          id: "headless_deep",
          label: "Headless-песочница Playwright",
          status: "skipped",
          group: "content",
          detail: "Доступно в Deep Engine (Native Host)",
        },
      ];

      // Cap findings to 20 and evidence to 200 chars for storage quota safety
      const cappedFindings = findings.slice(0, 20).map((f) => ({
        ...f,
        evidence: String(f.evidence || "").slice(0, 200),
      }));

      const durationMs = Math.max(0, Date.now() - startedAt);

      return {
        scan_id: generateScanId(),
        engine_mode: "lite",
        target_url: finalUrl,
        final_url: finalUrl,
        timestamp: new Date().toISOString(),
        risk_score: riskScore,
        verdict,
        recommended_action: recommendedAction,
        summary: buildSummary(verdict, cappedFindings, contentRes.skipped, urlRes.isTrustedDomain),
        cached: false,
        duration_ms: durationMs,
        network: {
          status_code: null,
          content_type: "",
          redirect_chain: finalUrl ? [finalUrl] : [],
          ip_address: "",
          is_trusted_domain: urlRes.isTrustedDomain,
          ssl_valid: null,
          ssl_error: null,
          ssl_cert_age_hours: null,
          ssl_issuer: null,
          ssl_san_count: 0,
          domain_age_days: null,
          fetch_error: null,
        },
        dom_stats: contentRes.domStats,
        findings: cappedFindings,
        checks,
      };
    }

    return {
      scan,
      brandsCount,
      LITE_HIGH_CONFIDENCE_IDS,
    };
  }

  const api = {
    createLiteEngine,
    LITE_HIGH_CONFIDENCE_IDS,
  };

  root.UrlCheckerLiteEngine = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
