import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const hoverInspector = require("../chrome_extension/bg/hover_inspector.js");
const hoverGuardUi = require("../chrome_extension/hover_guard.js");
const liteBrands = require("../chrome_extension/bg/lite_brands.js");
const liteUrlAnalyzer = require("../chrome_extension/bg/lite_url_analyzer.js");
const extUtils = require("../chrome_extension/ext_utils.js");

function inspect(params) {
  return hoverInspector.inspectHoveredLink({
    brandsConfig: liteBrands,
    urlAnalyzer: liteUrlAnalyzer,
    utils: extUtils,
    ...params
  });
}

test("unwrapKnownRedirector: unwraps Gmail, Outlook SafeLinks, VK away.php, Facebook/Instagram, and nested wrappers", () => {
  // Gmail / Google redirector
  const g = hoverInspector.unwrapKnownRedirector(
    "https://www.google.com/url?q=https%3A%2F%2Fgithub.com%2Forg%2Frepo&sa=D&source=hangouts"
  );
  assert.equal(g.wasUnwrapped, true);
  assert.equal(g.unwrappedUrl, "https://github.com/org/repo");
  assert.deepEqual(g.wrapperHosts, ["www.google.com"]);

  // Outlook SafeLinks
  const outlook = hoverInspector.unwrapKnownRedirector(
    "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fmicrosoft.com%2Fsecurity&data=05"
  );
  assert.equal(outlook.wasUnwrapped, true);
  assert.equal(outlook.unwrappedUrl, "https://microsoft.com/security");

  // VK away.php
  const vk = hoverInspector.unwrapKnownRedirector(
    "https://vk.com/away.php?to=https%3A%2F%2Fhabr.com%2Fru%2Farticles%2F1%2F&utf=1"
  );
  assert.equal(vk.wasUnwrapped, true);
  assert.equal(vk.unwrappedUrl, "https://habr.com/ru/articles/1/");

  // Meta (Facebook + Instagram)
  const fb = hoverInspector.unwrapKnownRedirector(
    "https://l.facebook.com/l.php?u=https%3A%2F%2Fwikipedia.org%2Fwiki%2FMain_Page"
  );
  assert.equal(fb.wasUnwrapped, true);
  assert.equal(fb.unwrappedUrl, "https://wikipedia.org/wiki/Main_Page");

  const ig = hoverInspector.unwrapKnownRedirector(
    "https://l.instagram.com/?u=https%3A%2F%2Fopenai.com%2Fresearch"
  );
  assert.equal(ig.wasUnwrapped, true);
  assert.equal(ig.unwrappedUrl, "https://openai.com/research");

  // Nested 2-level wrapper (SafeLinks -> Google -> target)
  const nestedTarget = encodeURIComponent(
    "https://www.google.com/url?q=https%3A%2F%2Fpaypa1-verify.xyz%2Flogin"
  );
  const nested = hoverInspector.unwrapKnownRedirector(
    `https://eur02.safelinks.protection.outlook.com/?url=${nestedTarget}`
  );
  assert.equal(nested.wasUnwrapped, true);
  assert.equal(nested.unwrappedUrl, "https://paypa1-verify.xyz/login");
  assert.equal(nested.wrapperHosts.length, 2);

  // Rejects javascript: inside wrapper query param
  const evilJs = hoverInspector.unwrapKnownRedirector(
    "https://www.google.com/url?q=javascript:alert(1)"
  );
  assert.equal(evilJs.wasUnwrapped, false);
});

test("inspectHoveredLink: Gmail wrapper to benign site produces 0 noise (no false positive)", () => {
  const res = inspect({
    href: "https://www.google.com/url?q=https%3A%2F%2Fgithub.com%2Ftorvalds%2Flinux&sa=D",
    visibleText: "https://github.com/torvalds/linux",
    pageHost: "mail.google.com"
  });
  assert.equal(res.was_unwrapped, true);
  assert.equal(res.target_url, "https://github.com/torvalds/linux");
  assert.equal(res.verdict, "SAFE");
  assert.equal(res.has_mismatch, false);
  assert.equal(res.shouldShowTooltip, false);
});

test("detectTextHrefMismatch: truncation-safe UI ellipsis avoids false positives while catching real spoofs", () => {
  // Legitimate Gmail/Telegram UI ellipsis right inside TLD: "https://mail.google.co..." -> "https://mail.google.com/mail"
  const legitTruncatedTld = inspect({
    href: "https://mail.google.com/mail/u/0/#inbox",
    visibleText: "https://mail.google.co...",
    pageHost: "mail.google.com"
  });
  assert.equal(legitTruncatedTld.has_mismatch, false);
  assert.equal(legitTruncatedTld.shouldShowTooltip, false);

  // Unicode single-character ellipsis '…'
  const legitUnicodeEllipsis = inspect({
    href: "https://www.wikipedia.org/wiki/Phishing_protection_techniques",
    visibleText: "wikipedia.org/wiki/Phishing_prot…",
    pageHost: "web.telegram.org"
  });
  assert.equal(legitUnicodeEllipsis.has_mismatch, false);
  assert.equal(legitUnicodeEllipsis.shouldShowTooltip, false);

  // Real phishing spoof with ellipsis: "https://paypal.com/login..." -> "https://evil.xyz/login"
  const spoofWithEllipsis = inspect({
    href: "https://evil.xyz/login",
    visibleText: "https://paypal.com/login...",
    pageHost: "mail.google.com"
  });
  assert.equal(spoofWithEllipsis.has_mismatch, true);
  assert.equal(spoofWithEllipsis.verdict, "CRITICAL");
  assert.equal(spoofWithEllipsis.shouldShowTooltip, true);
  assert.ok(spoofWithEllipsis.findings.some((f) => f.id === "HOVER_TEXT_HREF_MISMATCH"));

  // Subdomain append bypass attempt: "https://paypal.com..." -> "https://paypal.com.evil.xyz/login"
  const subdomainBypassAttempt = inspect({
    href: "https://paypal.com.evil.xyz/login",
    visibleText: "https://paypal.com...",
    pageHost: "mail.google.com"
  });
  assert.equal(subdomainBypassAttempt.has_mismatch, true);
  assert.equal(subdomainBypassAttempt.verdict, "CRITICAL");
});

test("detectTextHrefMismatch: strips zero-width characters and respects official & custom brand aliases", () => {
  // Zero-width obfuscation in visible text ("pay\u200Bpal.com\uFEFF" -> evil-auth.top)
  const zwSpoof = inspect({
    href: "https://evil-auth.top/verify",
    visibleText: "https://pay\u200Bpal\u2060.com\uFEFF/verify",
    pageHost: "e.mail.ru"
  });
  assert.equal(zwSpoof.has_mismatch, true);
  assert.equal(zwSpoof.verdict, "CRITICAL");
  assert.equal(zwSpoof.mismatch.textDomain, "paypal.com");
  assert.equal(zwSpoof.mismatch.hrefDomain, "evil-auth.top");

  // Built-in official brand aliases: yandex.ru <-> ya.ru, sber.ru <-> sberbank.ru
  const yandexAlias = inspect({
    href: "https://yandex.ru/search/?text=test",
    visibleText: "https://ya.ru",
    pageHost: "mail.yandex.ru"
  });
  assert.equal(yandexAlias.has_mismatch, false);
  assert.equal(yandexAlias.shouldShowTooltip, false);

  const sberAlias = inspect({
    href: "https://online.sberbank.ru/CSAFront/index.do",
    visibleText: "sber.ru",
    pageHost: "mail.yandex.ru"
  });
  assert.equal(sberAlias.has_mismatch, false);
  assert.equal(sberAlias.shouldShowTooltip, false);

  // User custom brand aliases (mycorp.io <-> mycorp-portal.com)
  const customAlias = inspect({
    href: "https://auth.mycorp-portal.com/sso",
    visibleText: "mycorp.io/sso",
    userRules: {
      allowlist_domains: [],
      blocklist_domains: [],
      custom_brands: { mycorp: ["mycorp.io", "mycorp-portal.com"] }
    }
  });
  assert.equal(customAlias.has_mismatch, false);

  // Natural language text, emails, and filenames in repo paths do NOT trigger mismatch
  const naturalText = inspect({
    href: "https://wikipedia.org/wiki/Security",
    visibleText: "Читать подробнее в статье"
  });
  assert.equal(naturalText.has_mismatch, false);
  assert.equal(naturalText.shouldShowTooltip, false);

  const repoFilename = inspect({
    href: "https://github.com/org/repo/blob/main/README.md",
    visibleText: "README.md"
  });
  assert.equal(repoFilename.has_mismatch, false);
  assert.equal(repoFilename.shouldShowTooltip, false);

  const pdfAttachment = inspect({
    href: "https://discord.com/channels/1/2/invoice_2026.pdf",
    visibleText: "invoice.pdf"
  });
  assert.equal(pdfAttachment.has_mismatch, false);
  assert.equal(pdfAttachment.shouldShowTooltip, false);
});

test("inspectHoveredLink: shorteners set can_unshorten=true and ordinary clean links stay silent", () => {
  for (const shortUrl of [
    "https://bit.ly/3xyzAbc",
    "https://vk.cc/cAbCdE",
    "https://clck.ru/39xYz1",
    "https://t.co/AbCdEf1234"
  ]) {
    const res = inspect({
      href: shortUrl,
      visibleText: shortUrl,
      pageHost: "web.telegram.org"
    });
    assert.equal(res.is_shortener, true, `Expected shortener for ${shortUrl}`);
    assert.equal(res.can_unshorten, true, `Expected can_unshorten for ${shortUrl}`);
    assert.equal(res.shouldShowTooltip, true, `Expected tooltip for ${shortUrl}`);
  }

  // Ordinary clean link -> zero visual noise
  const cleanWiki = inspect({
    href: "https://wikipedia.org/wiki/Python",
    visibleText: "Python — Википедия",
    pageHost: "mail.google.com"
  });
  assert.equal(cleanWiki.verdict, "SAFE");
  assert.equal(cleanWiki.can_unshorten, false);
  assert.equal(cleanWiki.shouldShowTooltip, false);

  // Benign SPA dummy links stay silent
  for (const dummy of ["#section-2", "mailto:team@example.org", "javascript:void(0)"]) {
    const dRes = inspect({ href: dummy, visibleText: "Action" });
    assert.equal(dRes.shouldShowTooltip, false);
  }
});

test("inspectHoveredLink: enforces DNR feed set, user blocklist, user allowlist, and one-time link flag", () => {
  const dnrRules = [
    { id: 12345, condition: { requestDomains: ["per-url-only.xyz"] } },
    { id: 500000, condition: { requestDomains: ["phish-feed.org"] } },
    { id: 600000, condition: { requestDomains: ["user-dnr-block.org"] } }
  ];
  const feedSet = hoverInspector.extractFeedDomainsFromDnrRules(dnrRules);
  assert.equal(feedSet.has("phish-feed.org"), true);
  assert.equal(feedSet.has("per-url-only.xyz"), false);
  assert.equal(feedSet.has("user-dnr-block.org"), false);

  // Subdomain of DNR feed domain is caught at CRITICAL
  const feedHit = inspect({
    href: "https://login.phish-feed.org/auth",
    visibleText: "Войти",
    feedDomains: feedSet
  });
  assert.equal(feedHit.verdict, "CRITICAL");
  assert.equal(feedHit.shouldShowTooltip, true);
  assert.ok(feedHit.findings.some((f) => f.id === "THREAT_FEED_MATCH"));

  // User allowlist suppresses feed & heuristic warnings
  const allowHit = inspect({
    href: "https://login.phish-feed.org/auth",
    visibleText: "Войти",
    feedDomains: feedSet,
    userRules: { allowlist_domains: ["phish-feed.org"], blocklist_domains: [], custom_brands: {} }
  });
  assert.equal(allowHit.verdict, "SAFE");
  assert.equal(allowHit.shouldShowTooltip, false);

  // User blocklist overrides allowlist (fail-closed)
  const blockHit = inspect({
    href: "https://sub.blocked-corp.com/page",
    visibleText: "Открыть",
    userRules: {
      allowlist_domains: ["blocked-corp.com"],
      blocklist_domains: ["blocked-corp.com"],
      custom_brands: {}
    }
  });
  assert.equal(blockHit.verdict, "CRITICAL");
  assert.equal(blockHit.shouldShowTooltip, true);
  assert.ok(blockHit.findings.some((f) => f.id === "USER_BLOCKLIST_MATCH"));

  // One-time token link detection
  const oneTimeShort = inspect({
    href: "https://bit.ly/magic?token=secret123",
    visibleText: "https://bit.ly/magic?token=secret123"
  });
  assert.equal(oneTimeShort.is_one_time, true);
});

test("hover_guard.js: closed Shadow DOM tooltip, 180ms debounce, Tier-2 unshorten update, and SPA detach cleanup", async () => {
  const docListeners = new Map();
  const winListeners = new Map();
  const sentMessages = [];
  let closedShadowRoot = null;

  function makeFakeElement(tag) {
    const attrs = new Map();
    const elListeners = new Map();
    const el = {
      tagName: tag.toUpperCase(),
      className: "",
      textContent: "",
      hidden: false,
      disabled: false,
      dataset: {},
      style: {},
      parentNode: null,
      childNodes: [],
      isConnected: false,
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      appendChild(child) {
        child.parentNode = el;
        child.isConnected = el.isConnected;
        el.childNodes.push(child);
        return child;
      },
      append(...items) {
        for (const item of items) el.appendChild(item);
      },
      removeChild(child) {
        const idx = el.childNodes.indexOf(child);
        if (idx !== -1) {
          el.childNodes.splice(idx, 1);
          child.parentNode = null;
          child.isConnected = false;
        }
      },
      remove() {
        if (el.parentNode) el.parentNode.removeChild(el);
      },
      replaceChildren(...items) {
        for (const c of el.childNodes) {
          c.parentNode = null;
          c.isConnected = false;
        }
        el.childNodes = [];
        for (const item of items) el.appendChild(item);
      },
      contains(other) {
        let cur = other;
        while (cur) {
          if (cur === el) return true;
          cur = cur.parentNode;
        }
        return false;
      },
      addEventListener(type, fn) {
        if (!elListeners.has(type)) elListeners.set(type, []);
        elListeners.get(type).push(fn);
      },
      dispatch(type, ev = {}) {
        for (const fn of elListeners.get(type) || []) {
          fn({ preventDefault() {}, stopPropagation() {}, ...ev });
        }
      },
      getBoundingClientRect() {
        return { left: 100, top: 120, bottom: 140, right: 260, width: 160, height: 20 };
      },
      attachShadow(opts) {
        assert.equal(opts.mode, "closed");
        const sr = makeFakeElement("shadow-root");
        sr.isConnected = true;
        closedShadowRoot = sr;
        return sr;
      }
    };
    return el;
  }

  const docEl = makeFakeElement("html");
  docEl.isConnected = true;

  const anchor = makeFakeElement("a");
  anchor.href = "https://bit.ly/3test";
  anchor.setAttribute("href", "https://bit.ly/3test");
  anchor.textContent = "https://bit.ly/3test";
  anchor.closest = (sel) => (sel === "a[href]" ? anchor : null);
  docEl.appendChild(anchor);

  const fakeDoc = {
    hidden: false,
    documentElement: docEl,
    createElement: (t) => makeFakeElement(t),
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    }
  };

  const fakeWin = {
    innerWidth: 1280,
    innerHeight: 800,
    location: { hostname: "mail.google.com" },
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    }
  };

  const fakeChrome = {
    runtime: {
      id: "ext-test-id",
      async sendMessage(msg) {
        sentMessages.push(msg);
        if (msg.type === "URL_CHECKER_HOVER_INSPECT") {
          return {
            ok: true,
            result: inspect({
              href: msg.href,
              visibleText: msg.visibleText,
              pageHost: msg.pageHost
            })
          };
        }
        if (msg.type === "URL_CHECKER_UNSHORTEN_URL") {
          return {
            ok: true,
            mode: "deep",
            data: {
              final_url: "https://paypa1-login.xyz/auth",
              final_domain: "paypa1-login.xyz",
              hops_count: 1,
              verdict: "DANGEROUS",
              risk_score: 60,
              summary: "Тайпосквоттинг бренда paypal",
              findings: [{ title: "Тайпосквоттинг бренда paypal" }]
            }
          };
        }
        return { ok: true };
      }
    }
  };

  const ctrl = hoverGuardUi.mountHoverGuard({
    win: fakeWin,
    doc: fakeDoc,
    chromeApi: fakeChrome
  });

  // 1) Hover -> before 180ms debounce expires, tooltip is not yet shown
  for (const fn of docListeners.get("pointerover")) {
    fn({ target: anchor });
  }
  assert.equal(ctrl.isTooltipVisible(), false);

  // Wait past 180ms debounce -> tooltip mounts in closed Shadow DOM
  await new Promise((r) => setTimeout(r, 210));
  assert.equal(ctrl.isTooltipVisible(), true);
  assert.ok(closedShadowRoot);

  // Find unshorten button inside closedShadowRoot and click it
  function findByAttr(node, attr, val) {
    if (node.getAttribute && node.getAttribute(attr) === val) return node;
    for (const ch of node.childNodes || []) {
      const found = findByAttr(ch, attr, val);
      if (found) return found;
    }
    return null;
  }

  const unshortenBtn = findByAttr(closedShadowRoot, "data-action", "unshorten");
  assert.ok(unshortenBtn, "Expected unshorten button for bit.ly");
  unshortenBtn.dispatch("click");
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(sentMessages.some((m) => m.type === "URL_CHECKER_UNSHORTEN_URL"));

  const cardNode = closedShadowRoot.childNodes.find((n) => n.className === "hg-card");
  assert.equal(cardNode.dataset.verdict, "DANGEROUS");

  // 2) SPA detach guard: removing <a> from DOM automatically removes orphaned tooltip within ~250ms
  docEl.removeChild(anchor);
  assert.equal(anchor.isConnected, false);
  await new Promise((r) => setTimeout(r, 290));
  assert.equal(ctrl.isTooltipVisible(), false);
  assert.equal(ctrl.getActiveAnchor(), null);
});

test("inspectHoveredLink: unwraps Gmail & Outlook SafeLinks around OAuth Illicit Consent without losing nested params", () => {
  const maliciousMsOauth =
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize" +
    "?client_id=11111111-2222-3333-4444-555555555555" +
    "&response_type=code" +
    "&scope=openid+00000003-0000-0000-c000-000000000000%2FMail.ReadWrite" +
    "&redirect_uri=https%3A%2F%2Fevil-stealer.workers.dev%2Foauth%2Fcb" +
    "&login_hint=cfo%40company.example";

  // 1) Gmail redirector wrapper
  const gmailHref =
    "https://www.google.com/url?q=" + encodeURIComponent(maliciousMsOauth) + "&sa=D&source=gmail";
  const gmailRes = inspect({
    href: gmailHref,
    visibleText: "Sign in with Microsoft 365",
    pageHost: "mail.google.com"
  });
  assert.equal(gmailRes.was_unwrapped, true);
  assert.equal(gmailRes.verdict, "CRITICAL");
  assert.equal(gmailRes.risk_score, 80);
  assert.equal(gmailRes.shouldShowTooltip, true);
  assert.ok(gmailRes.findings.some((f) => f.id === "URL_OAUTH_ILLICIT_CONSENT"));
  const ev = gmailRes.findings.find((f) => f.id === "URL_OAUTH_ILLICIT_CONSENT").evidence;
  assert.equal(ev.includes("cfo@company.example"), false);
  assert.ok(ev.includes("[REDACTED]"));

  // 2) Outlook SafeLinks wrapper
  const safeLinksHref =
    "https://eur01.safelinks.protection.outlook.com/?url=" +
    encodeURIComponent(maliciousMsOauth) +
    "&data=05%7C02";
  const slRes = inspect({
    href: safeLinksHref,
    visibleText: "Review shared document",
    pageHost: "outlook.office.com"
  });
  assert.equal(slRes.was_unwrapped, true);
  assert.equal(slRes.verdict, "CRITICAL");
  assert.equal(slRes.shouldShowTooltip, true);
  assert.ok(slRes.findings.some((f) => f.id === "URL_OAUTH_ILLICIT_CONSENT"));

  // 3) Legitimate "Sign in with Google" & Calendly OAuth links stay silent (shouldShowTooltip: false)
  const benignGoogleOidc =
    "https://www.google.com/url?q=" +
    encodeURIComponent(
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=123&response_type=code&scope=openid+email+profile&redirect_uri=https%3A%2F%2Fcalendly.com%2Fauth%2Fcallback"
    );
  const benignRes = inspect({
    href: benignGoogleOidc,
    visibleText: "Sign in with Google",
    pageHost: "mail.google.com"
  });
  assert.equal(benignRes.verdict, "SAFE");
  assert.equal(benignRes.risk_score, 0);
  assert.equal(benignRes.shouldShowTooltip, false);
});
