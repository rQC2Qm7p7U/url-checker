/**
 * DeclarativeNetRequest (DNR) rule lifecycle & alarm manager for MV3 Service Worker.
 * Loaded via importScripts("bg/dnr_manager.js") in background.js.
 */
(function initDnrManager(root) {
  const PREEMPTIVE_DNR_BASE_ID = 500000;
  const PREEMPTIVE_DNR_MAX_RULES = 3000;
  const USER_BLOCKLIST_DNR_BASE_ID = 600000;
  const USER_BLOCKLIST_DNR_MAX_RULES = 500;
  const PER_URL_DNR_MIN_ID = 1000;
  const DNR_SYNC_ALARM_NAME = "url-checker-sync-dnr";
  const DNR_SYNC_PERIOD_MINUTES = 60;

  function createDnrManager({ sendNativeRequest, onSyncError, utils }) {
    const {
      stableRuleIdForUrl,
      buildDnrUrlFilter,
      isDomainAllowlisted,
      readEffectiveUserRules
    } = utils;

    async function syncUserBlocklistDnrRules() {
      if (!chrome.declarativeNetRequest?.updateDynamicRules) return;
      try {
        const localData = await chrome.storage.local.get([
          "autoGuardEnabled",
          "userRules",
          "userAllowlistDomains"
        ]);
        const autoGuardEnabled = Boolean(localData.autoGuardEnabled);
        const effectiveRules =
          typeof readEffectiveUserRules === "function"
            ? readEffectiveUserRules(localData)
            : { blocklist_domains: [] };

        const existing = await chrome.declarativeNetRequest.getDynamicRules();
        const oldUserBlockIds = existing
          .map((r) => r.id)
          .filter(
            (id) =>
              id >= USER_BLOCKLIST_DNR_BASE_ID &&
              id < USER_BLOCKLIST_DNR_BASE_ID + USER_BLOCKLIST_DNR_MAX_RULES
          );

        if (!autoGuardEnabled) {
          if (oldUserBlockIds.length) {
            await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: oldUserBlockIds });
          }
          return;
        }

        const blockDomains = (effectiveRules.blocklist_domains || [])
          .filter((d) => typeof d === "string" && d.includes("."))
          .slice(0, USER_BLOCKLIST_DNR_MAX_RULES);

        const addRules = blockDomains.map((dom, idx) => ({
          id: USER_BLOCKLIST_DNR_BASE_ID + idx,
          priority: 2,
          action: { type: "block" },
          condition: {
            requestDomains: [dom],
            resourceTypes: ["main_frame"]
          }
        }));

        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: oldUserBlockIds,
          addRules
        });
      } catch (_err) {
        // Не ломаем работу автозащиты при локальных ограничениях DNR
      }
    }

    async function syncPreemptiveDnrRules() {
      if (!chrome.declarativeNetRequest?.updateDynamicRules) return;
      try {
        const localData = await chrome.storage.local.get([
          "autoGuardEnabled",
          "userRules",
          "userAllowlistDomains"
        ]);
        const autoGuardEnabled = Boolean(localData.autoGuardEnabled);
        const effectiveRules =
          typeof readEffectiveUserRules === "function"
            ? readEffectiveUserRules(localData)
            : { allowlist_domains: localData.userAllowlistDomains || [], blocklist_domains: [] };
        const effectiveAllowlist = effectiveRules.allowlist_domains || [];

        const existing = await chrome.declarativeNetRequest.getDynamicRules();
        const oldPreemptiveIds = existing
          .map((r) => r.id)
          .filter((id) => id >= PREEMPTIVE_DNR_BASE_ID && id < USER_BLOCKLIST_DNR_BASE_ID);

        if (!autoGuardEnabled) {
          // Полная очистка всех трёх диапазонов: per-URL (1000..499999), фиды (500000..599999), user blocklist (600000..600499)
          const allManagedIds = existing
            .map((r) => r.id)
            .filter(
              (id) =>
                id >= PER_URL_DNR_MIN_ID &&
                id < USER_BLOCKLIST_DNR_BASE_ID + USER_BLOCKLIST_DNR_MAX_RULES
            );
          if (allManagedIds.length) {
            await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: allManagedIds });
          }
          return;
        }

        // Пользовательский Blocklist (600000..600499) синхронизируется независимо от Native Host
        await syncUserBlocklistDnrRules();

        const res = await sendNativeRequest("dnr_blocklist", { max_domains: PREEMPTIVE_DNR_MAX_RULES });
        const rawDomains = Array.isArray(res?.domains) ? res.domains : [];
        const safeDomains = rawDomains
          .filter((d) => typeof d === "string" && d.includes(".") && !isDomainAllowlisted(d, effectiveAllowlist))
          .slice(0, PREEMPTIVE_DNR_MAX_RULES);

        const addRules = safeDomains.map((dom, idx) => ({
          id: PREEMPTIVE_DNR_BASE_ID + idx,
          priority: 1,
          action: { type: "block" },
          condition: {
            requestDomains: [dom],
            resourceTypes: ["main_frame"]
          }
        }));

        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: oldPreemptiveIds,
          addRules
        });
      } catch (err) {
        const { autoGuardEnabled = false } = await chrome.storage.local.get("autoGuardEnabled");
        if (autoGuardEnabled && typeof onSyncError === "function") {
          await onSyncError(err);
        }
      }
    }

    async function ensureDnrSyncAlarm() {
      if (!chrome.alarms?.create) return;
      try {
        await chrome.alarms.create(DNR_SYNC_ALARM_NAME, {
          periodInMinutes: DNR_SYNC_PERIOD_MINUTES
        });
      } catch (_err) {
        // Ignore alarm registration errors
      }
    }

    async function registerSyncBlockRule(targetUrl) {
      if (!chrome.declarativeNetRequest?.updateDynamicRules) return;
      try {
        const { cleanHost, safeUrlFilter } = buildDnrUrlFilter(targetUrl);
        const ruleId = stableRuleIdForUrl(targetUrl);

        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: [ruleId],
          addRules: [
            {
              id: ruleId,
              priority: 1,
              action: { type: "block" },
              condition: {
                urlFilter: safeUrlFilter,
                requestDomains: [cleanHost],
                resourceTypes: ["main_frame"]
              }
            }
          ]
        });
      } catch (_err) {
        // Игнорируем ограничения DNR на нестандартных URL
      }
    }

    async function removeSyncBlockRule(targetUrl) {
      if (!chrome.declarativeNetRequest?.updateDynamicRules) return;
      try {
        const ruleId = stableRuleIdForUrl(targetUrl);
        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: [ruleId]
        });
      } catch (_err) {
        // Ignore
      }
    }

    return {
      DNR_SYNC_ALARM_NAME,
      PREEMPTIVE_DNR_BASE_ID,
      PREEMPTIVE_DNR_MAX_RULES,
      USER_BLOCKLIST_DNR_BASE_ID,
      USER_BLOCKLIST_DNR_MAX_RULES,
      syncUserBlocklistDnrRules,
      syncPreemptiveDnrRules,
      ensureDnrSyncAlarm,
      registerSyncBlockRule,
      removeSyncBlockRule
    };
  }

  root.UrlCheckerDnrManager = {
    createDnrManager,
    DNR_SYNC_ALARM_NAME,
    USER_BLOCKLIST_DNR_BASE_ID,
    USER_BLOCKLIST_DNR_MAX_RULES
  };
})(globalThis);
