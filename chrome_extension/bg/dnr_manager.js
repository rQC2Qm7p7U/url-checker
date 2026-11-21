/**
 * DeclarativeNetRequest (DNR) rule lifecycle & alarm manager for MV3 Service Worker.
 * Loaded via importScripts("bg/dnr_manager.js") in background.js.
 */
(function initDnrManager(root) {
  const PREEMPTIVE_DNR_BASE_ID = 500000;
  const PREEMPTIVE_DNR_MAX_RULES = 2000;
  const PER_URL_DNR_MIN_ID = 1000;
  const DNR_SYNC_ALARM_NAME = "url-checker-sync-dnr";
  const DNR_SYNC_PERIOD_MINUTES = 60;

  function createDnrManager({ sendNativeRequest, onSyncError, utils }) {
    const { stableRuleIdForUrl, buildDnrUrlFilter, isDomainAllowlisted } = utils;

    async function syncPreemptiveDnrRules() {
      if (!chrome.declarativeNetRequest?.updateDynamicRules) return;
      try {
        const { autoGuardEnabled = false, userAllowlistDomains = [] } = await chrome.storage.local.get([
          "autoGuardEnabled",
          "userAllowlistDomains"
        ]);
        const existing = await chrome.declarativeNetRequest.getDynamicRules();
        const oldPreemptiveIds = existing
          .map((r) => r.id)
          .filter((id) => id >= PREEMPTIVE_DNR_BASE_ID && id < PREEMPTIVE_DNR_BASE_ID + PREEMPTIVE_DNR_MAX_RULES + 100);

        if (!autoGuardEnabled) {
          const allManagedIds = existing
            .map((r) => r.id)
            .filter((id) => id >= PER_URL_DNR_MIN_ID && id < PREEMPTIVE_DNR_BASE_ID + PREEMPTIVE_DNR_MAX_RULES + 100);
          if (allManagedIds.length) {
            await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: allManagedIds });
          }
          return;
        }

        const res = await sendNativeRequest("dnr_blocklist", { max_domains: PREEMPTIVE_DNR_MAX_RULES });
        const rawDomains = Array.isArray(res?.domains) ? res.domains : [];
        const safeDomains = rawDomains
          .filter((d) => typeof d === "string" && d.includes(".") && !isDomainAllowlisted(d, userAllowlistDomains))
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
          await onSyncError(err?.message);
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
      syncPreemptiveDnrRules,
      ensureDnrSyncAlarm,
      registerSyncBlockRule,
      removeSyncBlockRule
    };
  }

  root.UrlCheckerDnrManager = { createDnrManager, DNR_SYNC_ALARM_NAME };
})(globalThis);
