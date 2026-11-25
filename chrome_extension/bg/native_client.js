/**
 * Native Messaging RPC client for Chrome Extension MV3 Service Worker.
 * Loaded via importScripts("bg/native_client.js") in background.js.
 */
(function initNativeClient(root) {
  const NATIVE_HOST_NAME = "com.urlchecker.scanner";
  const NATIVE_REQUEST_TIMEOUT_MS = 25000;

  const ALLOWED_NATIVE_ACTIONS = new Set([
    "health",
    "scan",
    "get_scan",
    "history",
    "clear_history",
    "metrics",
    "demos",
    "dnr_blocklist",
    "refresh_feeds",
    "get_api_keys_status",
    "set_api_key",
    "delete_api_key",
    "test_api_key",
    "get_accelerators_status",
    "install_accelerators",
    "cancel_accelerators_install",
    "get_user_rules",
    "save_user_rules",
    "import_user_rules",
    "export_user_rules",
    "unshorten_url"
  ]);

  let nativePort = null;
  const pendingNativeRequests = new Map();

  function createNativeClient({ onHealthyResponse } = {}) {
    function makeUnavailableError(message) {
      const err = new Error(message);
      err.isNativeUnavailable = true;
      return err;
    }

    function rejectAllPendingNative(reason, isUnavailable = true) {
      for (const [reqId, entry] of pendingNativeRequests.entries()) {
        clearTimeout(entry.timer);
        entry.reject(isUnavailable ? makeUnavailableError(reason) : new Error(reason));
        pendingNativeRequests.delete(reqId);
      }
    }

    function getOrConnectNativePort() {
      if (nativePort) {
        return nativePort;
      }
      const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);

      port.onMessage.addListener((msg) => {
        const reqId = msg?.id;
        if (!reqId || !pendingNativeRequests.has(reqId)) {
          return;
        }
        const entry = pendingNativeRequests.get(reqId);
        pendingNativeRequests.delete(reqId);
        clearTimeout(entry.timer);

        if (msg.ok) {
          if (typeof onHealthyResponse === "function") {
            onHealthyResponse();
          }
          entry.resolve(msg.data);
        } else {
          const bizErr = new Error(msg.error || "Ошибка выполнения запроса в Native Host.");
          bizErr.isNativeUnavailable = false;
          entry.reject(bizErr);
        }
      });

      port.onDisconnect.addListener(() => {
        const rawErr = chrome.runtime.lastError?.message || "";
        nativePort = null;
        const hint = rawErr.toLowerCase().includes("not found")
          ? `Native Host не зарегистрирован. Выполните один раз: python3 install_native_host.py ${chrome.runtime.id}`
          : `Соединение с Native Host закрыто${rawErr ? `: ${rawErr}` : "."}`;
        rejectAllPendingNative(hint, true);
      });

      nativePort = port;
      return nativePort;
    }

    async function sendNativeRequest(action, payload = {}) {
      if (!ALLOWED_NATIVE_ACTIONS.has(action)) {
        throw new Error(`Запрещённое действие Native Host: ${action}`);
      }
      const reqId = crypto.randomUUID();
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pendingNativeRequests.delete(reqId);
          const timeoutErr = new Error("Превышено время ожидания ответа от Native Host.");
          timeoutErr.isNativeUnavailable = false;
          reject(timeoutErr);
        }, NATIVE_REQUEST_TIMEOUT_MS);

        pendingNativeRequests.set(reqId, { resolve, reject, timer });

        try {
          const port = getOrConnectNativePort();
          port.postMessage({ id: reqId, action, payload });
        } catch (err) {
          clearTimeout(timer);
          pendingNativeRequests.delete(reqId);
          nativePort = null;
          reject(
            makeUnavailableError(
              err?.message ||
                `Не удалось подключиться к Native Host. Выполните: python3 install_native_host.py ${chrome.runtime.id}`
            )
          );
        }
      });
    }

    return {
      NATIVE_HOST_NAME,
      ALLOWED_NATIVE_ACTIONS,
      sendNativeRequest,
      rejectAllPendingNative
    };
  }

  root.UrlCheckerNativeClient = { createNativeClient, ALLOWED_NATIVE_ACTIONS };
})(globalThis);
