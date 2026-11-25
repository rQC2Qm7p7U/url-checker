/**
 * Active Runtime Guard — MAIN world hooks (Clipboard ClickFix blocker & Web3 Decision Gate).
 *
 * Security invariants:
 * 1. `installMainWorldRuntimeHooks` MUST stay 100% self-contained (zero outer closure references)
 *    because Chrome MV3 `chrome.scripting.executeScript({ world: "MAIN", func })` serializes `func.toString()`.
 * 2. Zero fingerprinting: no fixed global property names, no DOM attributes, no fake `window.ethereum`.
 * 3. Private IPC: transfers `MessageChannel.port2` once with one-time `initToken`; all subsequent traffic
 *    flows exclusively over the private `port1 <-> port2` pair.
 */
(function (root) {
  "use strict";

  function installMainWorldRuntimeHooks(options) {
    const win = typeof window !== "undefined" ? window : globalThis;
    if (!win || typeof win !== "object") {
      return { installed: false, reason: "no_window" };
    }

    const opts = options && typeof options === "object" ? options : {};
    const initToken = typeof opts.initToken === "string" ? opts.initToken : "";
    const guardProp = typeof opts.guardProp === "string" ? opts.guardProp : "";
    const decisionTimeoutMs =
      typeof opts.decisionTimeoutMs === "number" && opts.decisionTimeoutMs > 0
        ? opts.decisionTimeoutMs
        : 60000;

    if (!initToken || !guardProp) {
      return { installed: false, reason: "invalid_args" };
    }

    // Idempotency per document using non-enumerable random per-tab property
    if (win[guardProp] === true) {
      return { installed: false, alreadyInstalled: true };
    }

    const MsgChannel = win.MessageChannel || globalThis.MessageChannel;
    const postMsg = typeof win.postMessage === "function" ? win.postMessage.bind(win) : null;
    if (typeof MsgChannel !== "function" || !postMsg) {
      return { installed: false, reason: "missing_channel_api" };
    }

    try {
      Object.defineProperty(win, guardProp, {
        value: true,
        enumerable: false,
        configurable: false,
        writable: false
      });
    } catch (_err) {
      return { installed: false, reason: "define_guard_failed" };
    }

    const addWinListener =
      typeof win.addEventListener === "function" ? win.addEventListener.bind(win) : null;
    const setTimer =
      typeof win.setTimeout === "function" ? win.setTimeout.bind(win) : setTimeout;
    const clearTimer =
      typeof win.clearTimeout === "function" ? win.clearTimeout.bind(win) : clearTimeout;
    const reflectApply =
      typeof Reflect !== "undefined" && typeof Reflect.apply === "function"
        ? Reflect.apply
        : function (target, thisArg, argList) {
            return Function.prototype.apply.call(target, thisArg, argList);
          };

    const wrappedFunctions = new WeakSet();
    const wrappedProviders = new WeakSet();
    const pendingDecisions = new Map();
    const MAX_PENDING_DECISIONS = 16;
    const MAX_PREVIEW_CHARS = 500;
    let reqSeq = 0;

    const RUNTIME_SHELL_CMD_RE =
      /(?:\b(?:powershell|pwsh|mshta|certutil|bitsadmin|regsvr32|rundll32|msiexec)(?:\.exe)?\b|\bcmd(?:\.exe)?\s+\/[ck]\b|\b(?:Invoke-WebRequest|Invoke-Expression|Invoke-RestMethod|iwr|iex)\b|(?:^|[\s;|&(])-(?:EncodedCommand|enc)\b|\b(?:curl|wget)\b[^\r\n|]{1,400}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\bosascript\s+-e\b|\bbase64\s+(?:-d|-D|--decode)\b[^\r\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b)/i;

    const TYPED_DATA_DRAINER_RE =
      /\b(?:Permit2?|PermitSingle|PermitBatch|OrderComponents|BulkOrder|setApprovalForAll)\b/i;

    const SAFE_EVM_METHODS = new Set([
      "eth_chainid",
      "net_version",
      "eth_accounts",
      "eth_requestaccounts",
      "eth_blocknumber",
      "eth_getbalance",
      "eth_call",
      "eth_estimategas",
      "wallet_switchethereumchain",
      "eth_gasprice",
      "eth_feehistory",
      "eth_getcode",
      "eth_gettransactioncount",
      "eth_gettransactionreceipt",
      "web3_clientversion",
      "wallet_getpermissions"
    ]);

    const SOLANA_SIGN_METHODS = new Set([
      "signtransaction",
      "signalltransactions",
      "signandsendtransaction"
    ]);

    function truncateStr(val, maxLen) {
      const limit = typeof maxLen === "number" && maxLen > 0 ? maxLen : MAX_PREVIEW_CHARS;
      const str = typeof val === "string" ? val : String(val ?? "");
      return str.length > limit ? str.slice(0, limit) : str;
    }

    function safeSerializeForInspection(val, maxLen) {
      const limit = typeof maxLen === "number" && maxLen > 0 ? maxLen : 16384;
      if (typeof val === "string") {
        return val.length > limit ? val.slice(0, limit) : val;
      }
      try {
        const json = JSON.stringify(val);
        if (typeof json === "string") {
          return json.length > limit ? json.slice(0, limit) : json;
        }
      } catch (_err) {
        // Ignore circular or BigInt serialization issues
      }
      return truncateStr(val, limit);
    }

    // Bootstrap private MessageChannel between MAIN and ISOLATED worlds
    const channel = new MsgChannel();
    const port1 = channel.port1;
    const port2 = channel.port2;

    port1.onmessage = function (ev) {
      const data = ev && ev.data;
      if (!data || typeof data !== "object") return;
      const reqId = typeof data.reqId === "string" ? data.reqId : "";
      if (!reqId || !pendingDecisions.has(reqId)) return;
      const entry = pendingDecisions.get(reqId);
      pendingDecisions.delete(reqId);
      clearTimer(entry.timer);
      entry.resolve(data.decision === "allow" ? "allow" : "reject");
    };

    if (typeof port1.start === "function") {
      port1.start();
    }

    try {
      postMsg({ __uc_init: initToken }, "*", [port2]);
    } catch (_err) {
      return { installed: false, reason: "post_message_failed" };
    }

    function sendPortNotification(payload) {
      try {
        port1.postMessage(payload);
      } catch (_err) {
        // Ignore port errors if frame is tearing down
      }
    }

    function requestUserDecision(riskInfo) {
      if (pendingDecisions.size >= MAX_PENDING_DECISIONS) {
        return Promise.resolve("reject");
      }
      reqSeq += 1;
      const reqId = "uc_req_" + String(reqSeq) + "_" + String(Date.now());
      return new Promise(function (resolve) {
        const timer = setTimer(function () {
          if (pendingDecisions.has(reqId)) {
            pendingDecisions.delete(reqId);
            resolve("reject");
          }
        }, decisionTimeoutMs);

        pendingDecisions.set(reqId, { resolve: resolve, timer: timer });
        sendPortNotification({
          kind: "WEB3_DECISION_REQUEST",
          reqId: reqId,
          severity: riskInfo.severity === "CRITICAL" ? "CRITICAL" : "HIGH",
          chain: riskInfo.chain || "evm",
          method: truncateStr(riskInfo.method || "unknown", 80),
          reason: truncateStr(riskInfo.reason || "", 260),
          preview: truncateStr(riskInfo.preview || "", MAX_PREVIEW_CHARS)
        });
      });
    }

    function createEip1193RejectionError() {
      const err = new Error("User rejected the request (URL Checker Runtime Guard).");
      err.code = 4001;
      return err;
    }

    function wrapMethod(targetObj, propName, wrapperFactory) {
      if (!targetObj || (typeof targetObj !== "object" && typeof targetObj !== "function")) {
        return false;
      }
      let origFn;
      try {
        origFn = targetObj[propName];
      } catch (_err) {
        return false;
      }
      if (typeof origFn !== "function" || wrappedFunctions.has(origFn)) {
        return false;
      }
      const wrappedFn = wrapperFactory(origFn);
      wrappedFunctions.add(origFn);
      wrappedFunctions.add(wrappedFn);

      try {
        targetObj[propName] = wrappedFn;
        if (targetObj[propName] === wrappedFn) {
          return true;
        }
      } catch (_assignErr) {
        // Fall back to defineProperty below
      }

      try {
        Object.defineProperty(targetObj, propName, {
          value: wrappedFn,
          configurable: true,
          writable: true
        });
        return true;
      } catch (_defErr) {
        return false;
      }
    }

    // -------------------------------------------------------------------------
    // 1. Active ClickFix / Pastejacking Interception (Clipboard & execCommand)
    // -------------------------------------------------------------------------

    function isShellPayload(text) {
      if (typeof text !== "string" || !text) return false;
      const sample = text.length > 4096 ? text.slice(0, 4096) : text;
      return RUNTIME_SHELL_CMD_RE.test(sample);
    }

    function installClipboardHooks() {
      const nav = win.navigator;
      const clip = nav && nav.clipboard;
      if (clip && typeof clip === "object") {
        const clipProto =
          win.Clipboard && win.Clipboard.prototype && clip instanceof win.Clipboard
            ? win.Clipboard.prototype
            : null;
        const writeTextTarget =
          clipProto && !Object.prototype.hasOwnProperty.call(clip, "writeText")
            ? clipProto
            : clip;
        const writeTarget =
          clipProto && !Object.prototype.hasOwnProperty.call(clip, "write")
            ? clipProto
            : clip;

        wrapMethod(writeTextTarget, "writeText", function (origWriteText) {
          return function (text) {
            const rawStr = String(text ?? "");
            if (isShellPayload(rawStr)) {
              sendPortNotification({
                kind: "CLIPBOARD_SHELL_BLOCKED",
                source: "writeText",
                text: truncateStr(rawStr, MAX_PREVIEW_CHARS)
              });
              return Promise.resolve(undefined);
            }
            return reflectApply(origWriteText, this, arguments);
          };
        });

        wrapMethod(writeTarget, "write", function (origWrite) {
          return function (clipboardItems) {
            const self = this;
            const callArgs = arguments;
            let itemsArray;
            try {
              itemsArray = Array.isArray(clipboardItems)
                ? clipboardItems
                : Array.from(clipboardItems || []);
            } catch (_err) {
              return reflectApply(origWrite, self, callArgs);
            }

            return (async function () {
              for (let i = 0; i < itemsArray.length; i += 1) {
                const item = itemsArray[i];
                if (!item || typeof item.getType !== "function") continue;
                const types = Array.isArray(item.types) ? item.types : ["text/plain"];
                const candidateMimeTypes = [];
                if (types.indexOf("text/plain") !== -1) {
                  candidateMimeTypes.push("text/plain");
                }
                if (types.indexOf("text/html") !== -1) {
                  candidateMimeTypes.push("text/html");
                }
                for (let j = 0; j < candidateMimeTypes.length; j += 1) {
                  try {
                    const blob = await item.getType(candidateMimeTypes[j]);
                    const extracted =
                      blob && typeof blob.text === "function"
                        ? await blob.text()
                        : String(blob ?? "");
                    if (isShellPayload(extracted)) {
                      sendPortNotification({
                        kind: "CLIPBOARD_SHELL_BLOCKED",
                        source: "write",
                        text: truncateStr(extracted, MAX_PREVIEW_CHARS)
                      });
                      return undefined;
                    }
                  } catch (_typeErr) {
                    // Ignore unreadable MIME item and continue checking
                  }
                }
              }
              return reflectApply(origWrite, self, callArgs);
            })();
          };
        });
      }

      const doc = win.document;
      if (doc && typeof doc === "object") {
        const docProto =
          win.Document && win.Document.prototype && doc instanceof win.Document
            ? win.Document.prototype
            : null;
        const execTarget =
          docProto && !Object.prototype.hasOwnProperty.call(doc, "execCommand")
            ? docProto
            : doc;

        wrapMethod(execTarget, "execCommand", function (origExecCommand) {
          return function (commandId, showUI, value) {
            if (String(commandId || "").toLowerCase() === "copy") {
              let selected = "";
              try {
                const active = doc.activeElement;
                const tag = active && active.tagName ? String(active.tagName).toLowerCase() : "";
                if ((tag === "input" || tag === "textarea") && typeof active.value === "string") {
                  const start =
                    typeof active.selectionStart === "number" ? active.selectionStart : 0;
                  const end =
                    typeof active.selectionEnd === "number"
                      ? active.selectionEnd
                      : active.value.length;
                  selected =
                    end > start ? active.value.slice(start, end) : active.value;
                }
              } catch (_activeErr) {
                selected = "";
              }
              if (!selected && typeof win.getSelection === "function") {
                try {
                  selected = String(win.getSelection() || "");
                } catch (_selErr) {
                  selected = "";
                }
              }
              if (!selected && typeof value === "string") {
                selected = value;
              }
              if (isShellPayload(selected)) {
                sendPortNotification({
                  kind: "CLIPBOARD_SHELL_BLOCKED",
                  source: "execCommand",
                  text: truncateStr(selected, MAX_PREVIEW_CHARS)
                });
                return true;
              }
            }
            return reflectApply(origExecCommand, this, arguments);
          };
        });
      }
    }

    // -------------------------------------------------------------------------
    // 2. Web3 Provider Interception (EIP-1193, Legacy send/sendAsync, EIP-6963, Solana)
    // -------------------------------------------------------------------------

    function isNonZeroEvmValue(val) {
      if (val === null || val === undefined || val === "") return false;
      if (typeof val === "number") {
        return Number.isFinite(val) && val > 0;
      }
      if (typeof val === "bigint") {
        return val > 0n;
      }
      if (typeof val === "string") {
        const s = val.trim().toLowerCase();
        if (!s || s === "0" || s === "0x" || s === "0x0") return false;
        if (s.startsWith("0x")) {
          const hex = s.slice(2);
          return /^[0-9a-f]+$/.test(hex) && /[1-9a-f]/.test(hex);
        }
        if (/^\d+$/.test(s)) {
          return /[1-9]/.test(s);
        }
      }
      return false;
    }

    function isUnlimitedAllowanceData(dataLow) {
      // Selector (10 chars: 0x + 8 hex) + spender word (64 hex) + amount word (64 hex)
      const argsHex = dataLow.slice(10);
      if (/f{8,}/i.test(argsHex)) {
        return true;
      }
      if (argsHex.length >= 128) {
        const amountTopHalf = argsHex.slice(64, 96);
        if (/[1-9a-f]/i.test(amountTopHalf)) {
          return true;
        }
      }
      return false;
    }

    function inspectSingleTxObject(tx, methodLabel) {
      if (!tx || typeof tx !== "object") return null;
      const rawData = String(tx.data || tx.input || "").trim().toLowerCase();
      const preview = truncateStr(safeSerializeForInspection(tx, 600), MAX_PREVIEW_CHARS);

      if (rawData.startsWith("0xa22cb465")) {
        return {
          severity: "HIGH",
          chain: "evm",
          method: methodLabel,
          reason:
            "Вызов setApprovalForAll (0xa22cb465) передаёт стороннему адресу полный контроль над вашими NFT/токенами.",
          preview: preview
        };
      }

      if (
        (rawData.startsWith("0x095ea7b3") || rawData.startsWith("0x39509351")) &&
        isUnlimitedAllowanceData(rawData)
      ) {
        const fnName = rawData.startsWith("0x095ea7b3") ? "approve" : "increaseAllowance";
        return {
          severity: "HIGH",
          chain: "evm",
          method: methodLabel,
          reason:
            "Безлимитное разрешение на списание токенов (" +
            fnName +
            ") на подозрительном сайте.",
          preview: preview
        };
      }

      if (isNonZeroEvmValue(tx.value)) {
        return {
          severity: "HIGH",
          chain: "evm",
          method: methodLabel,
          reason:
            "Перевод криптовалюты (ненулевой value) на подозрительном сайте.",
          preview: preview
        };
      }

      return null;
    }

    function classifyEvmCall(methodRaw, params) {
      const method = String(methodRaw || "").trim();
      if (!method) return null;
      const mLow = method.toLowerCase();

      if (SAFE_EVM_METHODS.has(mLow)) {
        return null;
      }

      if (mLow === "eth_sign") {
        return {
          severity: "CRITICAL",
          chain: "evm",
          method: method,
          reason:
            "Слепая подпись сырого хеша (eth_sign) позволяет злоумышленнику подписать любую транзакцию и вывести средства.",
          preview: truncateStr(safeSerializeForInspection(params, 600), MAX_PREVIEW_CHARS)
        };
      }

      if (
        mLow === "eth_signtypeddata" ||
        mLow === "eth_signtypeddata_v1" ||
        mLow === "eth_signtypeddata_v3" ||
        mLow === "eth_signtypeddata_v4"
      ) {
        const serialized = safeSerializeForInspection(params, 16384);
        if (TYPED_DATA_DRAINER_RE.test(serialized)) {
          return {
            severity: "CRITICAL",
            chain: "evm",
            method: method,
            reason:
              "Подпись типизированного разрешения (Permit / Permit2 / Seaport Order) может скрытно передать доступ к активам без оплаты газа.",
            preview: truncateStr(serialized, MAX_PREVIEW_CHARS)
          };
        }
        return null;
      }

      if (mLow === "eth_sendtransaction" || mLow === "eth_signtransaction") {
        const tx = Array.isArray(params) ? params[0] : params;
        return inspectSingleTxObject(tx, method);
      }

      if (mLow === "wallet_sendcalls") {
        const batchObj = Array.isArray(params) ? params[0] : params;
        const calls = batchObj && Array.isArray(batchObj.calls) ? batchObj.calls : [];
        for (let i = 0; i < calls.length; i += 1) {
          const hit = inspectSingleTxObject(calls[i], method);
          if (hit) return hit;
        }
      }

      return null;
    }

    function classifyRpcPayloadObject(payload) {
      if (Array.isArray(payload)) {
        let highestHit = null;
        for (let i = 0; i < payload.length; i += 1) {
          const item = payload[i];
          const hit = item && typeof item === "object" ? classifyEvmCall(item.method, item.params) : null;
          if (hit) {
            if (hit.severity === "CRITICAL") return hit;
            if (!highestHit) highestHit = hit;
          }
        }
        return highestHit;
      }
      if (payload && typeof payload === "object") {
        return classifyEvmCall(payload.method, payload.params);
      }
      return null;
    }

    function invokeRpcRejectCallback(callback, payload) {
      const err = createEip1193RejectionError();
      const rpcErrorObj = {
        code: 4001,
        message: "User rejected the request (URL Checker Runtime Guard)."
      };
      if (Array.isArray(payload)) {
        const batchResp = payload.map(function (item) {
          return {
            id: item && item.id !== undefined ? item.id : undefined,
            jsonrpc: "2.0",
            error: rpcErrorObj
          };
        });
        callback(err, batchResp);
        return;
      }
      callback(err, {
        id: payload && payload.id !== undefined ? payload.id : undefined,
        jsonrpc: "2.0",
        error: rpcErrorObj
      });
    }

    function wrapEvmProvider(provider) {
      if (!provider || typeof provider !== "object") return;
      if (wrappedProviders.has(provider)) return;
      wrappedProviders.add(provider);

      // EIP-1193 request({ method, params })
      wrapMethod(provider, "request", function (origRequest) {
        return function (requestArgs) {
          const self = this;
          const callArgs = arguments;
          const risk =
            requestArgs && typeof requestArgs === "object"
              ? classifyEvmCall(requestArgs.method, requestArgs.params)
              : null;
          if (!risk) {
            return reflectApply(origRequest, self, callArgs);
          }
          return requestUserDecision(risk).then(function (decision) {
            if (decision === "allow") {
              return reflectApply(origRequest, self, callArgs);
            }
            throw createEip1193RejectionError();
          });
        };
      });

      // Legacy send(methodOrPayload, paramsOrCallback) — preserves synchronous return for safe calls!
      wrapMethod(provider, "send", function (origSend) {
        return function (arg1, arg2) {
          const self = this;
          const callArgs = arguments;
          let risk = null;
          let callback = null;

          if (typeof arg1 === "string") {
            const params = Array.isArray(arg2) ? arg2 : [];
            risk = classifyEvmCall(arg1, params);
          } else if (arg1 && typeof arg1 === "object") {
            risk = classifyRpcPayloadObject(arg1);
            if (typeof arg2 === "function") {
              callback = arg2;
            }
          }

          if (!risk) {
            return reflectApply(origSend, self, callArgs);
          }

          if (callback) {
            requestUserDecision(risk).then(function (decision) {
              if (decision === "allow") {
                reflectApply(origSend, self, callArgs);
              } else {
                invokeRpcRejectCallback(callback, arg1);
              }
            });
            return undefined;
          }

          return requestUserDecision(risk).then(function (decision) {
            if (decision === "allow") {
              return reflectApply(origSend, self, callArgs);
            }
            throw createEip1193RejectionError();
          });
        };
      });

      // Legacy sendAsync(payload, callback)
      wrapMethod(provider, "sendAsync", function (origSendAsync) {
        return function (payload, callback) {
          const self = this;
          const callArgs = arguments;
          const risk = classifyRpcPayloadObject(payload);
          if (!risk) {
            return reflectApply(origSendAsync, self, callArgs);
          }

          requestUserDecision(risk).then(function (decision) {
            if (decision === "allow") {
              reflectApply(origSendAsync, self, callArgs);
            } else if (typeof callback === "function") {
              invokeRpcRejectCallback(callback, payload);
            }
          });
          return undefined;
        };
      });

      if (Array.isArray(provider.providers)) {
        for (let i = 0; i < provider.providers.length; i += 1) {
          wrapEvmProvider(provider.providers[i]);
        }
      }
    }

    function buildSolanaRisk(methodName, callArgs) {
      return {
        severity: "HIGH",
        chain: "solana",
        method: methodName,
        reason:
          "Запрос подписи Solana-транзакции (" +
          methodName +
          ") на подозрительном сайте — дрейнер может скрытно списать SOL и SPL-токены.",
        preview: truncateStr(safeSerializeForInspection(callArgs, 600), MAX_PREVIEW_CHARS)
      };
    }

    function wrapSolanaProvider(solanaProvider) {
      if (!solanaProvider || typeof solanaProvider !== "object") return;
      if (wrappedProviders.has(solanaProvider)) return;
      wrappedProviders.add(solanaProvider);

      const solMethods = ["signTransaction", "signAllTransactions", "signAndSendTransaction"];
      for (let i = 0; i < solMethods.length; i += 1) {
        const mName = solMethods[i];
        wrapMethod(solanaProvider, mName, function (origMethod) {
          return function () {
            const self = this;
            const callArgs = arguments;
            const risk = buildSolanaRisk(mName, Array.from(callArgs));
            return requestUserDecision(risk).then(function (decision) {
              if (decision === "allow") {
                return reflectApply(origMethod, self, callArgs);
              }
              throw createEip1193RejectionError();
            });
          };
        });
      }

      wrapMethod(solanaProvider, "request", function (origRequest) {
        return function (reqObj) {
          const self = this;
          const callArgs = arguments;
          const mName = reqObj && typeof reqObj.method === "string" ? reqObj.method.trim() : "";
          if (!mName || !SOLANA_SIGN_METHODS.has(mName.toLowerCase())) {
            return reflectApply(origRequest, self, callArgs);
          }
          const risk = buildSolanaRisk(mName, reqObj.params || reqObj);
          return requestUserDecision(risk).then(function (decision) {
            if (decision === "allow") {
              return reflectApply(origRequest, self, callArgs);
            }
            throw createEip1193RejectionError();
          });
        };
      });
    }

    function scanAndWrapExistingWallets() {
      // Never create fake wallet objects if none are installed!
      try {
        if (win.ethereum && typeof win.ethereum === "object") {
          wrapEvmProvider(win.ethereum);
        }
      } catch (_ethErr) {
        // Ignore getter errors
      }

      try {
        if (win.solana && typeof win.solana === "object") {
          wrapSolanaProvider(win.solana);
        }
      } catch (_solErr) {
        // Ignore getter errors
      }

      try {
        if (
          win.phantom &&
          typeof win.phantom === "object" &&
          win.phantom.solana &&
          typeof win.phantom.solana === "object"
        ) {
          wrapSolanaProvider(win.phantom.solana);
        }
      } catch (_phantomErr) {
        // Ignore getter errors
      }
    }

    installClipboardHooks();
    scanAndWrapExistingWallets();

    // Intercept EIP-6963 multi-injected wallet provider announcements in capture phase
    if (addWinListener) {
      addWinListener(
        "eip6963:announceProvider",
        function (ev) {
          try {
            const provider = ev && ev.detail && ev.detail.provider;
            if (provider && typeof provider === "object") {
              wrapEvmProvider(provider);
            }
          } catch (_err) {
            // Ignore malformed custom events
          }
        },
        true
      );

      // Re-scan once on DOMContentLoaded & load in case a wallet extension injected late
      addWinListener("DOMContentLoaded", scanAndWrapExistingWallets, { once: true, capture: true });
      addWinListener("load", scanAndWrapExistingWallets, { once: true, capture: true });
    }

    return { installed: true };
  }

  const exported = {
    installMainWorldRuntimeHooks: installMainWorldRuntimeHooks
  };

  root.UrlCheckerRuntimeHooksMain = exported;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
