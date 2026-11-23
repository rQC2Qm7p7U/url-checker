(() => {
  const STORAGE_KEY = "color-scheme";
  const VALID_SCHEMES = new Set(["light", "dark"]);

  function getMeta() {
    return document.querySelector('meta[name="color-scheme"]');
  }

  function readStoredScheme() {
    try {
      const value = localStorage.getItem(STORAGE_KEY);
      return VALID_SCHEMES.has(value) ? value : null;
    } catch (_err) {
      return null;
    }
  }

  function applyScheme(scheme) {
    const meta = getMeta();
    if (!meta) return;
    meta.content = VALID_SCHEMES.has(scheme) ? scheme : "light dark";
  }

  function getSystemScheme() {
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function getRenderedScheme() {
    return readStoredScheme() || getSystemScheme();
  }

  // Apply synchronously in <head> to prevent FOUC
  applyScheme(readStoredScheme());

  function toggleTheme() {
    const current = getRenderedScheme();
    const target = current === "dark" ? "light" : "dark";
    const system = getSystemScheme();

    try {
      if (target === system) {
        // Reverting back to match OS preference: remove stored override so OS changes resume
        localStorage.removeItem(STORAGE_KEY);
        applyScheme(null);
      } else {
        localStorage.setItem(STORAGE_KEY, target);
        applyScheme(target);
      }
    } catch (_err) {
      applyScheme(target);
    }
  }

  function bindToggleButtons() {
    const buttons = document.querySelectorAll("[data-theme-toggle]");
    for (const btn of buttons) {
      btn.addEventListener("click", toggleTheme);
    }
  }

  window.addEventListener("storage", (event) => {
    if (event.key === STORAGE_KEY) {
      applyScheme(VALID_SCHEMES.has(event.newValue) ? event.newValue : null);
    }
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindToggleButtons, { once: true });
  } else {
    bindToggleButtons();
  }
})();
