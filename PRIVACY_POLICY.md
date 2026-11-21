# Privacy Policy for URL Checker — Deep Phishing & Exploit Scanner

> Last updated: 2026-11-21

URL Checker — Deep Phishing & Exploit Scanner ("URL Checker") is a local-first security browser extension that analyzes links and web pages for phishing, obfuscated malicious scripts, hidden iframes, ClickFix/pastejacking attacks, and Web3 drainers using a local companion engine installed on your computer.

## 1. What Data We Process

URL Checker processes only the minimum data needed to evaluate link and page safety:

- **URLs you scan or navigate to:**
  - When you manually paste a link, click "Scan active tab", or use the right-click context menu ("Scan link" / "Scan current page"), that URL is sent to your local URL Checker companion engine.
  - If you explicitly enable **Auto-Guard** (off by default), URLs of top-level `http://` and `https://` navigations are checked locally against threat lists and heuristics before or during navigation.
  - **One-time link protection (enabled by default):** URLs containing sensitive tokens (such as password-reset, magic-link, email verification, or OAuth callback parameters) are checked offline/passively without making a background HTTP fetch, so single-use tokens are never consumed or exposed.
- **Sanitized page markup (only on explicit page scan):**
  - When you explicitly request a scan of the active tab, the extension captures a temporary DOM snapshot (capped at 1.5 MB) to inspect for phishing forms, hidden iframes, and malicious scripts.
  - Before leaving the page, all user-entered values in `<input>`, `<textarea>`, and `[contenteditable]` elements are stripped.
  - Rendered page snapshots are processed in memory by the local companion engine and are **never saved** to disk or to the local scan history database.
- **Local settings and preferences:**
  - Your protection toggles (Auto-Guard, default scan mode, one-time link protection, external script scanning, online reputation toggle), your domain allowlist, and a temporary 5-minute in-memory/local scan cache.
- **Optional third-party API keys (stored locally only):**
  - If you choose to configure your own API keys for VirusTotal, Google Safe Browsing, URLScan.io, or URLhaus, they are stored exclusively on your local disk (`api_keys.json` with `0600` owner-only permissions) and never sent to us or to any service other than the respective API provider you configured.

URL Checker does **not** collect personally identifiable information, health information, financial/payment information, authentication credentials, personal communications, or geolocation data. It does **not** use analytics, telemetry, tracking cookies, or advertising SDKs.

## 2. How Data Is Stored

- **Strictly local storage:** Extension settings, allowlists, and temporary scan caches are stored only in `chrome.storage.local` and `chrome.storage.session` on your device. URL Checker does **not** use `chrome.storage.sync` and does **not** sync your browsing data or settings to cloud servers.
- **Local companion database:** Scan summaries and verdicts (without page HTML) are stored locally in an SQLite database inside your user application support directory with restricted owner-only permissions (`0700` directory / `0600` files).

## 3. Third-Party Services & Network Requests

The extension itself makes **no direct network requests** (`fetch` / `XMLHttpRequest`) to external servers. All network activity happens only inside your local companion engine, under your control:

1. **Direct target inspection (when scanning a URL):** The local companion engine fetches the target URL (with SSRF protections blocking localhost and private/LAN networks) to inspect its headers, TLS certificate, HTML, and linked scripts.
2. **Public threat feed updates (periodic background download):** Downloads public blocklists/allowlists from:
   - [Tranco](https://tranco-list.eu/) (top legitimate domains)
   - [OpenPhish](https://openphish.com/) (public phishing feed)
   - [URLhaus / abuse.ch](https://urlhaus.abuse.ch/) (malware URLs, if Auth-Key configured)
   - [MetaMask eth-phishing-detect](https://github.com/MetaMask/eth-phishing-detect) (Web3 phishing/drainer list)
   These downloads only retrieve public lists and do **not** send your browsing history.
3. **Optional online reputation lookups (user-controllable, can be disabled in Settings):**
   When "Online Reputation" is enabled, the local companion engine may query:
   - **RDAP registries** (domain registration age — domain name only)
   - **URLScan.io** (passive domain search — domain name only; [URLScan Privacy Policy](https://urlscan.io/about-api/))
   - **VirusTotal** (if you provide an API key — domain name only; [VirusTotal Privacy Policy](https://docs.virustotal.com/docs/privacy-policy))
   - **Google Safe Browsing** (if you provide an API key — URL with query parameters stripped; [Google Privacy Policy](https://policies.google.com/privacy))

   Query parameters, URL fragments, private/internal addresses, and rendered page HTML are **never** transmitted to online reputation providers.

## 4. Data Sharing

We do **not** sell, rent, trade, or share user data with third parties, advertisers, data brokers, or credit/lending services. We operate no central backend servers that receive your browsing history or scan results.

## 5. Data Retention and User Controls

You have full control over all locally stored data at any time:

- **Clear extension cache:** Settings → Data & Privacy → "Clear cache"
- **Delete scan history:** Dashboard or Settings → Data & Privacy → "Clear history" (permanently deletes local SQLite history)
- **Disable online reputation:** Settings → Protection & Scanning → toggle off "Online Reputation"
- **Remove API keys:** Settings → API Keys → "Delete"
- **Reset or uninstall:** Reset settings to defaults in Settings, or uninstall the extension and remove the local companion host via `python3 install_native_host.py --uninstall`.

## 6. Changes to This Policy

If URL Checker's data practices change in future versions, this Privacy Policy will be updated with a new "Last updated" date and reflected in the Chrome Web Store listing before release.

## 7. Contact

For privacy questions or security reports, contact: **leonschwarzebart@gmail.com** or open an issue at **https://github.com/rQC2Qm7p7U/url-checker/issues**.
