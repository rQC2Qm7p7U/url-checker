# Chrome Web Store Listing — URL Checker — Deep Phishing & Exploit Scanner

> Last Updated: 2026-11-26

## Store Listing

**Extension Name** [REQUIRED]
URL Checker — Deep Phishing & Exploit Scanner

**Short Description** [REQUIRED]
Проверяет ссылки и страницы на фишинг, вредоносные скрипты, скрытые фреймы, ClickFix и Web3-дрейнеры с локальным движком защиты.

**Detailed Description** [REQUIRED]
URL Checker проверяет подозрительные ссылки и веб-страницы на фишинг, вредоносные скрипты, поддельные окна входа и криптодрейнеры прямо на вашем компьютере до того, как вы передадите данные злоумышленникам.

ВОЗМОЖНОСТИ
• Проверка любой ссылки в один клик — через контекстное меню по правой кнопке мыши или прямо в окне расширения.
• Глубокий анализ открытой страницы — выявляет поддельные формы входа, фишинговые ссылки внутри QR-кодов, мошеннические запросы прав доступа к почте и облачным файлам, приманки с кодами привязки устройств, скрытые фреймы, обфусцированный код, атаки ClickFix и Web3-дрейнеры.
• Проактивная автозащита (опционально) — мгновенно блокирует известные фишинговые домены до загрузки страницы, перехватывает скрытую подмену буфера обмена вредоносными терминальными командами (ClickFix) и запрашивает подтверждение перед опасными операциями в криптокошельке на подозрительных сайтах.
• Щит ссылок до клика для почты и мессенджеров (опционально) — предупреждает о замаскированных адресах, фишинговых доменах и коротких ссылках прямо при наведении курсора без автоматических сетевых запросов, позволяя безопасно раскрыть короткую ссылку в один клик.
• Защита одноразовых ссылок — ссылки для сброса пароля, подтверждения почты и magic-link проверяются без фонового открытия, чтобы одноразовые токены не сгорали.
• Понятная панель отчётов — подробная оценка риска от 0 до 100, возраст домена, статус SSL-сертификата, цепочка редиректов, история проверок и личный список исключений.

КАК ПОЛЬЗОВАТЬСЯ
1. Установите расширение и подключите локальный движок URL Checker на вашем компьютере (инструкция и установщик доступны на странице проекта).
2. Нажмите правой кнопкой мыши по любой ссылке на сайте и выберите «Проверить ссылку в URL Checker» — результат появится во всплывающем уведомлении.
3. Откройте значок расширения на панели инструментов, чтобы проверить текущую вкладку, вставить ссылку вручную или открыть полную панель отчётов и настроек.
4. При желании включите «Автозащиту при переходах» в окне расширения или в настройках.

ПРИВАТНОСТЬ И БЕЗОПАСНОСТЬ
Анализ выполняется локально на вашем компьютере. Введённые вами данные в полях ввода и формах автоматически очищаются перед проверкой страницы и никогда не сохраняются на диск. Расширение не использует облачную синхронизацию, телеметрию и стороннюю аналитику. Внешние проверки репутации доменов (без query-параметров и локальных адресов) полностью опциональны и отключаются в настройках.

ПОДДЕРЖКА
Нашли ошибку или есть предложение? Напишите на leonschwarzebart@gmail.com или создайте обращение на https://github.com/rQC2Qm7p7U/url-checker/issues.

Версия 3.7.0 — Усилена политика безопасности страниц расширения, добавлена проверка параметров и обновлён комплект иконок для публикации в Chrome Web Store.

**Category** [REQUIRED]
Productivity (or Privacy & Security / Search Tools — select "Privacy & Security" if available in CWS dashboard, otherwise "Productivity")

**Single Purpose** [REQUIRED]
Scans links and web pages for phishing, malicious scripts, and crypto drainers using a local companion security engine, and warns or blocks navigation to dangerous sites.

**Primary Language** [REQUIRED]
Russian (ru)

---

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon [REQUIRED] | 128×128 PNG | ✅ Ready | `chrome_extension/icons/icon-128.png` |
| Screenshot 1 [REQUIRED] | 1280×800 PNG | ✅ Ready | `store-assets/screenshot-1-dashboard.png` |
| Screenshot 2 [RECOMMENDED] | 1280×800 or 640×400 | ⬜ Not created | `store-assets/screenshot-2-dashboard.png` |
| Screenshot 3 [RECOMMENDED] | 1280×800 or 640×400 | ⬜ Not created | `store-assets/screenshot-3-warning.png` |
| Screenshot 4 | 1280×800 or 640×400 | ⬜ Not created | `store-assets/screenshot-4-settings.png` |
| Screenshot 5 | 1280×800 or 640×400 | ⬜ Not created | |
| Small Promo Tile [RECOMMENDED] | 440×280 | ⬜ Not created | `store-assets/promo-small-440x280.png` |
| Marquee Promo Tile | 1400×560 | ⬜ Not created | |

### Screenshot Notes
1. **Screenshot 1 (1280×800):** Extension popup open over a web page showing a completed scan verdict, risk score badge, and top findings.
2. **Screenshot 2 (1280×800):** Full dashboard view showing a detailed threat report (verdict banner, checks grid, findings cards, redirect chain, and scan history sidebar).
3. **Screenshot 3 (1280×800):** Full-page blocking warning screen (`warning.html`) triggered by Auto-Guard on a simulated phishing URL, showing "Return to safety", "Open full report", and "Trust this domain" actions.
4. **Screenshot 4 (1280×800):** Settings panel showing Protection toggles, Threat Feeds status cards, and local Privacy controls.

---

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `nativeMessaging` | permissions | Required to communicate securely over stdin/stdout with the user's locally installed URL Checker companion engine (`com.urlchecker.scanner`), which performs DNS/SSL/WHOIS/RDAP analysis, local threat-feed matching, and optional isolated Chromium inspection without exposing any local HTTP server port. |
| `contextMenus` | permissions | Adds two right-click context menu items: "Scan link in URL Checker" (on hyperlinks) and "Scan current page in URL Checker" (on pages), allowing users to check any link before clicking it. |
| `storage` | permissions | Stores user preferences (Auto-Guard toggle, scan mode, one-time link protection, domain allowlist) and a short 5-minute scan cache locally (`chrome.storage.local`), plus ephemeral per-tab reports and warning session payloads (`chrome.storage.session`). Cloud sync (`chrome.storage.sync`) is never used. |
| `activeTab` | permissions | Grants temporary access to the active tab only when the user explicitly clicks the toolbar popup or context menu to scan the current page's sanitized DOM and display the result toast. |
| `scripting` | permissions | Programmatically injects protection scripts on demand (never globally on all pages) to capture a sanitized page snapshot (with form input values stripped), display floating scan result alerts, and block silent clipboard command hijacking or risky crypto-wallet signature requests on suspicious pages. |
| `webNavigation` | permissions | Listens to top-level navigation events (`onBeforeNavigate` / `onCommitted` / `onCompleted`) exclusively when the user enables Auto-Guard, so the extension can evaluate destination URLs against the local engine, preserve protection across redirects, and redirect dangerous navigations to the built-in warning page. |
| `declarativeNetRequest` | permissions | Installs local dynamic block rules for known high-confidence phishing/malware domains and confirmed critical threats when Auto-Guard is enabled, blocking dangerous main-frame requests at 0 ms before page load; all rules are cleared when Auto-Guard is disabled. |
| `alarms` | permissions | Schedules a periodic 60-minute alarm to keep local `declarativeNetRequest` phishing blocklist rules synchronized with updated threat feeds from the local companion engine across Service Worker restarts. |
| `http://*/*`, `https://*/*` | optional_host_permissions | Requested only at runtime during an explicit user gesture when the user enables Auto-Guard or Pre-Click Hover Guard (either scoped to webmail/messenger domains or all sites). Needed so protection scripts can warn users on suspicious pages or preview disguised/shortened links before clicking. Core manual scanning works without granting this optional permission. |

---

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** Yes (processed locally on the user's device; optional passive domain reputation lookups when enabled by the user)

| Data Type | Collected? | Transmitted Off-Device? | Purpose | Shared with Third Parties? |
|-----------|-----------|------------------------|---------|---------------------------|
| Personally identifiable info | No | No | — | No |
| Health info | No | No | — | No |
| Financial info | No | No | — | No |
| Authentication info | No | No | — | No |
| Personal communications | No | No | — | No |
| Location | No | No | — | No |
| Web history | Yes (only URLs scanned manually or checked while Auto-Guard is enabled) | Optional (domain name or query-stripped URL sent by the local companion engine to RDAP / URLScan / user-configured VirusTotal or Safe Browsing only when Online Reputation is enabled) | Core functionality: phishing, malware, and exploit detection | No (never sold or shared beyond user-enabled reputation APIs) |
| User activity | No | No | — | No |
| Website content | Yes (sanitized DOM snapshot only when the user explicitly scans a page; all `<input>`, `<textarea>`, and `[contenteditable]` values are stripped) | No (processed in memory by the local companion engine only; never saved to disk or sent off-device) | Core functionality: detecting phishing forms, hidden iframes, obfuscated scripts, and Web3 drainers | No |

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

---

## Privacy Policy

**Privacy Policy URL** [REQUIRED]
https://rqc2qm7p7u.github.io/url-checker/privacy.html

---

## Distribution

**Visibility**: Public
**Regions**: All regions

## Developer Info

**Publisher Name** [REQUIRED]
Leo

**Contact Email** [REQUIRED]
leonschwarzebart@gmail.com

**Support URL / Email** [RECOMMENDED]
https://github.com/rQC2Qm7p7U/url-checker/issues

**Homepage URL** [RECOMMENDED]
https://github.com/rQC2Qm7p7U/url-checker

---

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 3.7.0 | 2026-11-21 | Prepared for Chrome Web Store: strict MV3 CSP (`style-src 'self'`, `object-src 'none'`), extracted `warning.css`, hardened message & query validation, CWS-compliant description (128/132 chars), crisp 16/32/48/128 PNG icons, privacy policy, and clean ZIP packaging script (`scripts/package_cws.py`). | Draft |

---

## Review Notes

### Known Issues / Limitations
- **Local Companion Engine Required:** URL Checker uses Chrome Native Messaging (`com.urlchecker.scanner`) to communicate with a local Python 3.11+ companion engine so all deep analysis (DNS/SSL/RDAP, local threat feeds, static JS/DOM/Web3 analyzers, and optional isolated Playwright Chromium) runs locally on the user's machine.
- **How Reviewers Can Test:**
  1. Install the extension from the uploaded ZIP (`dist/url-checker-v3.7.0-cws.zip`).
  2. Clone or download the companion engine from the homepage/repository URL and register the Native Messaging Host with `python3 install_native_host.py <EXTENSION_ID>`.
  3. Open the popup or dashboard to scan any URL or run the built-in safe demo attacks ("Тестовый полигон").
  4. Without the companion host installed, the extension degrades gracefully and displays a clear setup instruction banner without crashing.
- **Packaging Command:** Run `python3 -B scripts/package_cws.py` to execute all security/CWS preflight checks and generate `dist/url-checker-v3.7.0-cws.zip`.

### Rejection History
<!-- None yet -->
