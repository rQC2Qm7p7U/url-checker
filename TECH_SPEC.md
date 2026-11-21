# Техническая документация (v3.7 — Hardened): URL Checker (Deep Content & Exploit Scanner)

## 1. Общее описание и назначение системы

**URL Checker** — это комплексное локальное приложение для проактивной проверки ссылок перед переходом или во время просмотра веб-страницы. Система состоит из **браузерного расширения (Chrome Extension Manifest V3)** и **локального аналитического сервера на Python 3.11+ с веб-панелью управления**.

Ядро работает без обязательных сторонних пакетов (`Zero-Dependency Core`) и поддерживает автоматическое подключение двух промышленных ускорителей, снимающих фундаментальные ограничения синхронного DNS и статического анализа:
1. **`aiodns` (c-ares)** — полностью неблокирующее dual-stack (`A` + `AAAA`) разрешение DNS с жёстким таймаутом и проверкой всех IP против SSRF;
2. **`Playwright` (Chromium BrowserContext Pool)** — 2-й этап динамического исполнения JavaScript с переиспользуемым процессом браузера, чистым эфемерным `BrowserContext` на каждый скан, двойной SSRF-защитой и runtime-ловушками (EIP-1193 Web3 honeypot, перехват буфера обмена, перехват Telegram/Discord эксфильтрации).

---

## 2. Архитектура системы

### 2.1. Компонентная схема

```mermaid
flowchart LR
    subgraph Browser["Браузер (Chrome Extension MV3)"]
        CM["Context Menu & Auto-Guard\n(DNR Sync Block + Session Warnings)"]
        PU["Popup UI\n(Per-Tab вердикт + скан вкладки)"]
        CS["On-Demand Content Script\n(Closed Shadow DOM + Sanitized DOM <=1.5MB)"]
        SW["Background Service Worker\n(sender.id/url privilege check)"]
    end

    subgraph WebPanel["Веб-панель (Dashboard)"]
        UI["SPA Интерфейс\n(HttpOnly SameSite=Strict сессия, телеметрия)"]
    end

    subgraph Backend["Backend Server (BoundedThreadPoolHTTPServer 32w + Persistent Asyncio Loop)"]
        SEC["Host, Origin, Sec-Fetch-Site & Auth Guard\n(DNS Rebinding, Same-Site Port Isolation, Brute-Force 429, Cache-Control: no-store)"]
        SEM["Concurrency Limiter\n(BoundedSemaphore = 8, Slowloris 10s Timeout)"]
        DNS["Async DNS & SSRF Guard\n(aiodns c-ares A+AAAA / Isolated Fallback Pool, 2.5s Hard Timeout)"]
        FETCH["Stage 1 Safe Fetcher\n(Single-DNS IP-Pinning, 2-Stage TLS, Zip-Bomb Cap, Direct .exe/.apk Trap)"]
        HL["Stage 2 Headless Sandbox (Playwright)\n(BrowserContext Pool, Route SSRF + server_addr(), Web3/Clipboard Hooks)"]
        UNPACK["O(N) Pre-Unpacker & Normalizer\n(join/reverse/template/alias/!0/Base64/Data-URI)"]

        subgraph Analyzers["Движок анализа контента и угроз"]
            URL_A["URL & PSL Brand Analyzer\n(eTLD+1 PSL, Punycode, Homoglyphs, UGC Filter)"]
            DOM["Iterative DOM & Phishing Inspector\n(Depth/Node Caps, Seed 12-24 Grid, BitB, -webkit-text-security, Quishing)"]
            JS["JS & Exploit Heuristics\n(ClickFix, Drive-by Download, Obfuscators, Keyloggers)"]
            WEB3["Crypto/Web3 Drainer Detector\n(Permit/Permit2, setApprovalForAll, eth_sign — активен и на UGC)"]
        end

        SCORE["Contextual Risk Scoring Engine\n(Compound Rules, UNKNOWN on Fetch Error, Low-Severity Cap)"]
        DB[("SQLite WAL (data/scans_history.db, 0600)\n(500 записей / 7 дней + Profile/DOM-Hash кэш)")]
    end

    CM --> SW
    CS <--> SW
    PU <--> SW
    SW <-->|HTTP JSON + X-Scanner-Token| SEC
    UI <-->|HTTP JSON + HttpOnly Cookie + X-Scanner-Client| SEC
    SEC --> SEM
    SEM --> DNS
    DNS --> FETCH
    FETCH -->|Explicit or Auto-Escalation| HL
    FETCH --> UNPACK
    HL -->|Full Re-Analysis| UNPACK
    UNPACK --> URL_A & DOM & JS & WEB3
    URL_A & DOM & JS & WEB3 --> SCORE
    SCORE --> DB
    SCORE --> SEC
```

### 2.2. Снятие фундаментальных ограничений архитектуры

#### A. Неблокирующий DNS с жёстким таймаутом (`aiodns` + изолированный fallback)
- **Проблема стандартного `socket.getaddrinfo`**: вызов libc синхронен, игнорирует `socket.settimeout()` и может удерживать поток ОС 30–75 секунд при недоступном/tarpit DNS-сервере.
- **Решение в `backend/fetcher.py`**:
  1. `_prevalidate_url()` без сети мгновенно отсекает не-`http/https` схемы, запрещённые порты, RFC 6761 (`localhost`, `*.localhost`), нестандартные кодировки IP (`0x7f.1`, `2130706433`, `0177.0.0.1`) и приватные литеральные IP (а публичные литеральные IP возвращает сразу без DNS).
  2. При наличии **`aiodns`** (`is_aiodns_available() == True`) создаётся per-loop `aiodns.DNSResolver(timeout=2.5, tries=1)` (хранится в `WeakKeyDictionary` по event loop), параллельно запрашиваются записи `A` и `AAAA` через `asyncio.wait_for(asyncio.gather(...), timeout=2.5)`. **Каждый** возвращённый IPv4 и IPv6 адрес проверяется через `_is_forbidden_ip()` — исключая dual-stack SSRF и блокировку потоков ОС.
  3. В режиме Zero-Dependency (без `aiodns`) резолв выполняется в отдельном пуле `_DNS_EXECUTOR` (8 потоков) с `asyncio.wait_for(..., timeout=2.5)`, изолируя возможные зависания DNS от основного пула обработки HTTP/SQLite.

#### B. 2-й этап динамического анализа (`Playwright` BrowserContext Pool + Runtime Traps)
- **Проблема статического анализа**: AES/XOR/WASM/VM-обфускация, SPA-загрузчики и анти-бот клоакинг скрывают реальный DOM и сетевые вызовы до выполнения JS.
- **Решение в `backend/headless.py` и `backend/scanner/engine.py`**:
  1. **Управляемый пул `_HeadlessBrowserPool`**:
     - Переиспользует один процесс Chromium (ускорение в 4–6×), создавая **новый изолированный `BrowserContext`** на каждый скан (ноль общих cookie, кэша или `localStorage`), и уничтожает его в `finally`.
     - Автоматически пересоздаёт процесс Chromium каждые `25` сканов, после `120с` простоя или при сбое/таймауте, исключая утечки памяти и зомби-процессы; при остановке сервера вызывается `shutdown_headless_pool()`.
     - Семафор `MAX_CONCURRENT_HEADLESS = 2` и жёсткий `asyncio.wait_for` (`timeout_ms/1000 + 3s`) ограничивают CPU/RAM.
  2. **Изоляция и анти-SSRF в браузере**:
     - OS-песочница Chromium включена по умолчанию (`--no-sandbox` только через opt-in `URL_CHECKER_HEADLESS_NO_SANDBOX=1`).
     - `accept_downloads=False`, `service_workers="block"`, `permissions=[]`, авто-сброс `alert`/`confirm`/`prompt`, отсечение `media`/`font`, поддержка выделенного egress-прокси (`URL_CHECKER_HEADLESS_PROXY`).
     - `context.route("**/*", _ssrf_route_guard)` проверяет **каждый** подзапрос через `async_validate_and_resolve_url`; дополнительно `page.on("response")` проверяет фактический IP (`response.server_addr()`) через `is_forbidden_ip_str()`, перехватывая DNS Rebinding.
  3. **Tamper-Resistant Runtime Hooks** (случайный non-enumerable/non-writable ключ `__uc_<random>`):
     - `navigator.clipboard.writeText` и `document.execCommand('copy')` → `HEADLESS_CLIPBOARD_HIJACK`;
     - EIP-1193 Web3 Wallet Honeypot (`window.ethereum`) → приманивает и ловит `eth_sign`, `eth_signTypedData_v4`, `setApprovalForAll`, `eth_sendTransaction` → `HEADLESS_WEB3_DRAINER_CALL`;
     - Сетевые запросы в Telegram Bot API / Discord Webhooks → `HEADLESS_RUNTIME_EXFIL`;
     - Динамические `input[type=password]` + computed `-webkit-text-security` + кросс-доменные `POST`/`PUT` → `HEADLESS_FOREIGN_POST_EXFIL`.
  4. **Полный повторный анализ (`merge_headless_result` + `run_content_analyzers` в `backend/scanner/engine.py`)**:
     - При явном `enable_headless=True` или при автоматической эскалации (пустая SPA-оболочка `< 40` символов со скриптами или наличие JS-обфускации) отрендеренный HTML и динамические скрипты объединяются и прогоняются через **весь** стек: `Unpacker → DOM → JS → Web3 → Contextual Scorer`.

---

## 3. Модульная структура и защита самого сканера (Self-Protection & AppSec)

### 3.1. Модульная структура проекта
- **Единый слой приложения (`backend/app_service.py`)**: транспортно-независимый фасад `ScannerService`, используемый обоими адаптерами — HTTP-сервером (`backend/server/http_server.py`) и Chrome Native Messaging (`backend/native_host.py`). Модуль `backend/main.py` служит тонким фасадом обратной совместимости.
- **Ядро сканирования (`backend/scanner/`)**: `engine.py` (оркестрация скана и авто-эскалация Headless) и `checks.py` (построение чек-листа проверок).
- **Общая инфраструктура (`backend/common/`)**: `atomic_io.py` (единая атомарная запись `O_CREAT|O_EXCL` + `fsync` + `os.replace`), `cache.py` (`TTLLRUCache`), `ssrf_http.py` (`SSRFRedirectHandler`), `runtime_env.py` (управляемые пути ускорителей без циклических импортов).
- **Репутация и реестры (`backend/reputation/`, `backend/brand_registry_sync.py`)**: единый персистентный лимитер `PersistentQuotaLimiter` (`quota.py`), пассивные клиенты RDAP/VT/URLScan/GSB (`providers.py`), оркестрация (`service.py`), а также автономная сверка `backend/brands.json` с открытыми реестрами **FDIC**, **GLEIF LEI** и кандидатами **MISP `bank-website`** (`scripts/sync_brands.py`, `.github/workflows/sync-brands.yml`). При отзыве лицензии домен автоматически удаляется из `exact_trusted_hosts` и фиксируется в `revoked_domains` (`URL_REVOKED_FINANCIAL_INSTITUTION`).
- **Расширение Chrome MV3 (`chrome_extension/`)**: модульный Service Worker (`background.js` + `bg/native_client.js`, `bg/dnr_manager.js`), модульный дашборд (`dashboard.js` + `ui/formatters.js`, `ui/report_renderer.js`, `ui/settings_view.js`) и разделённые стили (`styles/tokens.css`, `dashboard.css`, `styles/settings.css`).

### 3.2. Меры самозащиты

1. **Изоляция HTTP-ответов и `/demo/*` (`backend/server/http_server.py`, `backend/demos.py`)**:
   - Все API-ответы (JSON, login/logout/rotate-token) и 302-демо отправляются с `Cache-Control: no-store` и `Pragma: no-cache`;
   - Страницы `/demo/*` изолированы заголовком `Content-Security-Policy: sandbox` (для `/demo/safe-page`: `sandbox allow-popups; default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`), что переводит их в opaque origin и физически блокирует исполнение JS и доступ к cookie/API веб-панели.
2. **Аутентификация, CSRF и DoS-защита (`backend/server/security.py`, `backend/server/http_server.py`)**:
   - Проверка `Host` (защита от DNS Rebinding), `Origin` (блокировка `null` и внешних доменов), `Sec-Fetch-Site` (блокировка `cross-site` и `same-site` с других локальных портов);
   - Веб-панель использует `HttpOnly; SameSite=Strict` cookie + обязательный `X-Scanner-Client: web-dashboard` (токен не хранится в `localStorage`);
   - Атомарная запись `data/scanner_token.txt` через `backend/common/atomic_io.py` (`0o600` + `os.replace`) без окна TOCTOU; ротация токена с мгновенным сбросом сессий; защита от брутфорса с лимитом отслеживаемых IP (`429`).
   - `BoundedThreadPoolHTTPServer(max_workers=32)`, таймаут сокета `10s` (Slowloris), валидация JSON до захвата `SCAN_SEMAPHORE(8)`.
3. **Устойчивость парсеров и сети (`html_dom.py`, `unpacker.py`, `fetcher.py`, `reputation/`)**:
   - Нерекурсивный DOM-парсер (`MAX_DOM_DEPTH=64`, `MAX_DOM_NODES=15_000`), $O(N)$ JS-нормализатор;
   - Потоковая распаковка `gzip`/`deflate` с жёсткой отсечкой zip-бомб (`MAX_HTML_BYTES`), автоопределение кодировки (`windows-1251` и др.);
   - Остановка загрузки до чтения тела при обнаружении прямой выдачи `.exe`/`.msi`/`.dmg`/`.apk` (`NET_DIRECT_MALWARE_DOWNLOAD`);
   - Ограниченный `TTLLRUCache` (`1000` записей) для RDAP/VT/URLScan + единый `SSRFRedirectHandler` + таймаут `3.0с`.
4. **Безопасность расширения Chrome MV3 (`chrome_extension/`)**:
   - Отсутствие `web_accessible_resources` (исключает фингерпринтинг ID расширения и обращение внешних сайтов к его ресурсам);
   - `optional_host_permissions` (запрашиваются только при включении Auto-Guard) и `alarms` для регулярного обновления превентивного DNR-блоклиста;
   - Строгое разделение привилегий по `sender.id` и `sender.url` в `background.js` и `content.js`;
   - Очистка `input`, `textarea` и `[contenteditable]` + обрезка DOM-слепка до `1.5 МБ` перед отправкой;
   - `popup.js` не подставляет сохранённый токен в DOM-поле ввода.
5. **Хранение данных, аудит и контроль качества (`storage.py`, `metrics.py`, `scripts/verify.py`)**:
   - Директория `data/` (`0o700`), база `data/scans_history.db` (`0o600`, SQLite WAL, явное закрытие соединений `close()`/`atexit`, ротация 500 записей / 7 дней, сырой `rendered_html` никогда не сохраняется, `UNKNOWN` не кэшируется);
   - Аудит-лог `data/audit.log` (`0o600`, ротация при 5 МБ);
   - Единая проверка `python3 -B scripts/verify.py` (Python `unittest` со строгим `-W error::ResourceWarning`, проверка отсутствия циклических импортов, синтаксис JS `node --check`, тесты MV3 `node --test`).
