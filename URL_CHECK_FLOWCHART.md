# Блок-схема работы проверки URL (URL Checker)

Этот файл использует синтаксис **Mermaid**, который автоматически отображается в виде блок-схемы в **Obsidian**, GitHub, VS Code и других Markdown-редакторах.

## Полная схема пайплайна проверки URL

```mermaid
flowchart TD
    Start(["Пользователь открывает URL<br/>(Переход Auto-Guard / ПКМ / Popup / Веб-панель)"]) --> EntryMode{"Источник запуска?"}

    EntryMode -- "Веб-панель / HTTP API" --> ApiGuard["Защита локального API (server/security.py, http_server.py):<br/>Host (DNS Rebinding), Origin, Sec-Fetch-Site,<br/>Brute-Force Guard, Token/HttpOnly Cookie<br/>+ SCAN_SEMAPHORE (до 8 сканов) -> ScannerService"]
    EntryMode -- "Расширение: ПКМ по странице" --> DomSnap["Захват живого DOM-снимка<br/>(rendered_html через content.js)"]
    EntryMode -- "Расширение: Auto-Guard / ПКМ по ссылке" --> PreDNR{"Превентивный блок DNR<br/>(база известных доменов угроз)?"}

    PreDNR -- "Да (0 мс, до TCP)" --> BlockNow["Мгновенная блокировка<br/>через declarativeNetRequest"]
    PreDNR -- "Нет" --> Allowlist{"Домен в Allowlist<br/>или Allowed Once?"}

    Allowlist -- "Да" --> AllowPass(["Разрешить переход"])
    Allowlist -- "Нет" --> OneTime{"Одноразовая / чувствительная ссылка<br/>(magic-link, сброс пароля)?"}

    OneTime -- "Да" --> SkipNet["skip_network_fetch = true<br/>(без HTTP GET, чтобы не погасить токен)"]
    OneTime -- "Нет" --> ExtCache{"Есть свежий отчёт<br/>в кэше расширения (TTL 5 мин)?"}
    SkipNet --> ExtCache
    DomSnap --> NativeCall

    ExtCache -- "Да" --> ActionStage
    ExtCache -- "Нет" --> NativeCall["Запрос в Backend через<br/>Native Messaging Host (native_host.py)"]

    NativeCall -- "Ошибка Native Host" --> ErrBadge["Красный бейдж '!' на иконке<br/>расширения (fail-visible)"]
    NativeCall -- "OK" --> ServerCache
    ApiGuard --> ServerCache

    ServerCache{"Нормализация URL<br/>и проверка кэша SQLite?"}
    ServerCache -- "Попадание (не force_rescan)" --> ActionStage
    ServerCache -- "Промах" --> FastFetchCheck

    subgraph S1 ["Этап 1: Безопасная загрузка страницы (backend/fetcher.py)"]
        FastFetchCheck{"Не-HTTP схема (data/javascript/mailto...),<br/>демо /demo/*, rendered_html<br/>или skip_network_fetch?"}
        FastFetchCheck -- "Да" --> SkipHttp["Пропуск сетевого HTTP GET<br/>(анализ URL или переданного DOM)"]
        FastFetchCheck -- "Нет" --> FetchStage["DNS-резолв (aiodns) + SSRF-защита<br/>(блок приватных IP, localhost, 169.254.169.254,<br/>разрешённые порты 80/443/8000/8080/8443)"]
        FetchStage --> Redirects["Цепочка HTTP-редиректов (до 7 хопов)<br/>SSRF-проверка каждого хопа +<br/>проверка валидности и возраста TLS/SSL"]
        Redirects -- "Редирект на внутренний IP" --> SsrfBlock["Флаг ssrf_redirect_blocked<br/>(NET_SSRF_REDIRECT_BLOCKED, +85)"]
        Redirects -- "OK" --> MalwareCheck{"Прямая загрузка бинарника<br/>или тяжёлый медиапоток?"}
        MalwareCheck -- "Исполняемый файл (.exe/.dmg/.apk...)" --> AbortDownload["Обрыв загрузки до чтения тела<br/>+ флаг Direct Malware Download (+85)"]
        MalwareCheck -- "Медиа (video/audio/image/font)" --> SkipMedia["Пропуск тела медиапотока"]
        MalwareCheck -- "HTML / текст" --> ExtractContent["Парсинг HTML, inline-скриптов,<br/>on*-атрибутов, javascript:-ссылок<br/>+ загрузка до 12 внешних JS"]
    end

    SkipHttp --> ExplicitHL
    SsrfBlock --> RepStage
    AbortDownload --> RepStage
    SkipMedia --> RepStage
    ExtractContent --> ExplicitHL

    ExplicitHL{"Явно запрошен enable_headless<br/>и нет ошибки загрузки?"}
    ExplicitHL -- "Да" --> RunHL1["Запуск Playwright-песочницы<br/>и слияние DOM / динамических скриптов"]
    ExplicitHL -- "Нет" --> RepStage
    RunHL1 --> RepStage

    subgraph S2 ["Этап 2: Репутация и фиды угроз (backend/reputation/, intel_feeds.py)"]
        RepStage["Уровень 0 (локально, 0 мс) + фоновое обновление фидов:<br/>OpenPhish, URLhaus, MetaMask eth-phishing-detect, Tranco"]
        RepStage --> RepExtCheck{"Домен доверенный<br/>или приватный / localhost<br/>или enable_reputation=false?"}
        RepExtCheck -- "Да" --> RepSkip["Пропуск внешних онлайн-запросов"]
        RepExtCheck -- "Нет" --> RepOnline["Уровень 2 (параллельно, таймаут 3 с на источник):<br/>RDAP (возраст домена), URLScan.io,<br/>VirusTotal v3 (с квотой), Google Safe Browsing v4"]
    end

    RepSkip --> UrlAnalyze
    RepOnline --> UrlAnalyze

    subgraph S3 ["Этап 3: Статический анализ контента (backend/analyzers/)"]
        UrlAnalyze["URL-анализатор (url_analyzer.py)<br/>доверенные домены/Tranco, отозванные лицензии (revoked_domains),<br/>бренды, гомоглифы, TLD, редиректы"]
        UrlAnalyze --> Unpack["Пре-декодер / Unpacker (unpacker.py)<br/>распаковка atob, hex/unicode, конкатенации, скрытых пейлоадов"]
        Unpack --> DomAnalyze["DOM-анализатор (dom_analyzer.py)<br/>пароли/seed, AiTM, BitB, ClickFix, эксфильтрация (TG/Discord/Slack)"]
        Unpack --> JsAnalyze["JS-анализатор (js_analyzer.py)<br/>обфускация, eval, pastejacking, drive-by, HTML smuggling"]
        Unpack --> Web3Analyze["Web3-анализатор (web3_analyzer.py)<br/>window.ethereum, eth_sign, setApprovalForAll, Permit2"]
    end

    DomAnalyze --> AutoHLCheck
    JsAnalyze --> AutoHLCheck
    Web3Analyze --> AutoHLCheck

    subgraph S4 ["Этап 4: Авто-эскалация в Headless-песочницу (backend/headless.py)"]
        AutoHLCheck{"Headless ещё не запускался,<br/>нет rendered_html, домен не доверенный<br/>и пустой SPA (< 40 симв.) или обфускация JS?"}
        AutoHLCheck -- "Да" --> RunHL2["Playwright-рендеринг:<br/>итоговый DOM, динамические скрипты,<br/>runtime-улики (clipboard / exfil / Web3)"]
        RunHL2 --> RerunStatic["Повторный прогон:<br/>Unpacker + DOM + JS + Web3"]
    end

    AutoHLCheck -- "Нет" --> Scorer
    RerunStatic --> Scorer

    subgraph S5 ["Этап 5: Контекстный скоринг и вердикт (backend/analyzers/scorer.py)"]
        Scorer["Комбинированные правила (Compound Multipliers):<br/>пароль/1-й шаг входа + подделка (+40)<br/>редирект на молодой логин (+30)<br/>Web3 + обфускация/хост (+25)<br/>+ свежий TLS <= 48 ч (+10 в контексте)"]
        Scorer --> DomainTrust["Дедупликация findings, лимит low <= 25<br/>и смягчение шума для зрелых доменов<br/>(>= 365 дн. + валидный SSL без явных атак -> <= 15)"]
        DomainTrust --> Verdict["Итоговый Risk Score (0-100) и вердикт:<br/>CRITICAL (80-100) | DANGEROUS (50-79)<br/>SUSPICIOUS (20-49) | SAFE (0-19) | UNKNOWN"]
    end

    Verdict --> SaveDB["Сохранение отчёта в SQLite,<br/>обновление кэша и метрик"]
    SaveDB --> ActionStage

    subgraph S6 ["Этап 6: Реакция браузерного расширения (chrome_extension/background.js)"]
        ActionStage{"Рекомендуемое действие<br/>(recommended_action)"}
        ActionStage -- "hard_block<br/>(CRITICAL или DANGEROUS<br/>с точным индикатором)" --> HardBlock["Проверка tabLatestNavUrl +<br/>экран warning.html +<br/>динамическое DNR-правило"]
        ActionStage -- "soft_warn<br/>(DANGEROUS по сумме эвристик)" --> SoftWarn["Проверка tabLatestNavUrl +<br/>предупреждение warning.html<br/>(без жёсткого DNR-блока)"]
        ActionStage -- "runtime_guard<br/>(SUSPICIOUS)" --> RuntimeGuard["Страница открывается свободно<br/>+ активация Runtime Guard в content.js"]
        ActionStage -- "allow<br/>(SAFE / UNKNOWN)" --> AllowEnd(["Свободный переход<br/>+ обновление бейджа вкладки"])
    end

    classDef safe fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef warn fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef danger fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    classDef info fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e

    class AllowPass,AllowEnd safe
    class SoftWarn,RuntimeGuard,ErrBadge warn
    class BlockNow,SsrfBlock,AbortDownload,HardBlock danger
    class Start,ApiGuard,NativeCall,SaveDB info
```

## Описание этапов

| № | Этап | Основные модули | Что происходит |
| :-: | :--- | :--- | :--- |
| **0** | **Перехват, приватность и защита API** | `chrome_extension/background.js`, `chrome_extension/bg/*`, `chrome_extension/content.js`, `backend/server/*`, `backend/app_service.py` | Превентивная блокировка известных угроз через DNR (0 мс), проверка `userAllowlistDomains` и `allowedOnceUrls`, захват живого DOM при ПКМ по странице, защита одноразовых ссылок (`skip_network_fetch`), кэш расширения (5 мин). Для HTTP API: защита от DNS Rebinding/CSRF/Brute-force и `SCAN_SEMAPHORE` (до 8 одновременных сканов). Оба транспорта делегируют команды в `ScannerService`. |
| **1** | **Безопасная загрузка** | `backend/fetcher.py`, `backend/scanner/engine.py` | Пропуск сети для не-HTTP схем, `/demo/*`, `rendered_html` и `skip_network_fetch`. Для остальных: DNS-резолв (`aiodns`) с SSRF-защитой на каждом редиректе (до 7 хопов), проверка валидности и возраста TLS-сертификата, обрыв прямой загрузки бинарников (`.exe`, `.dmg`, `.apk` и др.), пропуск тяжёлых медиа, извлечение HTML, `<script>`, `on*`-атрибутов, `javascript:`-ссылок и до 12 внешних JS. |
| **2** | **Репутация и фиды угроз** | `backend/reputation/*`, `backend/intel_feeds.py` | Уровень 0 (локально, 0 мс): OpenPhish, URLhaus, MetaMask `eth-phishing-detect` + фоновое обновление Tranco Top-100k. Уровень 2 (параллельно, таймаут 3 с, пропускается для доверенных и локальных хостов): возраст домена через RDAP, **URLScan.io**, **VirusTotal v3** (с `PersistentQuotaLimiter`) и **Google Safe Browsing v4**. |
| **3** | **Статический анализ** | `backend/unpacker.py`, `backend/analyzers/*`, `backend/brands.json` | Разбор URL (включая проверку `revoked_domains` закрытых финансовых организаций с ежедневной сверкой через `scripts/sync_brands.py`), пре-декодирование обфусцированных фрагментов (`atob`, hex/unicode, конкатенация), анализ DOM (пароли/seed, AiTM, BitB, ClickFix, эксфильтрация), JS (обфускация, pastejacking, drive-by, HTML smuggling) и Web3-дрейнеров. |
| **4** | **Динамическая песочница** | `backend/headless.py` | Явный (`enable_headless`) или автоматический (для пустых SPA `< 40` симв. или обфусцированного JS на недоверенном домене) запуск Playwright, сбор отрендеренного DOM, динамических скриптов и runtime-улик с повторным прогоном Unpacker + DOM + JS + Web3. |
| **5** | **Контекстный скоринг** | `backend/analyzers/scorer.py` | Комбинированные правила (Compound Multipliers), учёт свежего TLS (`<= 48 ч`), дедупликация findings, лимит суммы `low`-сигналов (`<= 25`), смягчение шума для зрелых доменов (`>= 365` дн. + валидный SSL), расчёт `risk_score` (`0–100`) и вердикта (`SAFE`, `UNKNOWN`, `SUSPICIOUS`, `DANGEROUS`, `CRITICAL`). |
| **6** | **Реакция расширения** | `chrome_extension/background.js`, `warning.html`, `content.js` | Проверка `tabLatestNavUrl` (защита от гонки вкладок) и применение `recommended_action`: `hard_block` (`warning.html` + DNR), `soft_warn` (`warning.html` без DNR), `runtime_guard` (мониторинг опасных действий в `content.js`) или `allow`. При отказе Native Host выставляется красный бейдж `!`. |
