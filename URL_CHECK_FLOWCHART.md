# Блок-схема работы проверки URL (URL Checker)

Этот файл использует синтаксис **Mermaid**, который автоматически отображается в виде интерактивной блок-схемы в **Obsidian**, GitHub, VS Code и других Markdown-редакторах.

## Общая схема пайплайна проверки URL

```mermaid
flowchart TD
    Start(["Пользователь открывает URL<br/>(Переход / ПКМ / Popup / Веб-панель)"]) --> PreDNR{"Превентивный блок DNR<br/>(база известных доменов угроз)?"}

    PreDNR -- "Да (0 мс, до TCP)" --> BlockNow["Мгновенная блокировка<br/>через declarativeNetRequest"]
    PreDNR -- "Нет" --> Allowlist{"Домен в Allowlist<br/>или Allowed Once?"}

    Allowlist -- "Да" --> AllowPass(["Разрешить переход"])
    Allowlist -- "Нет" --> OneTime{"Одноразовая / чувствительная ссылка<br/>(magic-link, сброс пароля)?"}

    OneTime -- "Да" --> SkipNet["skip_network_fetch = true<br/>(без HTTP GET, чтобы не погасить токен)"]
    OneTime -- "Нет" --> ExtCache{"Есть свежий отчёт<br/>в кэше расширения (TTL 5 мин)?"}
    SkipNet --> ExtCache

    ExtCache -- "Да" --> ActionStage
    ExtCache -- "Нет" --> BackendCall["Запрос в Backend<br/>(Native Messaging Host или локальный API)"]

    BackendCall --> ServerCache{"Нормализация URL<br/>и проверка кэша SQLite?"}
    ServerCache -- "Попадание (не force_rescan)" --> ActionStage
    ServerCache -- "Промах" --> FetchStage

    subgraph S1 ["Этап 1: Безопасная загрузка страницы (backend/fetcher.py)"]
        FetchStage["DNS-резолв (aiodns) + SSRF-защита<br/>(блок приватных IP, localhost, 169.254.169.254)"]
        FetchStage --> Redirects["Цепочка HTTP-редиректов (до 7 хопов)<br/>+ проверка валидности и возраста TLS/SSL"]
        Redirects --> MalwareCheck{"Прямая загрузка<br/>исполняемого файла?"}
        MalwareCheck -- "Да (.exe / .msi / .dmg / .apk...)" --> AbortDownload["Обрыв загрузки до скачивания тела<br/>+ флаг Direct Malware Download"]
        MalwareCheck -- "Нет" --> ExtractContent["Извлечение HTML, inline-скриптов<br/>и загрузка до 12 внешних JS-файлов"]
    end

    AbortDownload --> RepStage
    ExtractContent --> ExplicitHL{"Явно запрошен<br/>enable_headless?"}
    ExplicitHL -- "Да" --> RunHL1["Запуск Playwright-песочницы<br/>и слияние DOM / скриптов"]
    ExplicitHL -- "Нет" --> RepStage
    RunHL1 --> RepStage

    subgraph S2 ["Этап 2: Репутация и фиды угроз (backend/reputation.py)"]
        RepStage["Локальные фиды: OpenPhish, URLhaus, MetaMask Web3<br/>Онлайн: возраст домена (RDAP), Google Safe Browsing, VirusTotal v3"]
    end

    RepStage --> UrlAnalyze

    subgraph S3 ["Этап 3: Статический анализ контента (backend/analyzers/)"]
        UrlAnalyze["URL-анализатор (url_analyzer.py)<br/>доверенные домены, бренды, гомоглифы, TLD, редиректы"]
        UrlAnalyze --> Unpack["Пре-декодер / Unpacker (unpacker.py)<br/>распаковка atob, hex/unicode, скрытых пейлоадов"]
        Unpack --> DomAnalyze["DOM-анализатор (dom_analyzer.py)<br/>пароли/seed, AiTM, BitB, ClickFix, эксфильтрация"]
        Unpack --> JsAnalyze["JS-анализатор (js_analyzer.py)<br/>обфускация, eval, pastejacking, drive-by, HTML smuggling"]
        Unpack --> Web3Analyze["Web3-анализатор (web3_analyzer.py)<br/>window.ethereum, eth_sign, setApprovalForAll, Permit2"]
    end

    DomAnalyze --> AutoHLCheck
    JsAnalyze --> AutoHLCheck
    Web3Analyze --> AutoHLCheck

    subgraph S4 ["Этап 4: Авто-эскалация в Headless-песочницу (backend/headless.py)"]
        AutoHLCheck{"Пустой SPA-загрузчик (< 40 симв.)<br/>или обфускация JS<br/>на недоверенном домене?"}
        AutoHLCheck -- "Да" --> RunHL2["Playwright-рендеринг:<br/>итоговый DOM, динамические скрипты,<br/>runtime-улики (clipboard / exfil / Web3)"]
        RunHL2 --> RerunStatic["Повторный прогон:<br/>Unpacker + DOM + JS + Web3"]
    end

    AutoHLCheck -- "Нет" --> Scorer
    RerunStatic --> Scorer

    subgraph S5 ["Этап 5: Контекстный скоринг и вердикт (backend/analyzers/scorer.py)"]
        Scorer["Комбинированные правила (Compound Multipliers):<br/>пароль + подделка бренда (+40)<br/>редирект на молодой логин (+30)<br/>Web3 + обфускация (+25)"]
        Scorer --> DomainTrust["Смягчение шума для зрелых доменов<br/>(>= 365 дн. + валидный SSL без явных атак -> <= 15)"]
        DomainTrust --> Verdict["Итоговый Risk Score (0-100) и вердикт:<br/>CRITICAL (80-100) | DANGEROUS (50-79)<br/>SUSPICIOUS (20-49) | SAFE (0-19) | UNKNOWN"]
    end

    Verdict --> SaveDB["Сохранение отчёта в SQLite,<br/>обновление кэша и метрик"]
    SaveDB --> ActionStage

    subgraph S6 ["Этап 6: Реакция браузерного расширения (chrome_extension/background.js)"]
        ActionStage{"Рекомендуемое действие<br/>(recommended_action)"}
        ActionStage -- "hard_block<br/>(CRITICAL или DANGEROUS<br/>с точным индикатором)" --> HardBlock["Экран блокировки warning.html<br/>+ динамическое DNR-правило"]
        ActionStage -- "soft_warn<br/>(DANGEROUS по сумме эвристик)" --> SoftWarn["Предупреждение warning.html<br/>(без жёсткого DNR-блока)"]
        ActionStage -- "runtime_guard<br/>(SUSPICIOUS)" --> RuntimeGuard["Страница открывается свободно<br/>+ активация Runtime Guard в content.js"]
        ActionStage -- "allow<br/>(SAFE / UNKNOWN)" --> AllowEnd(["Свободный переход<br/>+ обновление бейджа вкладки"])
    end

    classDef safe fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef warn fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef danger fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    classDef info fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e

    class AllowPass,AllowEnd safe
    class SoftWarn,RuntimeGuard warn
    class BlockNow,AbortDownload,HardBlock danger
    class Start,BackendCall,SaveDB info
```

## Описание этапов

| № | Этап | Основные модули | Что происходит |
| :-: | :--- | :--- | :--- |
| **0** | **Перехват и быстрый фильтр** | `chrome_extension/background.js` | Превентивная блокировка известных угроз через DNR (0 мс), проверка `userAllowlistDomains` и `allowedOnceUrls`, защита одноразовых ссылок (`skip_network_fetch`), проверка кэша расширения (5 мин). |
| **1** | **Безопасная загрузка** | `backend/fetcher.py` | DNS-резолв с защитой от SSRF на каждом шаге редиректа (до 7 хопов), проверка TLS-сертификата и его возраста, обрыв прямой загрузки бинарников (`.exe`, `.dmg`, `.apk` и др.), сбор HTML и до 12 внешних скриптов. |
| **2** | **Репутация и фиды** | `backend/reputation.py`, `backend/intel_feeds.py` | Проверка по локальным фидам (OpenPhish, URLhaus, MetaMask Web3 Phishing) и онлайн-источникам (возраст домена через RDAP, Google Safe Browsing, VirusTotal v3). |
| **3** | **Статический анализ** | `backend/unpacker.py`, `backend/analyzers/*` | Разбор URL, пре-декодирование обфусцированных фрагментов, анализ DOM (формы паролей/seed, AiTM, BitB, ClickFix, эксфильтрация), JS (обфускация, pastejacking, HTML smuggling) и Web3-дрейнеров. |
| **4** | **Динамическая песочница** | `backend/headless.py` | Явный или автоматический (для пустых SPA и обфусцированного JS) запуск Playwright, сбор отрендеренного DOM, динамических скриптов и runtime-улик с повторным прогоном анализаторов. |
| **5** | **Контекстный скоринг** | `backend/analyzers/scorer.py` | Применение комбинированных правил (Compound Multipliers), смягчение шума для зрелых доменов (`>= 365` дн. + валидный SSL), расчёт итогового `risk_score` (`0–100`) и вердикта (`SAFE`, `UNKNOWN`, `SUSPICIOUS`, `DANGEROUS`, `CRITICAL`). |
| **6** | **Реакция расширения** | `chrome_extension/background.js`, `warning.html`, `content.js` | Применение `recommended_action`: `hard_block` (экран предупреждения + DNR-правило), `soft_warn` (предупреждение без DNR), `runtime_guard` (мониторинг опасных действий на странице) или `allow`. |
