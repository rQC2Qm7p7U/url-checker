# 🛡️ URL Checker (v3.7 Hardened)

Комплексное локальное приложение для проактивной проверки ссылок и контента веб-страниц на **фишинг, обфусцированные клиентские эксплойты, скрытые `iframe` (включая CSS-классы), атаки ClickFix (Pastejacking), Quishing (QR-фишинг), Browser-in-the-Browser (BitB), прямую выдачу вредоносных бинарников и Web3-криптодрейнеры**.

Ядро работает **без обязательных внешних зависимостей** на стандартной библиотеке Python 3.11+ (`Zero-Dependency Core`) и автоматически ускоряется при установке опциональных модулей **`aiodns`** (неблокирующий c-ares DNS) и **`Playwright`** (2-й этап динамического анализа в изолированном Chromium).

---

## Ключевые возможности безопасности (v3.7 Hardened)

1. **Неблокирующий асинхронный DNS (`aiodns` + изолированный fallback — [backend/fetcher.py](file:///Users/nata/Desktop/Леонид%20Временная/URL%20Checker/backend/fetcher.py))**:
   - При наличии `aiodns` (библиотека `c-ares`) DNS-разрешение выполняется полностью асинхронно без блокировки потоков ОС с жёстким таймаутом `2.5с` и одновременной проверкой **всех** `A` (IPv4) и `AAAA` (IPv6) записей против SSRF и dual-stack обходов;
   - При отсутствии `aiodns` используется изолированный `_DNS_EXECUTOR` с `asyncio.wait_for(..., timeout=2.5)`, не блокирующий основной пул обработки HTTP/SQLite;
   - Строго один DNS-резолв на каждый HTTP-хоп (IP-pinning), блокировка `localhost`/`*.localhost` (RFC 6761), `0x7f.1`, `2130706433`, IPv4-mapped IPv6, CGNAT (`100.64.0.0/10`) и HTTP 302 редиректов во внутренние сети.
2. **2-й этап: Production-grade Headless-песочница Playwright ([backend/headless.py](file:///Users/nata/Desktop/Леонид%20Временная/URL%20Checker/backend/headless.py), [backend/main.py](file:///Users/nata/Desktop/Леонид%20Временная/URL%20Checker/backend/main.py))**:
   - **Пул Chromium с изоляцией `BrowserContext`**: один процесс Chromium переиспользуется между сканами (ускорение в 4–6 раз) с созданием чистого эфемерного `BrowserContext` на каждый скан и автоперезапуском процесса каждые 25 сканов / 120с простоя;
   - **Жёсткий lockdown браузера**: OS-песочница Chromium включена по умолчанию (`--no-sandbox` только по явному opt-in `URL_CHECKER_HEADLESS_NO_SANDBOX=1` для Docker), `service_workers="block"`, `accept_downloads=False`, `permissions=[]`, авто-закрытие `alert/confirm/prompt`, опциональный egress-прокси (`URL_CHECKER_HEADLESS_PROXY`);
   - **Двойная защита от SSRF в браузере**: перехват всех подзапросов в `context.route("**/*", ...)` через `async_validate_and_resolve_url` + проверка фактического IP соединения `response.server_addr()` (защита от DNS Rebinding);
   - **Runtime Behavioral Traps (перехват даже при AES/XOR/WASM-обфускации)**:
     - EIP-1193 Web3 Wallet Honeypot (`window.ethereum`) ловит вызовы `eth_sign`, `eth_signTypedData_v4`, `setApprovalForAll`, `eth_sendTransaction` (`HEADLESS_WEB3_DRAINER_CALL`);
     - Перехват `navigator.clipboard.writeText` и `document.execCommand('copy')` (`HEADLESS_CLIPBOARD_HIJACK`);
     - Детекция runtime-запросов в Telegram Bot API / Discord Webhooks (`HEADLESS_RUNTIME_EXFIL`) и кросс-доменных `POST` со страниц с полями пароля / `-webkit-text-security` (`HEADLESS_FOREIGN_POST_EXFIL`);
   - При авто-эскалации (пустой SPA-загрузчик или обфусцированный JS) после рендеринга повторно запускается **весь** конвейер анализаторов (`Unpacker + DOM + JS + Web3`).
3. **Многоуровневая защита локального API и расширения MV3**:
   - Авторизация веб-панели через `HttpOnly; SameSite=Strict` cookie + обязательный `X-Scanner-Client` + блокировка `Sec-Fetch-Site: same-site` (изоляция от других локальных портов) + `Cache-Control: no-store` на всех API-ответах;
   - Изоляция страниц `/demo/*` через `Content-Security-Policy: sandbox` (opaque origin, нулевой доступ к скриптам и cookie панели);
   - `BoundedThreadPoolHTTPServer` (32 потока), Slowloris-таймаут сокета (10с), атомарная запись токена (`0o600`), ротация токена и защита от перебора (`429`);
   - Chrome Extension MV3: без `web_accessible_resources` (нулевая поверхность фингерпринтинга), `optional_host_permissions`, `alarms` для периодической синхронизации DNR, проверка `sender.id`, очистка `input`/`textarea`/`[contenteditable]` и лимит DOM-слепка `1.5 МБ`, без подстановки токена в DOM-поле popup.
4. **Автоматическая сверка финансовых реестров (`backend/brand_registry_sync.py`, `scripts/sync_brands.py`, `.github/workflows/sync-brands.yml`)**:
   - Ежедневная сверка `backend/brands.json` с официальными открытыми реестрами **FDIC BankFind Suite API** (США) и **GLEIF LEI API** (глобально, CC0), плюс отбор кандидатов из **MISP `bank-website`**;
   - Асимметричная политика безопасности: при отзыве лицензии / закрытии банка домен автоматически снимается из `exact_trusted_hosts` и помечается в `revoked_domains` (`URL_REVOKED_FINANCIAL_INSTITUTION`), но сам бренд остаётся под защитой от фишинга; новые домены никогда не добавляются в доверенные вслепую (только через PR-отчёт).

---

## 🚀 Быстрый запуск

### Режим 1: Автоматический через Chrome Native Messaging *(рекомендуется — без ручного запуска сервера и токенов)*

1. Установите расширение в Chrome: откройте `chrome://extensions/` → включите **Режим разработчика** → **Загрузить распакованное** → выберите папку `chrome_extension/`.
2. Один раз зарегистрируйте Native Messaging Host (он сам найдёт ID расширения в Chrome):
   ```bash
   python3 install_native_host.py
   ```
   *(Либо передайте 32-символьный ID расширения явно: `python3 install_native_host.py <ID_РАСШИРЕНИЯ>`.)*
3. Нажмите кнопку обновления (🔄) на карточке расширения в `chrome://extensions/`.

Готово! Сервер запускать вручную больше **не нужно** — Chrome сам запускает локальный движок ([backend/native_host.py](file:///Users/nata/Desktop/Леонид%20Временная/URL%20Checker/backend/native_host.py)) по запросу, а аналитическая панель открывается прямо внутри расширения (кнопка **«↗ Панель»**). Удалить регистрацию можно командой `python3 install_native_host.py --uninstall`.

### Режим 2: Локальный HTTP-сервер *(опционально, для CLI / внешней веб-панели)*

```bash
python3 run.py --bg     # запуск в фоне + автокопирование токена на macOS
python3 run.py --stop   # остановка фонового сервера
```

### 2. Снятие архитектурных ограничений (`aiodns` + `Playwright`) — рекомендуется

```bash
pip install -r requirements.txt
playwright install chromium
```

После установки `python3 run.py` автоматически активирует:
- `aiodns (c-ares non-blocking)` для всех DNS-запросов и SSRF-проверок;
- `Playwright Chromium Pool` для явного режима **«Headless-браузер (2-й этап)»** и автоматической эскалации на пустых SPA / обфусцированных страницах.

Статус активных ускорителей также доступен в `GET /api/v1/health` (`capabilities.aiodns`, `capabilities.playwright`).

Опциональные переменные окружения для усиленной изоляции 2-го этапа:
- `URL_CHECKER_HEADLESS_PROXY=http://127.0.0.1:8118` — направить трафик Headless Chromium через отдельный фильтрующий egress-прокси;
- `URL_CHECKER_HEADLESS_NO_SANDBOX=1` — включать **только** внутри изолированного Docker-контейнера без user namespaces.

### 3. Запуск автотестов и сверки финансовых реестров

```bash
# Полная верификация: Python unittest (-W error::ResourceWarning) + JS syntax + Node MV3 tests
python3 -B scripts/verify.py

# Проверка актуальности банков в backend/brands.json (безопасный dry-run)
python3 -B scripts/sync_brands.py
```
