# GUI и HTTP API дашборда

Документ описывает внутренности `gui/`: как устроен сервер, какой контракт у `/api/*`,
как фронтенд переживает обрывы и почему он не мигает при обновлении. Пользовательская
инструкция — `docs/USAGE.md`.

## 1. Состав

| файл | роль |
| --- | --- |
| `gui/server.py` | stdlib `ThreadingHTTPServer`, маршруты, статика, `App` |
| `gui/blox.py` | пайп через ctypes, инжектор, скрипты, ошибки |
| `gui/static/index.html` | разметка дашборда |
| `gui/static/app.js` | состояние, запросы, рендер, хоткеи |
| `gui/static/style.css` | тёмная тема и адаптив |
| `integration/test_gui_server.py` | автотесты API, mock и живого notepad |

Сторонних зависимостей нет. JS собирать не нужно: браузер грузит `app.js` как есть.

## 2. Сервер

### Потоки и состояние

`ThreadingHTTPServer` обрабатывает каждый запрос в отдельном потоке. Общее состояние —
глобальный `App`:

- `client` — один `PipeClient` или `MockClient`;
- `pid`, `method`, `method_note` — текущая цель и пометка инжектора (например,
  сработавший фолбэк `map-inline → manual`);
- `last_error` — последняя ошибка (для `/api/state`);
- `log` — до 500 служебных строк (сейчас наружу не отдаётся);
- `lock` — `RLock` на все переходы состояния.

Инвариант: одновременно живо не больше одного клиента. `attach` при живом клиенте сразу
возвращает `busy`, а не пытается инжектить второй раз. `detach` идемпотентен.

`status()` копирует ссылки под локом и отпускает его до сетевого вызова `client.state()`.
Если payload не ответил транспортной ошибкой, `_drop_client()` закрывает клиент, чистит
`pid`/`method` и пишет `last_error`; HTTP всё равно отвечает 200 с `attached: false` и
`agent_error`. Дашборд не падает от смерти игры.

### Порт и запуск

```text
python gui/server.py [--port N] [--mock] [--no-browser] [--verbose]
```

- `--port 0` — выбрать свободный, фактический порт печатается в stdout;
- `--mock` — без DLL, `MockClient` с тремя строками лога; `exec` возвращает
  `executor_not_ready`, как реальный payload без offsets;
- `--no-browser` — не открывать браузер;
- `--verbose` — `[http]`-лог в stderr.

`DashboardServer.allow_reuse_address = False`: на Windows `SO_REUSEADDR` позволяет занять уже
слушающий порт, из-за чего второй сервер молча перехватывал бы трафик. С выключенным
reuse занятый порт даёт ошибку и код возврата 2.

Ctrl+C ловится вокруг `serve_forever()`, сервер пишет `остановлен` и возвращает 0. В новой
process group Windows по умолчанию глушит Ctrl+C, поэтому `main()` вызывает
`SetConsoleCtrlHandler(NULL, FALSE)`.

### Безопасность

- Слушается только `127.0.0.1`.
- Статика: `unquote(path)`, `abspath`, проверка `commonpath([full, STATIC]) == STATIC`.
  `..`, `%2e%2e`, NUL и отсутствующие файлы дают 404.
- CSP: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
  img-src 'self' data:`. Inline-JS нет.
- `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.
- Скрипты: только `.luau/.lua/.txt`, имя не длиннее 120 символов, запрещены
  `<>:"/\|?*`, `..`, абсолютные пути и выход за `SCRIPTS`. Запись атомарная:
  временный файл + `os.replace`.
- Авторизации нет. Это локальный инструмент; любой процесс пользователя может дернуть API.

## 3. HTTP API

Все ответы — JSON UTF-8. Ошибка:

```json
{"ok": false, "error": "not_found: процесса 123 нет", "stage": "attach"}
```

`stage` может отсутствовать. `error` — всегда `"<code>: <text>"`. HTTP-коды:

| код | когда |
| --- | --- |
| 200 | успех, в т.ч. `/api/state` с `attached: false` после потери агента |
| 400 | `BloxError`: bad_request, not_found, busy, timeout, executor_not_ready и т.д. |
| 404 | неизвестный `/api/*` или файл статики |
| 405 | известный путь, но метод не тот; заголовок `Allow` |
| 500 | непойманное исключение (баг), тело `internal: ...` |

`PUT`, `PATCH`, `HEAD` и `DELETE` (кроме `/api/scripts/<name>`) для известных путей
отдают 405. `POST` с телом не-объектом, битым JSON или `Content-Length > 16 МиБ` — 400.

### GET

| путь | ответ |
| --- | --- |
| `/api/state` | полное состояние, см. ниже |
| `/api/processes` | `{"ok":true,"processes":[{"pid","name","attached"?}]}` |
| `/api/version` | `{"ok":true,"name","version","protocol"}` |
| `/api/console?limit=N` | `{"ok":true,"lines":[{"t","level","text"}]}`; `1..512`, по умолчанию 200 |
| `/api/diagnose` | `{"ok":true,"executor":{...}}` — перескан |
| `/api/ping` | `{"ok":true,"pong":true,"pid",...}` — пинг payload'а |
| `/api/scripts` | `{"ok":true,"scripts":["a.lua",...]}` |
| `/api/scripts/<name>` | `{"ok":true,"name","source"}` |
| `/`, `/app.js`, `/style.css` | статика, MIME + CSP |

### POST

| путь | тело | ответ |
| --- | --- | --- |
| `/api/attach` | `{"pid"?: int, "method"?: "map-inline"\|"map-hijack"\|"manual"\|"crt"\|"apc"\|"hijack"}` | ответ инжектора + `reused`/`pipe`/`note`; mock: `{"ok":true,"pid","method","mock":true}` |
| `/api/detach` | `{}` | `{"ok":true,"pid","method"}` + `warning`, если shutdown не ответил |
| `/api/exec` | `{"script": str, "timeout_ms"?: 1..120000}` | ответ payload'а `{ok, output, ...}` |
| `/api/clear` | `{}` | `{"ok":true}` |
| `/api/open-scripts` | `{}` | `{"ok":true,"path","opened"}`; в mock `opened:false` |
| `/api/scripts` | `{"name","source"?}` | `{"ok":true,"name","path"}` |
| `/api/scripts/<name>` | `{"source": str}` | `{"ok":true,"name","path"}` |
| `/api/scripts/<name>/rename` | `{"to": str}` | `{"ok":true,"name","path"}` |

### Методы инжекта и фолбэк

Дефолт — `map-inline`: если поля `method` в теле нет, `do_POST` подставляет именно его,
`App.attach()` и `blox.attach()` тоже по умолчанию используют `map-inline`. UI отправляет
выбранное значение из `#methodSelect`, где `map-inline` стоит первым и выбран по умолчанию.

Порядок в селекте: `map-inline`, `manual`, `map-hijack`, `crt`, `apc`, `hijack`.

- `map-inline` — manual map, точку входа payload'а вызывает сам инжектор на потоке цели;
  основной метод для Roblox.
- `map-hijack` — manual map через перехват потока.
- `manual` — manual map через `CreateRemoteThread`; для не-Roblox целей это запасной путь.
- `crt`/`apc`/`hijack` — загрузка через `LoadLibrary`, диагностические.

Если `map-inline` не нашёл ни одного пригодного потока (`stage: thread`) и процесс не Roblox,
инжектор откатывается на `manual` и добавляет в JSON поле `note`:

```json
"note": "effective_method=manual (map-inline found no runnable thread)"
```

`method` в ответе остаётся запрошенным (`map-inline`); реальный метод виден только в `note`.
Сервер кладёт note в `App.method_note` и отдаёт в `/api/state` как `method_note`; дашборд
показывает `map-inline → manual`, текст note — в панели GAME и тостом после Inject.
Для Roblox фолбэка нет: `map-inline` обязан отработать сам.

### `inject.log`

Manual-mapped payload не имеет консоли, а кольцевой лог недоступен, пока не поднялся пайп.
Поэтому стадии пишутся в `%LOCALAPPDATA%\BloxAgent\inject.log`: `run-enter`,
`dllmain-thread-enter`, `ex_init done`, `pipe-enter`, `pipe-ready`, `serve-loop`,
`pipe-stopped`, `run-exit`/`agent-thread-exit` с pid/tid/ms. Файл обрезается при 64 КиБ.
Если Inject вернул `not_found`/`timeout`, а пайп не поднялся — смотреть этот файл: последняя
стадия показывает, где умер поток агента.

### DELETE

| путь | ответ |
| --- | --- |
| `/api/scripts/<name>` | `{"ok":true,"name"}` |

### `/api/state`

```json
{
  "ok": true,
  "attached": true,
  "pid": 1234,
  "method": "map-inline",
  "method_note": null,
  "injector": true,
  "dll": true,
  "injector_path": "...\\blox-inject.exe",
  "dll_path": "...\\bloxagent.dll",
  "scripts_dir": "...\\scripts",
  "processes": [{"pid": 1234, "name": "RobloxPlayerBeta.exe", "attached": true}],
  "scripts": ["hello.lua"],
  "mock": false,
  "server_version": "1.0.0",
  "protocol_version": "1.0.0",
  "server_uptime_ms": 12345,
  "last_error": null,
  "executor": {
    "ready": false,
    "reason": "lua_state_not_found",
    "missing": [],
    "resolved": {},
    "offsets_file": "...\\bloxagent.offsets.json",
    "config_loaded": true,
    "patterns": 9,
    "scan_passes": 5,
    "state_offsets": {"global": "0x68", "ci": "0x58", "base": "0x78", "top": "0x80",
                      "stack_last": null, "mainthread": null},
    "lua_state_source": "heap",
    "lua_state_candidates": 4102,
    "state_scan_ms": 187,
    "state_scan_mb": 44,
    "lua_state": null,
    "stack": null,
    "diagnose": [{"name": "luau_load", "hits": 0, "addr": null, "pattern": "..."}]
  },
  "game": {"name": "RobloxPlayerBeta.dll", "base": "0x...", "size": 123},
  "agent": {"version": "1.0.0", "uptime_ms": 10000, "pid": 1234, "modules": 42},
  "agent_error": null
}
```

`executor` — снимок payload'а, а не догадка дашборда. `ready: false` всегда идёт с
`reason`, и клиент обязан показать именно его, а не зелёный статус. Поля диагностики:

| поле | смысл |
| --- | --- |
| `missing` | имена обязательных функций, которых не нашлось |
| `scan_passes` | сколько проходов скана реально ушло (1–5); 5 = потолок, что-то обязательное не нашлось |
| `state_offsets` | с какими смещениями `lua_State`/`global_State` считает payload |
| `lua_state_source` | `rva` или `heap` — откуда взят `lua_State`; пусто, если не взят |
| `lua_state_candidates` | сколько указателей проверила эвристика в последнем проходе |
| `state_scan_ms` / `state_scan_mb` | сколько занял проход и сколько памяти прочитано |
| `lua_state` / `stack` | адрес state и границы стека, если они есть |
| `diagnose[]` | по каждому паттерну: `name`, `hits`, `addr`, `pattern` |

Старые payload'ы могли называть источник и число кандидатов `state_source` и
`state_candidates`; `renderExecutor()` читает оба варианта, поэтому панель не пустеет.

Когда не подключено, `executor`/`game`/`agent` отсутствуют. Когда клиент умер,
`attached: false`, `pid: null`, `agent_error` — текст ошибки, `executor.reason = "agent_lost"`.

## 4. Фронтенд

### Слои

`app.js` — один IIFE, без фреймворка:

- `App` — снимок состояния (online, attached, pid, method, methodNote, processes, scripts,
  executor, game, agent, filters);
- `Busy` — `refresh`, `attach`, `detach`, `run`, `diag`, `save`;
- модульные `current`, `savedSource`, `editorDirty`, `draftTimer`, `lastLostError`;
- `api()` — `fetch` + таймаут + повторы + `AbortController`;
- рендер: `renderState`, `renderClients`, `renderScripts`, `renderExecutor`, `renderDiag`,
  `syncConsole`, `updateButtons`, `updateStatusbar`;
- `execGap(ex)` — категория нехватки (`offsets`/`state`/`функции`) и короткий текст;
- `updateExecHint()` — та же готовность в `#execHint` под редактором.
- `toast()` — очередь уведомлений с дедупликацией.

`init()` вешает обработчики, восстанавливает `selectedPid`/`method`/`lastScript` из
`localStorage`, вызывает `refresh()` и запускает периодический опрос.

### Сеть, офлайн и повторы

`api(path, opts)`:

1. ставит `AbortController` с таймаутом (15 с по умолчанию; attach — 90 с, exec — 35 с,
   diagnose — 40 с, скрипты — 10–20 с);
2. для GET делает одну дополнительную попытку через 250 мс; POST не повторяется
   автоматически. HTTP 5xx повторяется, если попытка осталась;
3. при сетевой ошибке или abort после попыток вызывает `markOnline(false)` и возвращает
   `{ok:false, network:true}`;
4. при HTTP-ответе с JSON вызывает `markOnline(true)` (ошибку разбирает вызывающий код).

`markOnline(false)` один раз ставит статус `NO SERVER`, показывает баннер
`сервер недоступен`, пишет `offline` в статусбар, отключает кнопки и запускает
`scheduleRefresh()` с экспоненциальной задержкой (1, 2, 4, 8, 10 с — дальше потолок 10 с).
`Retry` дергает `refresh()` немедленно. Успешный запрос возвращает статус
`attached`/`offline` и скрывает баннер; если до этого связи не было — тост
`связь с сервером восстановлена`.

`/api/state` опрашивается каждые 3 с (8 с при скрытой вкладке). При ошибке интервал
растёт, при успехе сбрасывается. Опрос не идёт, пока открыт `Busy.refresh`.

### Клиенты и attach

`renderClients()` пересобирает только изменившиеся строки по ключу `pid`: существующий DOM
не заменяется, поэтому список не мигает и не теряет hover. Строка показывает имя, PID,
подсветку `live`/`active` и кнопку `×` (detach) у текущего клиента. Клик выбирает PID
и синхронизирует `#clientSelect`.

`#clientSelect` и `#methodSelect` заблокированы, пока идёт `attach`/`detach`, и пока
клиент подключён; `#btnInject` тоже `disabled`, `#btnDetach` активен. Это защищает от
смены цели на лету. `updateButtons()` — единственное место, где меняются `disabled`.

`attach()` отправляет `{pid: App.selectedPid, method}`; `map-inline` — первая опция и дефолт.
Если PID не выбран, сервер сам берёт первый Roblox-процесс. Ответ с `note` (сработал фолбэк
`map-inline → manual`) показывается отдельным жёлтым тостом, а сам note приходит в состоянии
как `method_note`. `detach()` идемпотентен; если сервер вернул `warning`, показывается тост,
но состояние всё равно сбрасывается.

### Скрипты, черновики, dirty

Список скриптов тоже реконсилируется по имени. Текущий скрипт подсвечивается, у строки есть
`×` для удаления. `loadScript(name)` сначала читает файл, затем `setEditor()`.

`setEditor(name, saved, display)`:

- `current = name`, `savedSource = saved`, в редактор пишется `display` (по умолчанию `saved`);
- `LAST_SCRIPT` в `localStorage`;
- `refreshDirty()`: `dirty = editor.value !== savedSource`; включает `●` в заголовке вкладки и
  `unsaved` в табе.

На каждый `input` ставится таймер 350 мс: текст пишется в `bloxagent.draft.<имя>`.
`beforeunload` сохраняет черновик и, если есть изменения, просит подтверждение. При открытии
скрипта черновик подставляется, а `savedSource` остаётся исходным — поэтому `dirty` честно
показывает расхождение с файлом. Save очищает черновик и делает `savedSource = source`.
Rename удаляет старый и чужой черновик нового имени, затем сохраняет текущий текст под новым
именем; Delete удаляет черновик.

`Ctrl+S` сохраняет, `Ctrl+Enter` выполняет, `Ctrl+N` создаёт скрипт; в редакторе `Tab`
добавляет отступ (с учётом выделения). Комбинации висят на `document`, поэтому работают
и из редактора, и когда фокус на панели управления.

### Консоль

Серверный кольцевой лог и локальные строки (ошибки клиента) хранятся раздельно. `syncConsole()`
берёт `/api/console?limit=300`:

- если новый массив начинается со старого — дописывает только хвост;
- иначе перестраивает DOM (например, после `clear`);
- `rebuildConsole()` создаёт строки `div.entry.<level>` с временем и текстом.

Уровни: `print`, `warn`, `error`, `info`, `sys` (локальные). Фильтры — кнопки с
`data-level`; скрытые строки получают `hidden`, счётчик считает видимые.

Автопрокрутка: `atBottom()` проверяет `scrollHeight - scrollTop - clientHeight < 36`.
Перед добавлением строк запоминается `wasPinned`; прокрутка вниз выполняется только если
пользователь уже был внизу. Если он читает старые строки, появляется кнопка `↓`, а полная
пересборка DOM сохраняет `scrollTop`. `clear` чистит локальные строки, DOM (и серверный лог,
если клиент подключён), сбрасывает pinned и прячет `↓`.

### Executor и диагностика

`renderExecutor()` показывает `ready`/`not ready`, `reason`, `missing`, `offsets_file`,
`lua_state_source`, `lua_state_candidates`, `scan_passes`; `state_offsets` уходят в `title`
строки `source`, `state_scan_ms`/`state_scan_mb` — в `title` строки `cands`. Бейдж честный:
`READY` только при `ready: true`; при подключении без `executor` — `NO DATA`, а не зелёный
статус. Человеческий текст берётся из `REASON_TEXT`.

`execGap(ex)` раскладывает `reason` по категориям:

- `offsets` — `offsets_not_found`, `game_module_not_found`;
- `state` — любой `lua_state_*` (`not_found`, `null`, `cell_unreadable`, `unreadable`),
  в скобках `source` и число кандидатов;
- `функции` — `patterns_not_found`/`not_scanned` и список `missing`.

Этот же текст идёт в `#execExplain`, в тост `Diagnose` и в `#execHint` под редактором;
`updateExecHint()` держит `exec: not ready · <reason>`, пока payload не отдаст `ready: true`.
`Diagnose` дергает `/api/diagnose` и рисует по каждому паттерну `hits` и адрес. `run()`
дополнительно показывает длительность и код ошибки в `#execHint`; после неуспеха подтягивает
консоль, чтобы не потерять вывод до ошибки.

`MOCK` в статусбаре показывается только при `--mock`/`-Mock` (`state.mock: true`); реальный
режим его не показывает.

### Тосты

`toast(text, kind)`: виды `ok`, `warn`, `err`, `info`; автоскрытие через 4.6 с; одинаковая
пара `text+kind` в течение 2.5 с не дублируется. Контейнер `#toasts` — `aria-live="polite"`.

## 5. Тесты

`integration/test_gui_server.py` (stdlib `unittest`):

- `MockApiTest` — запускает `server.py --mock --no-browser` на свободном порту и проверяет
  схему `/api/state`, статику/MIME, traversal, 404/405, битые тела, полный attach/exec/detach,
  `busy` при повторном attach, CRUD/rename/delete скриптов, запрещённые имена, контракт
  разметки/JS/CSS.
- `AttachDefaultMethodTest` — `blox.attach()` по умолчанию уходит в `map-inline`;
  `manual` передаётся только явно.
- `ServerLifecycleTest` — занятый порт (код 2) и Ctrl+C (код 0).
- `RealInjectTest` — если есть `build/bin/*`, запускает настоящий `notepad.exe`, инжектит,
  проверяет `/api/state`, `busy` второго клиента, `executor_not_ready`, detach, повторный
  attach и потерю клиента после убийства процесса. Roblox не используется.
- `StartScriptTest` — `start.ps1 -Mock -NoBrowser -Port N` поднимает дашборд, занятый
  порт даёт код 1, Ctrl+C — код 0.

`BLOX_SCRIPTS_DIR` указывает на временный каталог в `%TEMP%`, поэтому тесты не трогают
репозиторные `scripts/`.

Запуск:

```powershell
python -m unittest integration.test_gui_server -v
```

Живой тест можно пропустить, если бинарей нет: он сам делает `skipTest`.

## 6. Решения и ограничения

- Один `App` на процесс: второй дашборд на другом порту — это второй клиент и `busy`.
- `/api/state` может быть медленным: `diagnose` и `state` payload'а синхронные. Фронтенд
  ограничивает параллелизм `Busy.refresh`, но не отменяет уже начатый запрос.
- `PipeClient` сериализует запросы; `timeout` закрывает соединение, потому что после
  таймаута кадры могут разъехаться. Следующий вызов получит `not_found`/`busy` и
  `/api/state` сбросит мёртвый клиент.
- `exec` не убивает Luau-поток; `busy` на следующем вызове — ожидаемое поведение.
- Авторизации и CSRF-токенов нет: сервер слушает loopback и не предназначен для сети.
- `HEAD` для известных `/api/*` отдаёт 405; статику `HEAD` не обслуживает (404).
- В mock `open-scripts` не вызывает Explorer, чтобы тесты не открывали окна.
