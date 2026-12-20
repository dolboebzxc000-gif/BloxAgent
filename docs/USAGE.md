# BloxAgent — руководство пользователя

Коротко: это Luau-executor для Roblox. DLL грузится в процесс игры, поднимает именованный
пайп, а дашборд (`http://127.0.0.1:45101`) даёт редактор скриптов, консоль и диагностику.
CLI и MCP-сервер работают с тем же payload'ом.

## 1. Что нужно

- Windows 10/11 x64.
- Python 3.10+ (проверено на 3.12). Сторонние pip-пакеты не нужны.
- Visual Studio 2022 Build Tools (MSVC x64) и CMake 3.20+ — только для сборки C++.
- Запущенный `RobloxPlayerBeta.exe`, если нужен реальный инжект.
- Для тестов без игры есть `--mock`: дашборд поднимается, но `exec` ожидаемо отвечает
  `executor_not_ready`.

## 2. Сборка

```powershell
cd C:\путь\к\BloxAgent
.\build.ps1
```

На выходе:

```
build\bin\blox-inject.exe   инжектор + CLI
build\bin\bloxagent.dll     payload
build\bin\pipeprobe.exe     пингер пайпа
```

`build.ps1 -Clean` сносит `build` и собирает заново. Если MSVC не находится автоматически,
передай `-VcVars "C:\...\vcvars64.bat"`.

## 3. Запуск дашборда

Самый простой путь:

```powershell
.\start.ps1
```

`start.ps1` проверяет Python, при отсутствии `blox-inject.exe` или `bloxagent.dll` запускает
`build.ps1`, проверяет порт и стартует `gui\server.py`. Ctrl+C останавливает сервер с кодом 0;
ошибки самого скрипта (нет Python, занят порт, упала сборка) дают код 1, код сервера
пробрасывается как есть (например, 2 при гонке за порт).

Параметры:

| параметр | смысл |
| --- | --- |
| `-Port 46000` | порт, по умолчанию `45101`; `0` — любой свободный |
| `-Mock` | без инжекта и без сборки; удобно для проверки интерфейса |
| `-NoBrowser` | не открывать браузер |
| `-Build` | собрать бинари принудительно, даже если они уже есть (с `-Mock` сборка не запускается) |
| `-Verbose` | передать `--verbose` серверу (лог запросов в stderr) |

Без `start.ps1`:

```powershell
python gui\server.py --port 45101
python gui\server.py --port 45101 --mock --no-browser
```

Сервер слушает только `127.0.0.1`. Порт занят — процесс завершится с кодом 2 и напишет
`не удалось занять 127.0.0.1:<port>`.

### Переменные окружения

| переменная | смысл |
| --- | --- |
| `BLOX_SCRIPTS_DIR` | каталог скриптов; по умолчанию `<проект>\scripts` |
| `BLOXAGENT_PID` | PID по умолчанию для CLI/MCP, дашборд его не использует |
| `PYTHONIOENCODING=utf-8` | корректная кириллица в консоли Windows |

## 4. Подключение к игре

1. Запусти Roblox и зайди в место (не в меню загрузки).
2. Открой дашборд, выбери процесс в списке клиентов. `auto-detect` берёт первый
   `RobloxPlayerBeta.exe`; если процессов несколько, выбери нужный по PID.
3. Метод уже выбран — `map-inline`, основной для Roblox. Порядок в списке:
   - `map-inline` — manual map, точку входа вызывает сам инжектор на потоке цели;
     **дефолт**, в том числе если API не передал `method`;
   - `manual` — manual map через `CreateRemoteThread`, запасной путь для не-Roblox целей;
   - `map-hijack` — manual map через перехват потока; полезен там, где `CreateRemoteThread` палится;
   - `crt` / `apc` / `hijack` — загрузка через `LoadLibrary`, запасные и диагностические.
4. Нажми **Inject** и дождись статуса `ATTACHED`.

Если `map-inline` не нашёл ни одного пригодного потока и процесс не Roblox, инжектор сам
откатывается на `manual`. В ответе будет поле `note`:
`effective_method=manual (map-inline found no runnable thread)`. В панели **GAME** это видно
как `map-inline → manual` и строкой `note`; после Inject выскочит жёлтый тост. Для Roblox
такого фолбэка нет — там `map-inline` должен отработать сам.

Во время подключения список клиентов и выбор метода блокируются, чтобы нельзя было
переключить цель на лету. После `Detach` они снова доступны.

Если payload уже работает (например, дашборд перезапустили), повторный **Inject** не грузит
DLL второй раз, а подключается к живому пайпу: в ответе будет `reused: true`, в состоянии
`method: existing`. Если после `Detach` инжектить в тот же процесс, payload поднимается заново
новой копией DLL; старый агент к этому моменту уже остановлен.

Типичные ошибки:

| код | что значит | что делать |
| --- | --- | --- |
| `not_found` | процесса нет или пайп не поднялся | проверить PID, перезапустить игру |
| `busy` | пайп занят другим клиентом (другой дашборд, MCP, CLI) | закрыть второй клиент; один payload — один клиент |
| `access_denied` | пайп принадлежит другому пользователю | запускать от того же пользователя |
| `injector_not_found` | нет `build\bin\blox-inject.exe` | `.\build.ps1` |
| `timeout` | инжектор или payload не ответил | повторить; если повторяется — смотреть stderr инжектора |

## 5. Скрипты

Каталог задаётся `BLOX_SCRIPTS_DIR`, иначе `<проект>\scripts`. Допустимые расширения:
`.luau`, `.lua`, `.txt`; имя — до 120 символов, без `<>:"/\|?*` и без `..`.

В левой панели:

- **+** создаёт новый скрипт (имя запрашивается);
- клик по строке открывает файл;
- **Rename** переименовывает текущий;
- **Delete** удаляет текущий (с подтверждением);
- **×** в строке удаляет конкретный файл;
- **Save** или `Ctrl+S` сохраняет.

Правки автоматически кладутся в `localStorage` как черновик (`bloxagent.draft.<имя>`) и
восстанавливаются после перезагрузки страницы. Пока текст отличается от сохранённого, в
заголовке вкладки горит `●` и в статусе — `unsaved`; после Save индикатор гаснет. Если закрыть
вкладку с несохранёнными правками, браузер спросит подтверждение.

`Ctrl+Enter` выполняет текущий текст (не обязательно сохранённый). `Tab` в редакторе
добавляет отступ, `Ctrl+N` создаёт новый скрипт.

## 6. Выполнение и консоль

**Execute** отправляет весь текст редактора в `exec`. Ответ показывается в консоли:
`PRINT`, `WARN`, `ERROR`, `INFO`, `SYS`. Фильтры сверху скрывают уровни; счётчик
`N / M lines` считает видимые строки. Кнопка **clear** чистит и локальный, и серверный
кольцевой лог.

Автопрокрутка включается только если консоль была внизу. Если ты читаешь старые строки,
новые не дёргают вид; кнопка **↓** возвращает вниз.

Если executor не готов, панель **EXECUTOR** показывает:

- `STATE` — `ready` / `not ready`;
- `REASON` — машинную причину;
- `MISSING` — ненайденные функции;
- `OFFSETS` — какой offsets-файл прочитан;
- `SOURCE` — откуда взят `lua_State`: `rva` или `heap`;
- `CANDS` — сколько указателей проверила эвристика по куче (в `title` — МиБ и мс);
- `PASSES` — сколько проходов скана ушло (1–5; 5 — потолок, что-то обязательное не нашлось);
- `Diagnose` — перескан и таблицу `hits/addr` по паттернам.

Строка-подсказка всегда называет категорию — `offsets:`, `state:` или `функции:` — и что
именно не хватает. Та же готовность продублирована под редактором: `exec: ready · pid N`
или `exec: not ready · <reason>`.

`executor_not_ready` — не ошибка сети: payload ответил и отказался выполнять скрипт, потому
что не готов. Что делать:

- `offsets:` — положить `bloxagent.offsets.json` рядом с DLL или в
  `%LOCALAPPDATA%\BloxAgent\offsets.json` (приоритет у второго), затем **Diagnose**;
- `state:` — обновить `lua_state_rva` под версию клиента. `SOURCE=heap` и `CANDS=0` —
  эвристика не нашла ни одного подходящего указателя; большой `CANDS` — state есть, но
  `top`/`base`/`ci`/`global` не сходятся, то есть протухли `state_offsets`;
- `функции:` — паттерны из offsets не совпали: смотреть `MISSING` и `hits=0` в `Diagnose`,
  снимать новые сигнатуры (`docs/OFFSETS.md`).

Частые причины:

| reason | смысл |
| --- | --- |
| `game_module_not_found` | в процессе нет game-модуля; для notepad/мока это нормально |
| `offsets_not_found` | нет `bloxagent.offsets.json` |
| `patterns_not_found` | offsets от другой версии клиента |
| `lua_state_not_found` | ни `lua_state_rva`, ни эвристика по куче не дали валидного `lua_State` (смотри `lua_state_candidates`, `state_scan_ms`) |
| `lua_state_null` | игра ещё/уже без `lua_State`; зайди в мир и повтори Diagnose |
| `lua_state_cell_unreadable` | ячейка по `lua_state_rva` за `PAGE_NOACCESS` |
| `lua_state_unreadable` | `lua_State` есть, но `top`/`base`/`ci`/`global` не сходятся |

Если причина в offsets — правь offsets/паттерны, а не скрипт. Для `patterns_not_found`
смотри `MISSING` и `Diagnose`: `hits=0` значит, что паттерн не совпал с этой сборкой.

### `inject.log`

Manual-mapped payload не имеет консоли; пока не поднялся пайп, спросить его не о чем.
Стадии пишутся в `%LOCALAPPDATA%\BloxAgent\inject.log`: `run-enter`, `dllmain-thread-enter`,
`ex_init done`, `pipe-enter`, `pipe-ready`, `serve-loop`, `pipe-stopped`,
`run-exit`/`agent-thread-exit` с pid/tid/ms. Файл обрезается при 64 КиБ. Если Inject прошёл,
а пайп не отвечает (`not_found`/`timeout`), смотреть последнюю стадию: она показывает, где
умер поток агента.

## 7. MCP

MCP-сервер даёт те же операции агенту (Claude, Codex, Cursor и т.п.). Пример конфигурации:

```json
{
  "mcpServers": {
    "bloxagent": {
      "command": "python",
      "args": ["C:\\путь\\к\\BloxAgent\\agent\\run_mcp.py"],
      "env": { "PYTHONUTF8": "1" }
    }
  }
}
```

Инструменты: `blox_attach`, `blox_detach`, `blox_status`, `blox_state`, `blox_exec`,
`blox_exec_file`, `blox_console`, `blox_diagnose`, `blox_list_scripts`, `blox_read_script`,
`blox_write_script`, `blox_run_script`, `blox_players`. Файловые инструменты работают только
внутри `scripts\`.

Важно: payload обслуживает **одного** клиента. Если дашборд уже подключён, MCP получит
`busy`, и наоборот. Перед передачей управления нажми **Detach**. Закрытие вкладки браузера
пайп не освобождает: сервер продолжает держать клиента. Нужно остановить сервер (Ctrl+C —
`App.close()` закроет пайп) или нажать **Detach**.

## 8. CLI без дашборда

```powershell
cd agent
python run_cli.py inject --method map-inline
python run_cli.py status
python run_cli.py exec "print(#game:GetService('Players'):GetPlayers())"
python run_cli.py console --limit 30
python run_cli.py exec --file ..\scripts\hello.lua
```

`--method` можно не указывать: дефолт — `map-inline` (для не-Roblox процесса он сам
откатывается на `manual` и печатает `note`). CLI и дашборд делят один пайп, поэтому
одновременно они не подключатся.

## 9. Если что-то не работает

| симптом | проверка |
| --- | --- |
| страница не открывается | сервер жив? `Get-NetTCPConnection -LocalPort 45101`; порт занят — `-Port` |
| `NO SERVER` и баннер | сервер остановлен/упал; кнопка **Retry** после запуска |
| Inject отвечает `busy` | останови второй дашборд (Ctrl+C)/MCP/CLI или сделай Detach; пайп один |
| Inject отвечает `not_found` | проверь PID; `inject.log` покажет, дошёл ли payload до `pipe-ready` |
| `executor_not_ready` | смотри `REASON` и подсказку: `offsets:` / `state:` / `функции:`; это не ошибка сети |
| Inject прошёл, пайп молчит | `%LOCALAPPDATA%\BloxAgent\inject.log` — последняя стадия (`run-enter`…`pipe-ready`) |
| кириллица в консоли кракозябрами | `$env:PYTHONIOENCODING="utf-8"; chcp 65001` |
| скрипты не там | `BLOX_SCRIPTS_DIR`; путь виден в статусбаре |
| после обновления Roblox всё сломалось | offsets протухли; `docs/OFFSETS.md`, `docs/EXECUTOR.md` |

Логи сервера идут в stderr. Запускай `python gui\server.py --verbose`, если нужен список
запросов. Тесты дашборда:

```powershell
python -m unittest integration.test_gui_server -v
python -m unittest integration.test_gui_server.MockApiTest -v
```

Живой тест использует только `notepad.exe` и не трогает Roblox.

## 10. Ограничения

- Только Windows x64.
- Сервер слушает loopback; наружу не выставляй.
- Нет авторизации: любой процесс твоего пользователя может дернуть API. Это локальный
  инструмент, а не сервис.
- Один клиент на payload.
- `exec` не убивает зависший Luau-поток; следующий вызов может получить `busy`.
- Реальных offsets под актуальную версию Roblox в репозитории нет — это ответственность
  владельца сборки.
