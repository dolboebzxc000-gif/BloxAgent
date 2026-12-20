# BloxAgent

Внутренний Luau-executor для Roblox: DLL маппится в процесс игры, поднимает именованный пайп,
через него Python-клиент гоняет `exec/console/state`. Сверху — CLI, MCP-сервер (для Claude, Codex,
Cursor и любого другого MCP-клиента) и веб-морда.

Версия `1.0.0`, протокол `1.0.0`. Контракт пайпа — [docs/PROTOCOL.md](docs/PROTOCOL.md), он
не обсуждается: клиент, payload и инжектор живут по нему.

Основной путь для живого Roblox — `--method map-inline`: manual map без `LoadLibrary`, вызов
экспорта `BloxAgentRun` на перехваченном потоке игры и пайп-сервер прямо на нём. Честный статус
живого клиента: пайп поднимается, `ping`/`state`/`console`/`shutdown` отвечают, клиент живой;
исполнитель ждёт `offsets.json`. Подробности и замеры — [docs/INJECTION.md](docs/INJECTION.md).

## Что внутри

| путь | что это |
| --- | --- |
| `injector/` | C++ инжектор `blox-inject.exe`: `manual`, `crt`, `apc`, `hijack`, `map-hijack`, `map-inline`, `diag-*` |
| `payload/` | `bloxagent.dll`: пайп-сервер, исполнитель Luau, кольцевой лог, резолв паттернов |
| `agent/bloxagent/` | Python SDK: протокол, клиент, инжектор, сниппеты, CLI, MCP-сервер, самодиагностика |
| `agent/tests/` | unittest: протокол, клиент против TCP-мока, MCP через живой процесс |
| `agent/run_cli.py`, `agent/run_mcp.py` | запуск без установки пакета (добавляют `agent/` в `sys.path`) |
| `scripts/` | Luau-скрипты для `blox_list_scripts` / `blox_run_script` (и для CLI через `--file`) |
| `gui/` | веб-морда на stdlib: `python gui/server.py`, http://127.0.0.1:45101 |
| `tools/pipeprobe.cpp` | отдельная утилита: пинг пайпа без Python |
| `integration/e2e_test.py` | сквозной тест против собранных бинарей |
| `integration/inject_methods_test.py` | матрица методов инжекта на `notepad.exe` |
| `integration/sig_guard_test.py` | подпись payload'а и само-подпись exe: отказы + переподпись |
| `integration/live_injection_test.py` | живой тест `map-inline` на Roblox, коды 0/1/2 |
| `docs/` | протокол, архитектура, executor, инжект, Hyperion, тесты, руководство для ИИ |

## Как это работает

1. `blox-inject.exe attach --process RobloxPlayerBeta.exe --method map-inline` открывает процесс,
   маппит `bloxagent.dll` вручную (секции, релокации, импорты, стирание заголовков), затем
   перехватывает поток игры в юзермоде и зовёт экспорт `BloxAgentRun`.
2. `BloxAgentRun` не создаёт новый поток: он поднимает лог, executor и пайп-сервер прямо на
   перехваченном потоке. Payload создаёт `\\.\pipe\BloxAgent.<pid>` (DACL по умолчанию — только
   текущий пользователь) и ждёт клиента.
3. Клиент подключается, шлёт `ping`, сверяет мажор версии, дальше — кадры `<uint32 LE длина><JSON>`.
   В живом Roblox шаг подтверждён: `ping` отвечает `pong: true`.
4. `state` отдаёт модули, game-модуль и готовность executor'а с причиной отказа.
5. `exec` должен лить Luau-чанк в VM игры, `print`/`warn` перехвачены, хвост уезжает в ответ и
   в кольцевой буфер. **На 01.12.2026 это не работает:** вызов `luaD_call` бросает
   `lua_exception` внутри Luau, ни один кандидат ещё не доведён до исполнения —
   `STATUS_RU.md`, `docs/RESEARCH.md` §18.
6. MCP-сервер — тонкая обёртка: те же вызовы SDK, но как JSON-RPC 2.0 по stdio.

```
   injector              payload (DLL)                  Python
┌──────────────┐   ┌──────────────────────┐   ┌────────────────────┐
│ manual map   │──▶│ pipe server          │◀─▶│ Client (protocol)  │
│ map-inline   │   │ exec → Luau VM       │   │ CLI / MCP / GUI     │
│ hijack thread│   │ console ring (512)   │   └────────────────────┘
└──────────────┘   └──────────────────────┘
```

## Требования

- Windows 10/11 x64.
- Python 3.10+ (проверено на 3.12.10). Сторонних pip-пакетов нет и не будет — только stdlib.
- Visual Studio 2022 Build Tools (MSVC x64) + CMake 3.20+. Ninja не обязателен.
- `RobloxPlayerBeta.exe` — для живого теста; `notepad.exe` — для контроля инжектора без защиты.

## Сборка C++

```powershell
./build.ps1                          # Release в build\bin
./build.ps1 -Clean                   # снести build и собрать заново
./build.ps1 -VcVars "C:\...\vcvars64.bat"
```

`build.ps1` сам ищет `vcvars64.bat` (параметр, `VCVARS64`, стандартные пути, `vswhere`), заливает
окружение MSVC в сессию и дергает cmake/ninja. На выходе:

```
build\bin\blox-inject.exe    инжектор + CLI (find/list/attach/detach); методы inject.cpp
build\bin\bloxagent.dll      payload
build\bin\pipeprobe.exe      пингер пайпа
```

## Быстрый старт

```powershell
# 1) собрать
.\build.ps1

# 2) Roblox уже запущен и ты в месте (не в меню загрузки)
.\build\bin\blox-inject.exe attach --process RobloxPlayerBeta.exe --method map-inline --json

# 3) проверить пайп; <pid> — из JSON выше
.\build\bin\pipeprobe.exe --pid <pid> --cmd ping --timeout 3000

# 4) если ping ответил — дальше CLI
cd agent
python run_cli.py status                 # модули, game, готовность executor'а
python run_cli.py console --limit 20
python run_cli.py exec "print('hi')"     # пока вернёт executor_not_ready/offsets_not_found
python run_cli.py exec --file ..\scripts\hello.lua
python run_cli.py repl
```

В живом Roblox шаг 3 проходит: пайп `\\.\pipe\BloxAgent.<pid>` открывается, `ping` отвечает
`pong: true`, `state`/`console` работают, `shutdown` возвращает поток и не убивает клиент.
Автотест — `integration\live_injection_test.py`. Подробности —
[docs/INJECTION.md](docs/INJECTION.md) и [docs/TESTING.md](docs/TESTING.md).

Пайп ищется по `--pid`, дальше по `BLOXAGENT_PID`, иначе по имени процесса. Для тестов без игры
есть мок: `python -m bloxagent.mock --transport tcp --port 45678 --executor-ready`, клиент цепляется
через `--address 127.0.0.1:45678`.

## Методы инжекта

| метод | для чего | живой Roblox |
| --- | --- | --- |
| `map-inline` | manual map + вызов `BloxAgentRun` на перехваченном потоке | работает: пайп, ping, state, console, shutdown |
| `manual` | manual map + `CreateRemoteThread` на entry | не работает: поток в приватной памяти не стартует |
| `crt` | remote `LoadLibraryW` | не работает: `0xC000071C` |
| `apc` | `QueueUserAPC` + `LoadLibraryW` | не работает: нет alertable wait + loader-блок |
| `hijack` | перехват потока + `LoadLibraryW` | не работает: тот же loader-блок |
| `map-hijack` | manual map + `BloxAgentEntry` на потоке | пайпа нет; причина — гипотеза |
| `diag-hijack` | hijack → `WinExec` → файл-маркер | не гоняли |
| `diag-write` | hijack → запись маркера в память | не гоняли |
| `diag-call` | map → hijack → вызов PE entry | не гоняли |
| `diag-inline` | служебный вариант `map-inline` без ожидания пайпа | не гоняли |

CLI-обёртка `run_cli.py inject` и SDK (`injector.METHODS`) пока знают только
`manual|crt|apc|hijack`; `map-inline` запускается прямым вызовом `blox-inject.exe`.
Полная карта, замеры и объяснения — [docs/INJECTION.md](docs/INJECTION.md).

Кириллица в консоли: `chcp 65001` и `$env:PYTHONIOENCODING="utf-8"` (CLI сам переключает stdout
на UTF-8, но старые консоли всё равно любят cp866).

## Python SDK

```python
from bloxagent import BloxError, Client

with Client(pid=1234) as client:
    info = client.ping()
    print(info["pid"], info["version"])
    state = client.state()
    print(state["executor"]["ready"], state["executor"]["reason"])
    result = client.exec("return 2 + 2")
    print(result["output"], result["result"])
    for line in client.console(50):
        print(line["level"], line["text"])
```

Инжект из Python:

```python
from bloxagent import Client, injector

# обычный процесс: manual/crt/apc/hijack
data, client = injector.attach_and_connect(method="manual")
print(data["base"], data["pipe"])
client.exec("print('injected')")
client.close()

# Roblox: map-inline в SDK-хелперы не входит, зовём инжектор сырыми аргументами
data = injector.run_injector(["attach", "--process", "RobloxPlayerBeta.exe",
                               "--method", "map-inline"])
if not data.get("ok"):
    raise SystemExit(data.get("error"))
client = Client(pid=data["pid"]).connect()
print(data["pipe"])
```

`BloxError` несёт `code`, `stage` и текст `"<code>: <описание> (stage=...)"`. Коды payload'а —
в [PROTOCOL.md](docs/PROTOCOL.md), коды клиента: `connect_failed`, `io_error`,
`unsupported_version`, `not_connected`, `injector_not_found`, `injector_failed`.

Готовые сниппеты (`players`, `local_player`, `position`, `teleport`, `walkspeed`, `hover`) —
`bloxagent.luau.render("teleport", 0, 50, 0)` или `run_cli.py snippet teleport 0 50 0`.

## MCP-сервер

`agent/mcp_server.py` — stdio JSON-RPC 2.0, протокол MCP `2024-11-05`. Без сокетов, без портов,
без авторизации: клиент сам запускает процесс. 16 инструментов:

`blox_attach`, `blox_detach`, `blox_status`, `blox_state`, `blox_exec`, `blox_exec_file`,
`blox_console`, `blox_tail_console`, `blox_wait_console`, `blox_diagnose`, `blox_list_scripts`,
`blox_read_script`, `blox_write_script`, `blox_run_script`, `blox_run`, `blox_players`.

(Раньше здесь стояло «12» и список без `blox_state`, `blox_run`, `blox_tail_console`,
`blox_wait_console` — сверено с `agent/bloxagent/mcp_server.py` 18.12.2026.)

Конфиг — [mcp.example.json](mcp.example.json) (`mcpServers` → Claude Desktop и Cursor):

```json
{
  "mcpServers": {
    "bloxagent": {
      "command": "python",
      "args": ["C:\\Users\\you\\BloxAgent\\agent\\run_mcp.py"]
    }
  }
}
```

- **Claude Desktop**: `%APPDATA%\Claude\claude_desktop_config.json`, перезапуск приложения.
- **Cursor**: `.cursor/mcp.json` в проекте или `%USERPROFILE%\.cursor\mcp.json`.
- **Codex CLI**: `~/.codex/config.toml`:

  ```toml
  [mcp_servers.bloxagent]
  command = "python"
  args = ["C:\\Users\\you\\BloxAgent\\agent\\run_mcp.py"]
  ```

Полезные флаги сервера: `--pid`, `--pipe`, `--address`, `--scripts DIR`, `--project DIR`.
Файловые инструменты видят только `scripts/` (абсолютные пути и `..` отбиваются),
`blox_write_script` пишет UTF-8 до 4 МиБ. `stdout` — только JSON-RPC, диагностика идёт в `stderr`.

Живой обмен (без игры, статус обязан вернуть ошибку, а не упасть):

```
{"jsonrpc":"2.0","id":1,"method":"initialize"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"blox_status","arguments":{}}}
```

```
{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "error: not_connected: ..."}], "isError": true}}
```

## Ограничения

- Только клиентская сторона. Серверный античит вправе откатить телепорт, клампнуть скорость и
  забанить по своим признакам — это не баг SDK.
- Нет ESP/aimbot/визуалов: SDK исполняет Luau, а не рисует оверлеи.
- `exec` не убивает зависший скрипт: по таймауту клиент получает `timeout`, поток в игре
  продолжает работать, следующий `exec` вернёт `busy`, пока тот не закончится.
- `print`/`warn` перехвачены и ограничены: 64 строки на `exec`, аргументы склеиваются табами,
  каждый аргумент режется до 400 байт.
- Пайп обслуживает одного клиента за раз: второй висит до отключения первого.
- `shutdown` (detach) гасит пайп и возвращает перехваченному потоку его контекст; образ
  в памяти остаётся, повторный инжект в тот же процесс делать не надо (см. docs/INJECTION.md).
- Требуется offsets-файл: без него `executor_not_ready` (`offsets_not_found`). См.
  [docs/EXECUTOR.md](docs/EXECUTOR.md).
- В живом Roblox подтверждены `map-inline` и весь протокол, кроме `exec`: исполнителю нужны
  оффсеты. `manual`, `crt`, `apc`, `hijack` в живом клиенте не работают.
- `map-inline` занимает поток игры до `shutdown`; после `shutdown` поток возвращается.
- SDK/CLI/MCP по умолчанию сами выбирают `map-inline` для Roblox и `manual` для остальных
  (`pick_method` в `agent/bloxagent/injector.py`).
- Обход Hyperion/Byfron не заявляется. См. [docs/HYPERION.md](docs/HYPERION.md); что именно
  проверено — [docs/INJECTION.md](docs/INJECTION.md).

## Если не работает

| симптом | причина | что делать |
| --- | --- | --- |
| `injector_not_found` | нет `build\bin\blox-inject.exe` | `./build.ps1` или `--injector PATH` / `BLOXAGENT_INJECTOR` |
| `process_not_found` | игра не запущена или другое имя | `blox-inject.exe list --json`; для map-inline звать `blox-inject.exe attach --process <имя>` напрямую |
| `connect_failed` | пайпа нет: инжект не прошёл или агент упал | проверить `attach` вывод, `pipeprobe.exe --pid <pid>` |
| `attach` вернул `ok`, `pipeprobe` молчит | пайп создан, сервер не отвечает — живой Roblox | это код 2 live-теста, не успех; смотреть DIAG в `integration\live_injection_test.py` |
| `--method map-inline` отклонён CLI | SDK/CLI знают только `manual|crt|apc|hijack` | прямой `blox-inject.exe attach --method map-inline` |
| `thread: no thread accepted the inline payload` | все кандидаты в `ntdll`, поток окна или уже приостановлены | повторить позже, смотреть `stderr` инжектора; не долбить в цикле |
| `LoadLibraryW` → `0xC000071C` | Hyperion блокирует загрузку любого образа | в Roblox не использовать `crt`/`hijack`; только `map-inline` |
| `executor_not_ready: offsets_not_found` | нет `bloxagent.offsets.json` | положить рядом с DLL или в `%LOCALAPPDATA%\BloxAgent\offsets.json` |
| `executor_not_ready: patterns_not_found` | паттерны не совпали с этой версией игры | `run_cli.py diagnose`, править паттерны |
| `executor_not_ready: lua_state_null` | `lua_state_rva` битый/устаревший | пересчитать RVA |
| `busy` | предыдущий скрипт ещё крутится | дождаться, `console` покажет хвост |
| `internal: runtime error: ...` | ошибка в самом скрипте | читать текст, править скрипт |
| `Access is denied` при attach | процесс защищён, не тот битность или чужой пользователь | свой x64-процесс, тот же пользователь; для Roblox — `map-inline` |

## Тесты

```powershell
cd agent
python -m unittest discover -s tests -t . -v     # unit: протокол, клиент, MCP
python -m bloxagent.selftest                     # 15 проверок против TCP-мока

cd ..
python integration\e2e_test.py                  # notepad: manual, пайп, все команды
python integration\inject_methods_test.py       # notepad: матрица методов
python integration\live_injection_test.py       # Roblox: map-inline, коды 0/1/2
```

MCP-тесты поднимают реальный процесс сервера и проверяют, что `stdout` — чистый JSON-RPC,
`tools/list` отдаёт 16 инструментов, `blox_status` без игры возвращает `isError`, а обход каталога
скриптов через `..` отбивается.

`live_injection_test.py` не убивает клиент; если `ping` не пришёл — код 2 (сейчас на живом клиенте приходит).
Коды возврата, DIAG и порядок прогона — [docs/TESTING.md](docs/TESTING.md).

## Документация

- [docs/PROTOCOL.md](docs/PROTOCOL.md) — контракт пайпа, команды, коды ошибок, offsets-файл.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — слои, потоки данных, модель отказов.
- [docs/EXECUTOR.md](docs/EXECUTOR.md) — как payload ищет функции, формат offsets, diagnose.
- [docs/INJECTION.md](docs/INJECTION.md) — карта методов, замеры, почему `map-inline`, что не работает.
- [docs/HYPERION.md](docs/HYPERION.md) — что измерено на живом клиенте, гипотезы, чего не знаем.
- [docs/TESTING.md](docs/TESTING.md) — unit, notepad-методы, live-тест, коды возврата.
- [docs/AI.md](docs/AI.md) — как ИИ-агент пишет и запускает скрипты через MCP.

## Статус

Python-часть (SDK, CLI, MCP, сниппеты, тесты) написана и проверена против мок-сервера и живого
MCP-процесса. C++ часть собирается (см. `build\bin`).

Живой Roblox проверялся: `map-inline` поднимает пайп `\\.\pipe\BloxAgent.<pid>`, `ping` отвечает,
`state`/`console`/`shutdown` работают, клиент живёт 120+ секунд. `manual`, `crt`, `apc`, `hijack`,
`map-hijack` в живом клиенте не сработали. Реальных offsets под текущую версию Roblox нет,
поэтому `exec` в живом клиенте пока возвращает `offsets_not_found`.
Готового обхода Hyperion нет; что именно измерено — [docs/INJECTION.md](docs/INJECTION.md) и
[docs/HYPERION.md](docs/HYPERION.md).