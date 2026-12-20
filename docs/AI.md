# Как ИИ подключается и работает через BloxAgent

Схема одна, других нет:

```
MCP-клиент (Claude Desktop / Cursor / Codex)
   |  stdio, JSON-RPC 2.0, UTF-8
   v
python agent\run_mcp.py  (MCP-сервер, он же мост)
   |  named pipe \\.\pipe\BloxAgent.<pid>, кадры PROTOCOL.md §2
   v
bloxagent.dll в процессе игры  ->  Luau VM
```

ИИ не знает адресов, offsets и устройства памяти. Он видит инструменты MCP, а всё остальное
делает payload. stdout MCP-сервера занят только JSON-RPC; диагностика идёт в stderr. Если
сервер печатает в stdout что-то ещё, клиент ломается — это не стилистика, а контракт.

## 1. MCP-конфиг

Везде нужен **абсолютный** путь до `agent\run_mcp.py`. Сам сервер добавляет `agent\` в
`sys.path`, поэтому `pip install` не обязателен. `command` — тот `python.exe`, в котором есть
Python 3.10+; если `python` не в PATH клиента, укажи полный путь.

### 1.1 Claude Desktop (Windows)

Файл `%APPDATA%\Claude\claude_desktop_config.json` (создай, если нет):

```json
{
  "mcpServers": {
    "bloxagent": {
      "command": "C:\\Users\\you\\AppData\\Local\\Programs\\Python\\Python312\\python.exe",
      "args": ["C:\\Users\\you\\BloxAgent\\agent\\run_mcp.py"],
      "env": {"PYTHONUNBUFFERED": "1"}
    }
  }
}
```

Перезапусти Claude Desktop целиком (не просто закрой окно): конфиг читается на старте. В
списке инструментов должны появиться `blox_attach`, `blox_state`, `blox_exec` и остальные.

### 1.2 Cursor

Глобально `%USERPROFILE%\.cursor\mcp.json` или в проекте `<repo>\.cursor\mcp.json` — формат
тот же:

```json
{
  "mcpServers": {
    "bloxagent": {
      "command": "python",
      "args": ["C:\\Users\\you\\BloxAgent\\agent\\run_mcp.py"],
      "env": {"PYTHONUNBUFFERED": "1"}
    }
  }
}
```

В Cursor настройки MCP лежат в Settings -> MCP; после правки файла перезагрузи окно. Сервер
должен быть в статусе running, инструменты — в списке.

### 1.3 Codex

`~/.codex/config.toml` (Windows: `%USERPROFILE%\.codex\config.toml`):

```toml
[mcp_servers.bloxagent]
command = "python"
args = ["C:\\Users\\you\\BloxAgent\\agent\\run_mcp.py"]
startup_timeout_sec = 30
```

Ключ таблицы — `mcp_servers`, не `mcpServers`. Если Codex не находит `python`, подставь полный
путь к `python.exe`.

### 1.4 Аргументы сервера

| аргумент | зачем |
| --- | --- |
| `--pid 1234` | сразу привязаться к процессу; `blox_status` не будет искать игру |
| `--process RobloxPlayerBeta.exe` | имя процесса по умолчанию для `blox_attach` и авто-pid |
| `--scripts D:\lua` | каталог скриптов; по умолчанию `<repo>\scripts` |
| `--project C:\BloxAgent` | корень репозитория, если сервер запускается не из него |
| `--pipe \\.\pipe\BloxAgent.1234` | явный пайп вместо pid/процесса |
| `--address 127.0.0.1:45678` | TCP-мок payload'а вместо пайпа (только для разработки) |
| `--connect-timeout 10` | сколько секунд ждать пайп после инжекта (по умолчанию 5) |

Переменные окружения (читаются клиентом и инжектором): `BLOXAGENT_PID`, `BLOXAGENT_PIPE` —
цель по умолчанию; `BLOXAGENT_INJECTOR`, `BLOXAGENT_DLL` — явные пути к `blox-inject.exe` и
`bloxagent.dll`.

`--pid` на старте — самый предсказуемый вариант: сервер не будет искать Roblox среди процессов
и не уйдёт в `connect_failed`, если игра называется иначе.

### 1.5 Признаки, что сервер поднялся

- stdout: ровно одна строка JSON на каждый запрос, ничего больше;
- stderr: `bloxagent mcp 1.0.0: scripts=... pid=... pipe=- process=RobloxPlayerBeta.exe`;
- `initialize` вернул `serverInfo.name = "bloxagent"` и `protocolVersion = "2024-11-05"`;
- `tools/list` вернул 16 инструментов.

Проверить руками, без клиента:

```powershell
$env:PYTHONPATH = "agent"; '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | python agent\run_mcp.py
```

В stdout должна быть одна JSON-строка. Любой посторонний вывод — баг.

## 2. Инструменты

| инструмент | аргументы | что делает |
| --- | --- | --- |
| `blox_attach` | `pid?`, `process?`, `dll?`, `method?` (`map-inline`/`manual`/`crt`/`apc`/`hijack`/…; без `method` — авто: `map-inline` для Roblox) | инжект + ожидание пайпа + первый `state` |
| `blox_detach` | `pid?` | `shutdown` по живому пайпу, клиент закрывается |
| `blox_status` | — | pid, версия, uptime, модули, game-модуль, готовность executor'а |
| `blox_state` | — | алиас `blox_status`, тот же ответ |
| `blox_exec` | `script`, `timeout_ms?` (1..120000, по умолчанию 15000) | выполнить чанк Luau |
| `blox_exec_file` | `path`, `timeout_ms?` | выполнить файл из `scripts/` |
| `blox_console` | `limit?` (1..512, по умолчанию 200) | хвост кольцевого лога |
| `blox_wait_console` | `pattern`, `timeout_ms?` (1..120000, 15000), `since_index?` | ждёт строку лога по регулярке; `matched`/`match`/`lines`/`elapsed_ms` |
| `blox_tail_console` | `n?` (1..512, 50) | только новые строки с прошлого чтения, без дублей |
| `blox_run` | `script` или `path`, `pattern?`, `timeout_ms?` (30000) | exec + ожидание строки одним вызовом |
| `blox_diagnose` | — | перескан паттернов и причины отказа executor'а |
| `blox_list_scripts` | — | файлы в `scripts/` + имена готовых сниппетов |
| `blox_read_script` | `path` | прочитать файл (UTF-8, BOM срезается) |
| `blox_write_script` | `path`, `content` | записать (UTF-8, <= 4 МиБ, переводы строк `\n`) |
| `blox_run_script` | `path`, `timeout_ms?` | прочитать и выполнить |
| `blox_players` | `timeout_ms?` | готовый сниппет со списком игроков |

Файловые инструменты работают только внутри `scripts/`: `..`, абсолютные пути и симлинки
наружу отбиваются `bad_request`.

`blox_attach` возвращает `ok`, `pid`, `method`, `dll`, `base`, `pipe`, `elapsed_ms`, `version`,
`arch`, `executor_ready`, `executor_reason`, `missing`.

### 2.1 Ответы и ошибки

Успех: `isError: false`, `content[0].text` — JSON-объект ответа payload'а (плюс поля вроде
`target`). Ошибка: `isError: true`, текст `error: <code>: <описание>` и, если есть, `(stage=...)`.
Сессия от ошибки не рвётся: читай код и исправляй.

| код | откуда | что значит |
| --- | --- | --- |
| `bad_request` | клиент/MCP | кривой аргумент: не то имя, `timeout_ms=0`, путь наружу |
| `unknown_cmd` | payload | неизвестная команда кадра (баг версии) |
| `unknown_tool` | MCP | такого инструмента нет |
| `executor_not_ready` | payload | executor не поднят; причина в тексте |
| `timeout` | payload | чанк не успел; поток не убит |
| `busy` | payload | предыдущий чанк ещё работает |
| `not_found` | инжектор | процесс/пайп/файл не найден |
| `internal` | payload | ошибка внутри (например, `luau_load failed`) |
| `connect_failed` | Python | пайп не открылся; текст объясняет почему |
| `io_error` | Python | соединение умерло на чтении/записи |
| `not_connected` | Python | цель не найдена, `blox_attach` не делали |
| `unsupported_version` | Python | major-версия payload'а не 1 |
| `injector_failed` | Python | `blox-inject.exe` вернул `ok:false`, смотри `stage` |

`connect_failed` теперь заканчивается подсказкой: `пайп не создан: bloxagent.dll не загружена в
процесс (вызови attach/blox_attach) или процесс уже завершился` либо `пайп занят другим клиентом
(GUI или предыдущий процесс)`. Это разные диагнозы, не путай.

### 2.2 UTF-8 и stdout

MCP-сервер сам переключает stdin/stdout/stderr на UTF-8: на русской Windows локаль даёт
cp1251, и без этого кириллица в `script`/`content` приезжала бы мусором. Ответы сериализуются
ASCII-safe (`\uXXXX`), поэтому JSON остаётся валидным для любого клиента, а файлы скриптов
пишутся в UTF-8 без BOM.

### 2.3 Один клиент на пайп

У DLL один экземпляр пайпа. Второй одновременный клиент (GUI, CLI, прошлый MCP, забытый
`blox-inject.exe`) получит `connect_failed ... пайп занят`. Сначала закрой его или сделай
`blox_detach`. После `shutdown`/`detach` пайп исчезает, процесс жив — DLL остаётся в памяти,
для повторного подключения нужен новый инжект.

## 3. Цикл правок

Раньше цикл был ручным: `blox_exec` -> отдельно `blox_console` -> сравнить глазами. Теперь
exec и ожидание нужной строки делает `blox_run`, а лог читается курсором: `blox_tail_console`
отдаёт только новое с прошлого чтения, `blox_wait_console` ждёт строку по регулярке. Протокол
тот же — это поллинг команды `console`, без новых кадров.

Порядок: **сначала статус, потом один шаг, потом ожидание конкретной строки.**

0. Если игра уже запущена и неясно, инжектирована ли DLL — `blox_status` (он же `blox_state`).
   `connect_failed` — не инжектирована; `executor.ready:false` — инжектирована, но executor не
   поднялся (см. §4).
1. `blox_attach {"pid": 1234}` (или `{"process": "RobloxPlayerBeta.exe"}`). Смотри
   `executor_ready`; если `false` — дальше нет смысла, читай §4.
2. Напиши скрипт в `scripts/` через `blox_write_script`:
   `{"path": "hello.lua", "content": "print('ok'); return 2 + 2"}`.
3. Запусти и дождись строки одним вызовом:
   `blox_run {"path": "hello.lua", "pattern": "ok", "timeout_ms": 10000}`.
   Ответ: `ok`, `lines`, `matched`, `match`, `elapsed_ms`, `reason` и `exec` (`output`,
   `result`, `duration_ms`). `reason:"timeout"` — строка не появилась; `reason:"exec_error"` —
   упал сам exec (`executor_not_ready`, `busy`, `timeout`), вызов при этом не виснет.
   Без `pattern` (`blox_run {"script": "..."}`) ждать нечего: вернутся строки, которые успел
   напечатать чанк; строка ошибки в них даст `ok:false`, `reason:"error"`.
4. `blox_tail_console {"n": 30}` — только новое с прошлого `tail`/`wait`/`blox_run`. Курсор
   живёт в сессии MCP, поэтому повторов и дублей нет.
5. Строку печатает не твой чанк (событие, асинхронный вывод): `blox_wait_console
   {"pattern": "Teleport", "timeout_ms": 5000}` — поллинг `console`, регулярка по `text`.
   `since_index` — с какой строки текущего окна начинать; по умолчанию 0, то есть старая
   строка, ещё лежащая в кольце, может совпасть сразу.
6. Правки: снова `blox_write_script` -> `blox_run`. Сессию не пересоздавай, повторный
   `blox_attach` без нужды только плодит копии DLL.

То же из CLI (`run`/`wait`/`tail` — тонкие обёртки над теми же методами SDK):

```powershell
python agent\run_cli.py run "print('hi')" --address 127.0.0.1:45678 --pattern hi
python agent\run_cli.py wait "hi" --address 127.0.0.1:45678 --timeout-ms 3000
python agent\run_cli.py tail 20 --address 127.0.0.1:45678
```

`wait`/`run` возвращают код 1, если совпадения нет, — удобно в скриптах и CI.

Живой пример (notepad, executor заведомо не готов — так выглядит честный отказ):

```
blox_state {}
<- {"ok": true, "pid": 9556, "version": "1.0.0", "uptime_ms": 297,
    "modules": [{"name": "notepad.exe", ...}], "target": "\\\\.\\pipe\\BloxAgent.9556",
    "executor": {"ready": false, "reason": "game_module_not_found", "missing": [...]}}

blox_exec {"script": "print('hi')"}
<- error: executor_not_ready: game_module_not_found (stage=exec)

blox_run {"script": "print('hi')", "pattern": "hi", "timeout_ms": 5000}
<- error: executor_not_ready: game_module_not_found (stage=exec)
   (не висит: exec упал — ждать pattern бессмысленно)

blox_tail_console {"n": 10}
<- {"count": 4, "lines": [{"t": 5531890, "level": "info", "text": "bloxagent 1.0.0 starting"}, ...]}

blox_console {"limit": 10}
<- {"count": 4, "lines": [{"t": 5531890, "level": "info", "text": "bloxagent 1.0.0 starting"}, ...]}

blox_detach {}
<- {"ok": true, "pid": 9556, "note": "shutdown через открытый пайп"}
```

`exec` — это свежий чанк каждый раз: локальные переменные между вызовами не живут, глобалы
(`_G`) живут. Состояние держи в скрипте/`ReplicatedStorage`, а не в надежде на `_G`.

`result` — `tostring` последнего возвращённого значения. Нет `return` — `null`. Хочешь данные
наружу — верни строку или число: таблица превратится в `table: 0x...`.

## 4. Если executor не готов

`executor.ready: false` — это не «сломался MCP». Payload нашёл пайп, ответил на `ping`, но не
смог поднять Luau. Скриптами это не лечится, и ретраи `blox_attach` не помогут. Диагностика:

1. `blox_state` (или `blox_status`) — целиком, не только `ready`.
2. `blox_diagnose` — перескан и подробности: `reason`, `missing`, `resolved`, `offsets_file`,
   `game_module`, `lua_state`, `diagnose` (по каждому паттерну `hits`/`addr`).
3. `blox_console` — `bloxagent ... starting`, `pipe server starting`, `client connected` и
   сообщения инициализации executor'а.

Поля `state.executor`:

| поле | смысл |
| --- | --- |
| `ready` | true только если все обязательные функции найдены и `lua_State` валиден |
| `reason` | машинная причина, см. таблицу ниже |
| `missing` | имена ненайденных обязательных функций |
| `resolved` | имя -> адрес для найденных |
| `offsets_file` | какой offsets-файл реально прочитан (пусто — не читали) |
| `game_module` | имя game-модуля, если найден |
| `lua_state` | адрес глобального `lua_State*`, если добыт |
| `diagnose` | по паттерну: `name`, `pattern`, `hits`, `addr`, `required` |
| `state_offsets` | смещения `lua_State`/`global_State`, с которыми считает payload |
| `lua_state_source` | `rva` или `heap` — каким путём добыт `lua_State` |
| `lua_state_candidates` / `state_scan_ms` / `state_scan_mb` | сколько кандидатов проверено, сколько занял проход и сколько памяти прочитано |
| `scan_passes` | сколько проходов скана ушло (1–5) |
| `stack` | `base`/`top`/`count`/`limit` найденного стека |

| `reason` | что случилось | что делать |
| --- | --- | --- |
| `game_module_not_found` | в процессе нет game-модуля (например, `RobloxPlayerBeta.dll`) | инжектнули не в ту игру/процесс. Для notepad/мока это **нормально**: Luau там нет by design |
| `offsets_not_found` | offsets-файл не найден или пуст | положить `bloxagent.offsets.json` рядом с DLL или в `%LOCALAPPDATA%\BloxAgent\offsets.json` |
| `patterns_not_found` | offsets от другой версии клиента | смотреть `missing` и `diagnose[].hits`; обновлять offsets, а не скрипт |
| `lua_state_not_found` | нет валидного `lua_State`: `lua_state_rva` не задан/не сошёлся, эвристика по куче (до ~200 мс) не нашла | снять `lua_state_rva` под текущую версию; смотреть `lua_state_candidates`/`state_scan_mb` в `blox_diagnose` |
| `lua_state_null` | глобального `lua_State*` ещё/уже нет | игра в меню/загрузке: зайди в мир и повтори `blox_diagnose` |
| `lua_state_unreadable` | указатель на `lua_State` не читается | битый RVA или другой процесс; проверить offsets |
| `lua_state_cell_unreadable` | ячейка по RVA не читается | RVA указывает не туда; обновить offsets |

Характерный случай: инжект в `notepad.exe` (наш живой E2E) даёт ровно

```
executor: {ready: false, reason: game_module_not_found, missing: [luau_load, lua_newthread, ...]}
```

Это правильное поведение, а не баг: в блокноте нет ни Roblox, ни Luau. По этой же причине
`blox_exec` там возвращает `executor_not_ready`, и живой тест проверяет именно этот код.

Если причина в offsets (`patterns_not_found`, `lua_state_*`) — это работа для человека и
`offsetlab`, а не для ИИ: не правь offsets наугад, не подставляй адреса из другой версии, не
долби attach в цикле. Собери `blox_diagnose` целиком и отдай с версией клиента.

Отдельно: пустой `missing` при `ready: false` не означает «почти готово». Решает только
`ready`, остальное — объяснение.

## 5. Что важно знать про движок

- `print`/`warn` перехвачены. На один `exec` — максимум 64 строки, аргументы склеиваются табами,
  каждый аргумент режется до 400 байт. Длинный дамп в `output` не влезет: читай `blox_console`
  порциями или возвращай компактную строку.
- Ошибка компиляции -> `internal: luau_load failed: ...`, ошибка выполнения ->
  `internal: runtime error: ...`. Это не «executor сломался», это твой код.
- `require`, `loadstring`, файлы, сеть — недоступны. Только API игры и то, что уже есть в VM.
- `task.wait`/`yield` внутри чанка — лотерея: чанк крутится в отдельном потоке, `pcall` может
  вернуться раньше, чем скрипт доделает работу. Ждать — на стороне клиента между вызовами.
- Таймаут (по умолчанию 15 с) не убивает скрипт. После `timeout` следующий `exec` вернёт
  `busy`, пока старый не досчитает. Не ретраить в цикле.
- `console.t` в текущей сборке payload'а — это тики (`GetTickCount64`), а не epoch-ms, поэтому
  не считай по ним абсолютное время; порядок строк и `level`/`text` достоверны.
- Один клиент на пайп (см. §2.3).

## 6. Рецепты

**Сколько игроков и кто они** (готовый `blox_players` делает то же):

```lua
local Players = game:GetService("Players")
for _, p in ipairs(Players:GetPlayers()) do
    print(p.Name, p.UserId, p.Team and p.Team.Name or "none")
end
return #Players:GetPlayers()
```

**Локальный игрок и персонаж**:

```lua
local player = game:GetService("Players").LocalPlayer
if not player then error("no LocalPlayer") end
local model = player.Character
if not model then error("character=nil") end
local hum = model:FindFirstChildOfClass("Humanoid")
print(player.Name, hum and hum.Health, hum and hum.WalkSpeed)
return player.Name
```

**Позиция и телепорт** (сервер вправе откатить — это не ошибка скрипта):

```lua
local player = game:GetService("Players").LocalPlayer
local model = player.Character
if not model then error("character=nil") end
local before = model:GetPivot().Position
model:PivotTo(CFrame.new(Vector3.new(0, 50, 0)))
print(string.format("%.1f, %.1f, %.1f -> %.1f, %.1f, %.1f",
    before.X, before.Y, before.Z,
    model:GetPivot().Position.X, model:GetPivot().Position.Y, model:GetPivot().Position.Z))
return "moved"
```

**Подсветка игроков** (чисто клиентская визуалка, ничего не ломает):

```lua
local Players = game:GetService("Players")
for _, p in ipairs(Players:GetPlayers()) do
    if p ~= Players.LocalPlayer and p.Character then
        local old = p.Character:FindFirstChild("BloxHighlight")
        if old then old:Destroy() end
        local h = Instance.new("Highlight")
        h.Name = "BloxHighlight"
        h.FillColor = Color3.fromRGB(255, 60, 60)
        h.Parent = p.Character
    end
end
print("highlight on")
return true
```

**Ошибки ловить самому**, если нужен «мягкий» сценарий:

```lua
local ok, err = pcall(function()
    return game:GetService("Players").LocalPlayer.Character:GetPivot()
end)
if not ok then
    print("fail:", err)
    return "no character"
end
print("ok")
return "ok"
```

## 7. Чего не делать

- Не запускать `while true do end` и бесконечные циклы: гарантированный `busy` и мёртвый
  executor до перезапуска игры.
- Не гонять `exec` в цикле «пока не получится»: сначала `blox_state`/`blox_console`, потом одна
  правка.
- Не пытаться читать память, искать offsets или инжектить что-то ещё: SDK этого не умеет, а
  Luau-скрипт — тем более.
- Не писать в чужие скрипты и не перезаписывать `scripts/` без необходимости: файлы общие.
- Не обещать человеку, что «сервер не заметит». Заметит или нет — вопрос к античиту, а не к
  скрипту.
- Не вызывать `blox_attach` повторно на живой пайп и не держать два клиента: второй получит
  `пайп занят`.

## 8. Если что-то не так

| что видишь | что делать |
| --- | --- |
| `error: not_connected` | игра не запущена или нет pid: `blox_attach` с `pid`/`process` |
| `connect_failed ... пайп не создан` | DLL не загружена или процесс завершился: `blox_attach` |
| `connect_failed ... пайп занят` | закрыть GUI/CLI/прошлый MCP, затем повторить |
| `injector_failed (stage=open_process)` | другой PID или нет прав: проверить процесс и разрядность |
| `executor_not_ready: offsets_not_found` | нет offsets-файла; это к человеку, не к скрипту |
| `executor_not_ready: patterns_not_found` | паттерны не совпали; `blox_diagnose` покажет `hits=0` |
| `busy` | предыдущий чанк ещё работает; подождать, не ретраить |
| `timeout` | уменьшить работу в чанке или поднять `timeout_ms` (до 120000) |
| пустой `output`, но `result` есть | `print` не вызывался; смотреть `result` |
| `error: io_error` | пайп умер (игра закрылась/агент упал); переподключиться `blox_attach` |
| `MCP не ответил / процесс завершился` | смотреть stderr сервера: там стартовая строка и traceback |
| в stdout мусор | кто-то печатает в stdout: искать `print` без `file=sys.stderr` в `agent/` |

## 9. Проверка моста без игры

Мок payload'а (TCP, без Roblox и без инжекта):

```powershell
python -m bloxagent.mock --transport tcp --port 45678 --executor-ready
python agent\run_cli.py status --address 127.0.0.1:45678
```

Живой E2E на `notepad.exe` (Windows, нужны `build\bin\blox-inject.exe` и
`build\bin\bloxagent.dll`):

```powershell
python agent\e2e_live.py
```

Скрипт делает `map-inline`, проходит `ping`/`state`/`console`/`diagnose`/`shutdown`, проверяет,
что процесс жив после инжекта и после `shutdown`, и что пайп после `shutdown` закрыт. Затем
поднимает `agent\run_mcp.py` отдельным stdio-процессом и прогоняет `initialize`, `tools/list`,
`blox_state`, `blox_exec`, `blox_console`, `blox_diagnose`, `blox_attach`, `blox_detach`,
проверяя чистоту stdout и коды ошибок. Если сборки нет — печатает `SKIP` с причиной и выходит
с кодом 0.

То же в виде тестов (скипаются без сборки):

```powershell
python -m unittest tests.test_live_inject tests.test_mcp_live -v   # из каталога agent
python -m unittest discover -s agent\tests -t agent -v            # весь набор
```

## 10. Мини-сценарий целиком

```
1. blox_attach {"pid": 1234}        -> executor_ready: true
2. blox_exec {"script": "return #game:GetService(\"Players\"):GetPlayers()"}
3. blox_write_script {"path": "esp_lite.lua", "content": "print('esp on')"}
4. blox_run {"path": "esp_lite.lua", "pattern": "esp on", "timeout_ms": 10000}
   -> ok:true, matched:"esp on"; если строки нет — reason:"timeout", а не тишина
5. blox_tail_console {"n": 30}      -> только новое с прошлого чтения
6. blox_wait_console {"pattern": "highlight", "timeout_ms": 5000}
7. blox_exec {"script": "for _, p in ipairs(game:GetService(\"Players\"):GetPlayers()) do local h = p.Character and p.Character:FindFirstChild(\"BloxHighlight\"); if h then h:Destroy() end end"}
```

Правило простое: сначала статус, потом маленький шаг, потом чтение результата. Всё остальное —
производные.