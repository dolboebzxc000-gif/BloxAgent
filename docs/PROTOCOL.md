# BloxAgent — протокол v1

Контракт между тремя частями. Менять без согласования нельзя: по нему пишутся C++ payload,
инжектор и Python-мост одновременно.

## 1. Общая схема

```
AI / нейронка  <--MCP stdio-->  python bloxagent  <--named pipe-->  bloxagent.dll (в Roblox)  <-->  Luau VM
                                     |
                                     +--запускает--> blox-inject.exe attach --json
```

## 2. Транспорт named pipe

- Имя: `\\.\pipe\BloxAgent.<pid>`, где `<pid>` — PID целевого процесса (Roblox).
- Фрейм: 4 байта little-endian uint32 — длина тела, затем тело UTF-8 JSON. Максимум `16 * 1024 * 1024` байт.
- Ответ на каждый запрос ровно один. Поле `id` копируется из запроса.
- Сервер поднимается в течение 5 секунд после `DllMain`; клиент ретраит `CreateFile` до 5000 мс.
- Соединение однопоточное: сервер обрабатывает запросы последовательно. Клиент может держать
  соединение открытым и слать несколько запросов подряд.
- Если сервер уже занят выполнением скрипта, следующий запрос ждёт в очереди (read блокируется).

## 3. Формат сообщений

Запрос:
```json
{"id": 1, "cmd": "exec", "script": "print('hi')", "timeout_ms": 15000}
```

Успешный ответ:
```json
{"id": 1, "ok": true, ...поля команды...}
```

Ошибка:
```json
{"id": 1, "ok": false, "error": "executor_not_ready: game module not found", "stage": "exec"}
```

`error` — строка вида `<код>: <человеческое описание>`. `stage` опционален.
Коды: `bad_request`, `unknown_cmd`, `executor_not_ready`, `timeout`, `internal`, `not_found`, `busy`.

## 4. Команды payload

### 4.1 `ping`
```json
{"id":1,"cmd":"ping"}
-> {"id":1,"ok":true,"pong":true,"pid":1234,"version":"1.0.0","arch":"x64","uptime_ms":42}
```

### 4.2 `state`
```json
{"id":2,"cmd":"state"}
-> {"id":2,"ok":true,"pid":1234,"version":"1.0.0","uptime_ms":1200,
    "modules":[{"name":"RobloxPlayerBeta.dll","base":"0x7ff6...","size":12345678}],
    "game":{"name":"RobloxPlayerBeta.dll","base":"0x...","size":123},"module_found":true,
    "executor":{"ready":false,"reason":"patterns_not_found","missing":["luau_load"],
                  "resolved":{"luau_load":"0x..."},"offsets_file":"C:\\...\\bloxagent.offsets.json",
                  "config_loaded":true,"patterns":9,"scan_passes":5,
                  "state_offsets":{"global":"0x68","ci":"0x58","base":"0x78","top":"0x80",
                                   "stack_last":null,"mainthread":"0x0"},
                  "lua_state_source":"heap","lua_state_candidates":4102,"state_scan_ms":187,
                  "state_scan_mb":11,"lua_state":"0x2a1f3c40",
                  "stack":{"base":"0x2a1f3d00","top":"0x2a1f3f80","count":40,"limit":18924},
                  "diagnose":[{"name":"luau_load","pattern":"48 89 ...","hits":0,"addr":null,
                               "required":true}]}}
```
`base`/`size` — строки hex (`0x...`) для JSON-безопасности. `size` — размер образа.

### 4.3 `exec`
```json
{"id":3,"cmd":"exec","script":"print('hi')","timeout_ms":15000}
-> {"id":3,"ok":true,"output":["hi"],"result":null,"duration_ms":12}
```
- `output` — строки, пойманные из `print`/`warn` за время выполнения (новые, не из общего лога).
- `result` — строковое представление значения, которое вернул чанк (если есть), иначе `null`.
- `timeout_ms` — 1..120000, по умолчанию 15000. По таймауту: `{"ok":false,"error":"timeout: script still running","stage":"exec"}`;
  поток скрипта не убивается (Luau не умеет безопасно прерываться) — это документированное ограничение.
- Если executor не готов: `executor_not_ready` с причиной.

### 4.4 `console`
```json
{"id":4,"cmd":"console","limit":200}
-> {"id":4,"ok":true,"lines":[{"t":1730000000123,"level":"print","text":"hi"}]}
```
Кольцевой буфер на 512 строк. `limit` 1..512, по умолчанию 200.

### 4.5 `clear`
```json
{"id":5,"cmd":"clear"} -> {"id":5,"ok":true}
```

### 4.6 `diagnose`
```json
{"id":6,"cmd":"diagnose"}
-> {"id":6,"ok":true,"executor":{...как в state.executor...}}
```
Перезапускает сканирование паттернов и отдаёт подробности. Нужен для обновления offsets.

### 4.7 `shutdown`
```json
{"id":7,"cmd":"shutdown"} -> {"id":7,"ok":true}
```
Сервер закрывает пайп и завершает свой поток. DLL остаётся в памяти (для manual map это норма).

## 5. CLI инжектора

`blox-inject.exe` печатает ровно одну строку JSON в stdout и ничего больше (диагностика — в stderr).
Код возврата: 0 — успех, 1 — ошибка.

### 5.1 `find`
```
blox-inject.exe find --process RobloxPlayerBeta.exe --json
-> {"ok":true,"process":"RobloxPlayerBeta.exe","pids":[1234],"main_pid":1234,"path":"C:\\...\\RobloxPlayerBeta.exe"}
```
Если не найдено: `{"ok":false,"error":"process_not_found: RobloxPlayerBeta.exe","pids":[]}`, exit 1.

### 5.2 `attach`
```
blox-inject.exe attach --pid 1234 --dll C:\\...\\bloxagent.dll --method manual --json
-> {"ok":true,"pid":1234,"method":"manual","dll":"C:\\...\\bloxagent.dll",
    "base":"0x7ff6...","pipe":"\\\\.\\pipe\\BloxAgent.1234","elapsed_ms":87}
```
`--pid` обязателен либо `--process <name>` (тогда берётся main_pid).
`--method` = `manual` | `crt` | `apc` | `hijack`, по умолчанию `manual`.
Ошибка: `{"ok":false,"error":"<код>: <текст>","stage":"open_process|alloc|map|imports|thread|wait","pid":1234}`.

### 5.3 `detach`
```
blox-inject.exe detach --pid 1234 --json -> {"ok":true,"pid":1234,"note":"agent asked to shut down"}
```
Best-effort: посылает `shutdown` в пайп. Если пайпа нет — `{"ok":false,"error":"not_found: pipe"}`, exit 1.

### 5.4 `list`
```
blox-inject.exe list --json -> {"ok":true,"processes":[{"name":"RobloxPlayerBeta.exe","pid":1234,"path":"..."}]}
```

## 6. Формат offsets-файла

Файл `bloxagent.offsets.json` кладётся рядом с DLL (или `%LOCALAPPDATA%\\BloxAgent\\offsets.json`, приоритет у второго).
Payload читает его при инициализации executor'а.

```json
{
  "version": 1,
  "game_module": "RobloxPlayerBeta.dll",
  "patterns": [
    {"name": "luau_load", "pattern": "48 89 5C 24 ?? 48 89 6C 24 ?? 56 57 41 56 48 81 EC", "offset": 0, "required": true},
    {"name": "lua_newthread", "pattern": "...", "offset": 0, "required": true},
    {"name": "lua_pcall", "pattern": "...", "offset": 0, "required": true},
    {"name": "lua_getglobal", "pattern": "...", "offset": 0, "required": false},
    {"name": "lua_setglobal", "pattern": "...", "offset": 0, "required": false},
    {"name": "lua_pushcclosure", "pattern": "...", "offset": 0, "required": false},
    {"name": "lua_tolstring", "pattern": "...", "offset": 0, "required": false},
    {"name": "lua_gettop", "pattern": "...", "offset": 0, "required": false},
    {"name": "lua_settop", "pattern": "...", "offset": 0, "required": false}
  ],
  "globals": {
    "lua_state_rva": "0x0",
    "identity_offset": "0x0",
    "userdata_offset": "0x0"
  },
  "state_offsets": {
    "global": "0x68",
    "ci": "0x58",
    "base": "0x78",
    "top": "0x80",
    "stack_last": "0x0",
    "mainthread": "0x0"
  }
}
```

`pattern` — hex-байты через пробел, `??` — вайлдкард. Поиск идёт по образу game-модуля.
`offset` прибавляется к адресу первого байта совпадения (для перехода к началу функции).
`lua_state_rva` — RVA ячейки в game-модуле, где лежит `lua_State*` глобального состояния (0 — искать
эвристикой по куче). `identity_offset`/`userdata_offset` — смещения внутри `lua_State`.

`state_offsets` — смещения внутри `lua_State`/`global_State`; принимаются числа и hex-строки,
каждое значение не больше `0x1000`. Не указаны — берутся факты живой сборки (`global 0x68`,
`ci 0x58`, `base 0x78`, `top 0x80`). `mainthread` — смещение поля `mainthread` в `global_State`
(`0` — валидное значение: в Luau это первое поле). `stack_last` — верх стека, ограничивает
`settop`; без него кламп считается по читаемому региону от `base` (потолок — 100000 ячеек).
Подробнее — EXECUTOR.md §4.

## 7. Правила реализации payload

- Без STL, без C++ исключений, без статических конструкторов — manual map не зовёт CRT-инициализацию.
  Разрешён `HeapAlloc`/`VirtualAlloc`, Win32, `wsprintfA`/`lstrcpynA`.
- Любая запись в чужую память — только после проверки диапазона; никаких `__try` (SEH для
  manual-mapped образа не зарегистрирован).
- Все чтения адресов Luau — через `IsBadReadPtr`-подобную проверку (`VirtualQuery`) и только
  внутри диапазона game-модуля/кучи.
- Payload не должен грузить сторонние DLL.

## 8. Версия протокола

`version: "1.0.0"`. При несовместимости Python-клиент проверяет `ping.version` и падает с внятной ошибкой.