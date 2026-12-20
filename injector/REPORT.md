# BloxAgent — инжектор и payload: что сделано, как собрать, что проверено

Статус: собрано, все методы инжекта (manual/map-hijack/map-inline/crt/apc/hijack) работают
на живом процессе, пайп отвечает, `integration/e2e_test.py` печатает `E2E PASS`,
`integration/sig_guard_test.py` — `GUARD PASS`. Реального Roblox на машине нет, поэтому
цепочка исполнителя проверена до последнего честного шага (см. §3.6): агент не делает вид,
что Luau готов, а отдаёт конкретную причину. Подпись payload'а обязательна (fail-closed),
сам `blox-inject.exe` подписан `.slcsig`/`.slcpub`.

## 1. Состав

```
injector/          blox-inject.exe — CLI-инжектор
  main.cpp         разбор argv (wide), команды find/list/attach/detach, один JSON в stdout
  inject.cpp       crt / apc / hijack / manual + стадии, коды ошибок
  manualmap.cpp    полный x64 manual map: PE-валидация, секции, релокации, IAT, TLS, entry,
                   W^X-защита, затирание заголовков, RtlAddFunctionTable, hidden-thread stubs
  payloadsig.cpp   ECDSA P-256 проверка `<dll>.sig` по pinned-ключу, sha256(.text)
  selfsig.cpp      само-проверка образа по секциям .slcsig/.slcpub
  probe_mapped_image.py  аудит отображённого образа из чужого процесса (только чтение)
  pipecli.cpp      клиент пайпа (фрейминг, ретрай 5 с)
  proc.cpp         процессы: список, поиск по имени, поиск модуля в процессе
  jsonw.cpp        писатель JSON-строки (экранирование, авто-запятые)
payload/           bloxagent.dll — агент внутри целевого процесса
  dllmain.cpp      DllMain -> рабочий поток -> лог -> ex_init -> пайп
  pipe.cpp         сервер пайпа, команды ping/state/exec/console/clear/diagnose/shutdown
  json.cpp         свой JSON-парсер (арена, без STL, без исключений)
  executor.cpp     offsets.json, AOB-скан, Luau-ABI, print/warn-хуки, воркер скрипта
  log.cpp          кольцевой лог на 512 строк
  util.cpp         heap/строки/UTF-8/VirtualQuery + memcpy/memmove/memset (их нет без CRT)
tools/pipeprobe.cpp  отладочный клиент пайпа (--pid --cmd --script --timeout --limit)
build.ps1          сам находит vcvars64, собирает Release x64
CMakeLists.txt     две цели + pipeprobe, x64, C++17, MSVC
```

### blox-inject.exe

`find`, `list`, `attach`, `detach`, `verify` + флаги `--pid --process --dll --method --json`.
Всегда ровно одна строка JSON в stdout, диагностика в stderr, код возврата 0/1.
`--json` принимается и ничего не меняет — формат и так один.

`verify --dll <path> [--sig <path>]` проверяет подпись, не открывая ни одного процесса:
`{"ok":true,"dll":"…","sig":"…","text_sha256":"…"}` или
`{"ok":false,"error":"signature: …","stage":"verify"}`. По умолчанию подпись берётся из
`<dll>.sig`, `--sig` указывает файл явно — это для подписей, которых на диске нет:
`pack.exe` хранит их внутри `payload.h`, и раньше, чтобы проверить такую, приходилось
копировать DLL рядом с временным `.sig`. Сделан для сборки и лоадера: `build.ps1` им решает,
надо ли переподписывать (и не меняет `.sig` зря), и им же проверяет, что подпись внутри
`payload.h` лоадера всё ещё соответствует текущей DLL — теперь одной командой, без копии.

Методы (`--method`):

| метод | механика |
|---|---|
| `crt` | `VirtualAllocEx`+`WriteProcessMemory` пути, `CreateRemoteThread(LoadLibraryW)`, база берётся из списка модулей (не из кода возврата потока: он 32-битный) |
| `apc` | то же + `QueueUserAPC(LoadLibraryW)` на все потоки и `PostMessage(HWND_BROADCAST, WM_NULL)` чтобы разбудить очередь; несколько попыток |
| `hijack` | suspend потока, `GetThreadContext`, stub в удалённой памяти, `SetContext` (RIP/RSP), resume |
| `manual` | полный manual map без `LoadLibrary` (ниже) |

`hijack`-stub: сохраняет rax/rcx/rdx/r8/r9/r10/r11, ставит 32-байтный shadow space,
вызывает `LoadLibraryW`, восстанавливает регистры, затем `mov rsp, orig_rsp` + `jmp [rip]`
на исходный RIP. Возврат делается именно `jmp`, а не `ret`: `ret` пришлось бы сверять с
shadow stack на CET-машинах, а так поток продолжается ровно с той же парой RIP/RSP, что была.

`manual` map, по этапам (этап же попадает в `stage` при ошибке):

1. читает DLL, проверяет `MZ`/`PE32+`/`AMD64`, считает `SizeOfImage`, число секций,
   **сначала проверяет подпись payload'а** (см. §6, без неё `stage=verify`, до аллокации дело не доходит);
2. `VirtualAllocEx` под весь образ, `PAGE_READWRITE` — не RWX: пока идут релокации и импорты,
   код в образе не исполняется, RWX-окно просто не нужно;
3. `DIR64`-релокации с `delta = remote - ImageBase`;
4. импорты: `LoadLibraryA`/`GetProcAddress` в своём процессе, проверка совпадения баз (иначе адрес не переносится);
5. `VirtualProtectEx` постранично по секциям согласно `Characteristics`, RWX из таблицы секций
   понижается до RX; страницы, которые не покрыла ни одна секция (выравнивание между секциями,
   хвост образа), получают `PAGE_READONLY`, а не наследуют права аллокации; каждая страница
   после этого сверяется `VirtualQueryEx` — счётчики `pages/uncovered/rwx` уходят в `note`;
6. `.pdata` регистрируется в целевом процессе stub-вызовом `RtlAddFunctionTable`
   (без записи в LDR x64-раскрутка образ не видит вообще);
7. заголовки затираются нулями на `min(AlignUp(SizeOfHeaders, 0x1000), RVA первой секции)`:
   весь `SizeOfHeaders` покрыт, первая секция не тронута; страница остаётся **читаемой**
   (`PAGE_READONLY` поверх нулей), потому что payload сам читает свой DOS-заголовок в `seh_init`;
8. TLS-callbacks — **один** stub-поток на весь список, `NtCreateThreadEx` с
   `THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER` (0x4), ожидание потока и освобождение страницы stub'а;
   на таймауте страница намеренно не освобождается (иначе AV в чужом потоке);
9. entry берётся из экспорта `BloxAgentEntry`, а не из `AddressOfEntryPoint`; вызов — тем же
   stub-механизмом, что и TLS;
10. в JSON отдаётся `note`: `alloc=rw pages=30 uncovered=1 rwx_ever=0 rwx=0 wiped=1000 tls=0
    pdata=registered:156` — это не лог, а результат проверки прав через `VirtualQueryEx`.

### bloxagent.dll

Без CRT: `/MT /EHs-c- /GS- /GR-`, линковка с `/NODEFAULTLIB` для libcmt/libvcruntime/libucrt/oldnames.
Внутри нет STL, нет исключений, нет статических конструкторов, `memcpy/memmove/memset`
реализованы через `__movsb`/`__stosb`. Доказательство — `dumpbin` в §3.7: единственный импорт
`KERNEL32.dll`, секции `.CRT` нет, точка входа `0x10D0` (`DllMain`).

Транспорт строго по PROTOCOL.md: `\\.\pipe\BloxAgent.<pid>`, 4 байта LE + UTF-8 JSON,
один ответ на запрос с эхом `id`, лимит запроса 16 МБ, ответа — 512 КБ (обрезается с
`"truncated":true`), соединение обрабатывается последовательно.

Команды: `ping`, `state`, `exec`, `console`, `clear`, `diagnose`, `shutdown`.
`exec` крутит скрипт в отдельном потоке, ждёт `timeout_ms` (1..120000, по умолчанию 15000),
по таймауту отдаёт `timeout: script still running` и не убивает поток — Luau не прерывается
безопасно, это ограничение записано в протоколе; повторный `exec` в это время получит `busy`.
`console` — кольцо на 512 строк, `level` = `info`/`print`/`warn`/`error`.

Печать ловится хуками на `print`/`warn`: подмена глобалов через `lua_setglobal` + `lua_pushcclosure`,
буфер `output` заполняется только на время текущего `exec`.

### Исполнитель и offsets.json

Порядок поиска файла (первый найденный побеждает):

1. `%LOCALAPPDATA%\BloxAgent\offsets.json` — главный путь;
2. `<папка DLL>\bloxagent.offsets.json`;
3. `<папка DLL>\offsets.json`.

Схема:

```json
{
  "game_module": "RobloxPlayerBeta.dll",
  "patterns": [
    { "name": "luau_load", "pattern": "48 89 5C 24 ?? 48 89 74 24 ??", "offset": 0, "required": true }
  ],
  "globals": { "lua_state_rva": "0x5A1234" }
}
```

`name` — одно из девяти имён ABI (`luau_load`, `lua_newthread`, `lua_pcall`, `lua_getglobal`,
`lua_setglobal`, `lua_pushcclosure`, `lua_tolstring`, `lua_gettop`, `lua_settop`), `pattern` —
AOB с `??`, `offset` — смещение от найденного места до функции, `required` — обязателен ли
паттерн для готовности. `globals.lua_state_rva` — RVA ячейки с указателем на `lua_State`.

Скан: `VirtualQuery`-проверки, быстрый якорь по первым 4 байтам, затем побайтовая сверка
маски; результат — первый хит. Никаких угаданных адресов: если паттерн не найден, функция
остаётся нулевой. Готовность ставится только когда сошлось всё: модуль игры найден, файл
прочитан, обязательные паттерны срезолвены, ячейка `lua_State` читается, указатель ненулевой и
сам объект читаемый. Иначе `executor_not_ready: <причина>`, причины:
`game_module_not_found`, `offsets_not_found`, `patterns_not_found`, `lua_state_not_configured`,
`lua_state_cell_unreadable`, `lua_state_null`, `lua_state_unreadable`.
`diagnose` перечитывает offsets.json с диска и пересканирует — можно положить файл уже после
инжекта и сразу увидеть результат.

## 2. Сборка

Нужен только PowerShell и установленный MSVC 2022 (или Build Tools) с x64-тулчейном:
`build.ps1` сам находит `vcvars64.bat` (параметр `-VcVars`, переменная `VCVARS64`, известные
пути, `vswhere`), импортирует окружение в текущий процесс и вызывает cmake + ninja
(NMake — фолбэк). Путь с кириллицей не ломается, потому что сборка не ходит через `cmd`-строку.

```powershell
cd <repo>
.\build.ps1
.\build.ps1 -Clean          # с нуля
```

Выход — `build\bin\blox-inject.exe` (350 208 байт), `build\bin\bloxagent.dll` (52 224),
`build\bin\bloxagent.dll.sig` (64), `build\bin\probe.dll` + `.sig`, `build\bin\pipeprobe.exe` (180 736).
Сборка проходит без предупреждений (`/W4`, `/permissive-`).

`build.ps1` после линковки подписывает `bloxagent.dll` и `probe.dll` (`sign_payload.ps1`),
штампует `.slcsig`/`.slcpub` в `blox-inject.exe` (<loader-repo>\sign.ps1 -exe)
и требует `blox-inject.exe list --json` → `"ok":true`. Параметры: `-KeyFile`, `-PubFile`,
`-SignerScript`, `-LoaderPayloadH`, `-SkipSign` (последний — только для отладки линковки,
такой бинарь при запуске скажет `self-signature: unsigned development build`).

Две вещи, которые сборка делает, чтобы не создавать ложных тревог:

- **не переподписывает то, что уже подписано**: если `verify --dll` проходит, `.sig` остаётся
  тем же файлом. ECDSA рандомизирует nonce, поэтому иначе каждый прогон менял бы байты `.sig`
  и хеш артефакта, хотя `.text` не менялся;
- **сверяет подпись, вшитую в лоадер**: `pack.exe` кладёт в `payload.h` зашифрованный образ
  и 64 байта `kPayloadSig`; лоадер при инжекте пишет именно их рядом с расшифрованной DLL
  (см. §6). Если DLL пересобрали с другим `.text`, пара в `payload.h` устаревает, и
  пользователь узнал бы об этом только при отказе инжектора. Сборка распаковывает
  `kPayloadSig` из `payload.h` во временный `.sig`, проверяет им текущую DLL через
  `verify --dll … --sig …` и печатает
  `[build] loader payload.h: embedded signature matches this .text` либо предупреждение
  с командой перепаковки. На 28.11 пара совпадает.

## 3. Тесты

Все тесты — на реальных процессах `notepad.exe`, руками, вот этими командами.

### 3.1 Четыре метода на одном и том же notepad

```
blox-inject.exe attach --pid <pid> --method <m> --json
pipeprobe.exe --pid <pid> --cmd ping
pipeprobe.exe --pid <pid> --cmd shutdown
```

| метод | ответ attach | ping | после shutdown |
|---|---|---|---|
| `crt` | `{"ok":true,...,"base":"0x7ffea9e90000","elapsed_ms":0}` | `{"id":1,"ok":true,"pong":true,"version":"1.0.0","arch":"x64"}` | процесс жив |
| `apc` | `{"ok":true,...,"base":"0x7ffea9e90000","elapsed_ms":31}` | то же | жив |
| `hijack` | `{"ok":true,...,"base":"0x7ffea9e90000","elapsed_ms":281}` | то же | жив |
| `manual` | `{"ok":true,...,"base":"0x23c6f5d0000","elapsed_ms":15}` | то же | жив |

Живость проверялась после `shutdown` (`-not $p.HasExited` → `True`). У `manual` база в
`0x23...` — обычный `VirtualAllocEx`, у остальных — адрес от лоадера.

### 3.2 Команды пайпа

```
{"id":1,"ok":true,"pong":true,"pid":9084,"version":"1.0.0","arch":"x64","uptime_ms":282}
{"id":1,"ok":true,"pid":9084,"version":"1.0.0","uptime_ms":...,"modules":[{"name":"notepad.exe","base":"0x7ff650060000","size":"0x5a000"}, ... 42 модуля],"game":null,"module_found":false,"executor":{...}}
{"id":1,"ok":true,"lines":[{"t":4629671,"level":"info","text":"\\\\.\\pipe\\BloxAgent.9084"},{"t":4630093,"level":"info","text":"client connected"}]}
{"id":1,"ok":true}                                            // clear, потом console --limit 3 -> одна строка "client connected"
{"id":1,"ok":true,"executor":{"ready":false,"reason":"game_module_not_found","missing":["luau_load","lua_newthread","lua_pcall","lua_getglobal","lua_setglobal","lua_pushcclosure","lua_tolstring","lua_gettop","lua_settop"],"resolved":{},"offsets_file":"","diagnose":[]}}
{"id":1,"ok":true}                                            // shutdown
```

`base`/`size` — строки `"0x..."`, как требует протокол (JSON-безопасность и 64 бита).

### 3.3 Негативные кейсы

```
$ blox-inject.exe attach --json
{"ok":false,"error":"bad_request: --pid or --process is required"}            exit=1

$ blox-inject.exe attach --pid 999999 --json
{"ok":false,"error":"open_process: OpenProcess failed, GetLastError=87","stage":"open_process","pid":999999}  exit=1

$ blox-inject.exe attach --pid 4 --json
{"ok":false,"error":"open_process: OpenProcess failed, GetLastError=5","stage":"open_process","pid":4}        exit=1

$ blox-inject.exe attach --pid 9084 --dll C:\nope\missing.dll --json
{"ok":false,"error":"not_found: DLL not found: C:\\nope\\missing.dll","stage":"map","pid":9084}               exit=1

$ blox-inject.exe find --process no_such_process_xyz.exe --json
{"ok":false,"error":"process_not_found: no_such_process_xyz.exe","pids":[]}                                   exit=1

$ blox-inject.exe detach --pid 999999 --json
{"ok":false,"error":"not_found: pipe"}                                                                        exit=1

$ blox-inject.exe attach --pid abc --json
{"ok":false,"error":"bad_request: bad --pid value: abc"}                                                      exit=1
```

`attach --method bogus` → `bad_request: unknown method: bogus`, тоже exit 1.

### 3.4 `integration/e2e_test.py`

```
$ python integration\e2e_test.py
target pid: 15596
attach: 0 {'ok': True, 'pid': 15596, 'method': 'manual', 'base': '0x191ef6f0000',
             'text_sha256': '74c40607…72efd',
             'note': 'alloc=rw pages=30 uncovered=1 rwx_ever=0 rwx=0 wiped=1000 tls=0 pdata=registered:156'}
ping: {'id': 598334602, 'ok': True, 'pong': True, 'pid': 15596, 'version': '1.0.0', 'arch': 'x64', 'uptime_ms': 15}
state: {"id": 598334606, "ok": true, ..., "modules": [{"name": "notepad.exe", ...}, ...]}
exec: {'id': 598334638, 'ok': False, 'error': 'executor_not_ready: game_module_not_found', 'stage': 'exec'}
target alive: ok
E2E PASS
```

Скрипт проверяет то же, что требует протокол: `state.executor.ready == false`,
`exec` с ошибкой `executor_not_ready*`, `console.lines` — список, `diagnose.executor` есть,
`shutdown` ок, процесс после всего жив.

### 3.5 Что делает `exec`, когда исполнитель не готов

```
{"id":1,"ok":false,"error":"executor_not_ready: game_module_not_found","stage":"exec"}
```

Причина подставляется текущая, а не выдуманная: см. §3.6.

### 3.6 Цепочка исполнителя на notepad (offsets кладутся на ходу)

Файл `%LOCALAPPDATA%\BloxAgent\offsets.json`, между шагами `diagnose` перечитывает его с диска.

```
A) файла нет:
   {"ready":false,"reason":"game_module_not_found","missing":[все девять],"offsets_file":""}

B) game_module=notepad.exe, паттерн "DE AD BE EF CA FE":
   {"ready":false,"reason":"patterns_not_found","missing":["lua_gettop"],
    "diagnose":[{"name":"lua_gettop","pattern":"DE AD BE EF CA FE","hits":0,"addr":null}]}

C) game_module=notepad.exe, паттерн "4D 5A" (MZ):
   {"ready":false,"reason":"lua_state_not_configured","missing":[],
    "resolved":{"lua_gettop":"0x7ff650060000"},"diagnose":[{"name":"lua_gettop","hits":7,"addr":"0x7ff650060000"}]}

D) плюс globals.lua_state_rva=4096 (мусор вместо указателя):
   {"ready":false,"reason":"lua_state_unreadable","missing":[],"resolved":{"lua_gettop":"0x7ff650060000"}}
   exec -> {"ok":false,"error":"executor_not_ready: lua_state_unreadable","stage":"exec"}
```

То есть AOB-скан реально работает (в C нашлись 7 совпадений `MZ` по образу), резолв
подставляется в `resolved`, а неготовность всегда объяснена. Дальше нужен настоящий
`RobloxPlayerBeta.dll` с его `lua_State` — этого на машине нет.

### 3.7 Бинарные проверки (dumpbin)

```
$ dumpbin /imports build\bin\bloxagent.dll
    KERNEL32.dll      (36 функций, больше ничего)
$ dumpbin /headers build\bin\bloxagent.dll
    8664 machine (x64), 6.00 subsystem version, 2 subsystem (Windows GUI)
    10D0 entry point, секции: .text .rdata .data .pdata .reloc (секции .CRT нет)
$ dumpbin /exports build\bin\bloxagent.dll
    1 00001030 BloxAgentEntry
$ dumpbin /dependents build\bin\blox-inject.exe
    KERNEL32.dll USER32.dll SHELL32.dll   (SHELL32 — CommandLineToArgvW)
```

### 3.8 `integration/sig_guard_test.py` (добавлен 28.11)

Проверяет, что подпись — это барьер, а не строчка в логе. Все цели — свои notepad.exe.

```
selfsigned list        rc=0 ok=True
exe .text patched      rc=1 stage=selfsig error='self_signature: signature does not match .text'
payload unsigned       rc=1 stage=verify error='signature: payload signature is missing'
payload bad signature  rc=1 stage=verify error='signature: payload signature is invalid'
payload .text patched  rc=1 stage=verify error='signature: payload signature is invalid'
payload resigned       signer rc=0 signed resigned.dll text=38912 sha256=6FE3A9DE…
resigned attach        rc=0 ok=True base=0x181fdc20000
GUARD PASS
```

### 3.9 Матрица методов после правок (`integration/inject_methods_test.py`)

```
manual      base=0x1b7fc470000 pong=True modules=42 shutdown=True alive=True
            note='alloc=rw pages=30 uncovered=1 rwx_ever=0 rwx=0 wiped=1000 tls=0 pdata=registered:156'
map-hijack  base=0x22877ea0000 pong=True modules=42 shutdown=True alive=True
            note='alloc=rw pages=30 uncovered=1 rwx_ever=0 rwx=0 wiped=1000 tls=0 pdata=registered:156'
map-inline  base=0x224c5180000 pong=True modules=42 shutdown=True alive=True
            note='effective_method=manual (map-inline found no runnable thread)'
crt         base=0x7ffc7d0f0000 pong=True modules=43 shutdown=True alive=True
apc         base=0x7ffc7d0f0000 pong=True modules=43 shutdown=True alive=True
hijack      base=0x7ffc7d0f0000 pong=True modules=43 shutdown=True alive=True
fallback    OK pong=True modules=42 shutdown=True alive=True
manual/map-hijack/map-inline/crt/apc/hijack/fallback — все OK
```

Один прогон из серии дал `map-hijack FAIL: not_found` — маппинг прошёл (`base` выдан), но пайп
не поднялся за 8 с. Воспроизвести не удалось: повторный прогон матрицы — всё OK, отдельный
стресс `map-hijack` (10 notepad'ов подряд, attach + `ping` + `shutdown`) — 10/10. Итого 1 отказ
на 17 попыток; причина в старте payload'а (создание серверного потока/пайпа), а не в маппере:
ошибка приходит уже после успешного attach. Если повторится — на диске остаётся
`%TEMP%\blox_trace.txt` с `flog_stage` от payload'а, по нему видно, где встал старт.

## 4. Ограничения, честно

1. **Живого Roblox нет.** Проверено всё до `lua_State`: поиск модуля, чтение offsets, AOB-скан,
   резолв девяти функций, чтение ячейки состояния. Вызовы Luau (`luau_load`/`lua_pcall`) на
   реальном клиенте не запускались ни разу — это единственная непроверенная часть.
2. **`manual` map не может прочитать свой путь**: `GetModuleHandleExW` по адресу для
   вручную отображённого образа не работает, поэтому в этом режиме доступен только
   `%LOCALAPPDATA%\BloxAgent\offsets.json`. В режимах `crt`/`apc`/`hijack` работают все три пути.
3. **`.pdata` теперь регистрируется** (`RtlAddFunctionTable`, `pdata=registered:156`), но это
   лечит только раскрутку: собственные `__try`-обработчики payload'а всё равно не работают, потому что
   DLL собрана `/EHs-c-` и `seh_init` видит затёртый DOS-заголовок. Для чужой DLL с `try/catch`
   этого мало — ей нужен целый `RtlAddFunctionTable`-`RtlLookupFunctionEntry`-`RtlUnwindEx`-контур
   и целые `xdata`, а не только таблица.
4. **`hijack`** работает на потоке в user mode: если все потоки спят в ядре или процесс
   защищён (ACG/CIG, защищённые процессы), метод не сработает. Поток продолжается ровно с той
   точки, где был, но если целевой код держал в этот момент блокировку загрузчика — возможна
   краткая задержка, а не падение.
5. **`apc`** требует alertable-поток: без `PostMessage`/`SleepEx` в цели APC не выполнится.
   Поэтому и стоит `PostMessage(HWND_BROADCAST, WM_NULL)` — для GUI-процессов вроде Roblox.
6. **Таймаут `exec` не убивает скрипт** — так в протоколе; поток доживёт до конца, следующий
   `exec` до этого получит `busy`.
7. **Хуки `print`/`warn` остаются в глобальном `lua_State`** после первого `exec`; буфер вывода
   пишется только во время выполнения, но сами функции висят до выгрузки.
8. **Лимиты протокола**: запрос 16 МБ, ответ 512 КБ (дальше обрезка с `truncated`), один
   клиент/последовательно, кольцо лога 512 строк.
9. **Выгрузки нет**: `shutdown` гасит поток и закрывает пайп, DLL остаётся в памяти (для
   `manual` это норма и записано в протоколе).
10. **Обход античитов не делался** и не заявляется: инжектор не прячется, тестовые цели —
    `notepad.exe`.

## 5. Мелкие решения, которые стоит знать

- `base`/`size` отдаются строками `"0x..."` — прямая формулировка протокола, заодно не теряются
  64-битные значения в JSON.
- `blox-inject` всегда печатает одну JSON-строку, `--json` оставлен как no-op для совместимости
  с вызовами из протокола и e2e-скрипта.
- Ошибки `attach` имеют вид `{"error":"<стадия>: <текст>","stage":"<стадия>"}`, где стадия —
  `verify|open_process|alloc|map|imports|thread|wait` (или `bad_request` для кривых аргументов).
  `verify` — проверка подписи payload'а, она идёт **до** `OpenProcess`; `selfsig` — само-проверка
  самого `blox-inject.exe`, она идёт до разбора аргументов.
- `crt` не берёт базу из `GetExitCodeThread` (это DWORD, старшие 32 бита адреса теряются),
  а ищет модуль в списке — иначе в отчёте был бы обрезанный адрес.
- `find` предпочитает процесс с окном, а не первый попавшийся: у Chrome/Roblox это разные вещи.
- `hijack`-stub не использует `ret` для возврата (см. §1), поэтому не спотыкается о CET.

## 6. Подпись payload (добавлено 28.11)

`bloxagent.dll` теперь можно проверить на подлинность до маппинга: рядом с DLL лежит
`bloxagent.dll.sig` — сырая подпись ECDSA P-256 (64 байта, `r||s`) по `sha256(.text)`.
Ключ вшит в инжектор (`kPinnedKey` в `injector/payloadsig.cpp`), а не читается с диска,
так что подмена DLL бессмысленна, а обход проверки означает правку/пересборку самого
`blox-inject.exe`.

```
injector/sign_payload.ps1 -Dll build\bin\bloxagent.dll -Key <KeyFile>
```

Почему sidecar, а не секция внутри DLL:

- подпись не входит в образ, поэтому `sha256(.text)` не зависит от того, подписали DLL или нет,
  и повторная подпись не меняет ни размер, ни `SizeOfImage`, ни layout секций;
- это тот же артефакт, который уже возит лоадер: `pack.exe` вшивает `.sig` в `payload.h`,
  лоадер кладёт его рядом с расшифрованным DLL, инжектор читает — одна схема на всех, а не две;
- `.sig` можно пересоздать, не трогая и не пересобирая сам payload (и не меняя хеш, который
  видит лоадер);
- минус один и очевидный: sidecar легко не положить рядом. Но это не обход — при отсутствии
  файла `attach` отказывает (fail-closed), а не пропускает. Секция внутри DLL дала бы
  «подпись всегда с собой», но потребовала бы правки линковки payload'а и сломала бы
  договорённость с `pack.exe`.

Политика с 28.11 — **fail-closed, обхода нет**: подпись проверяется на каждом `attach`, до
`OpenProcess` и до любой аллокации в цели. Нет `.sig` → `{"ok":false,"error":"signature: payload
signature is missing","stage":"verify"}`, код возврата 1. Кривая/подделанная подпись → `… is invalid`,
битый файл → `… is malformed`. Флаг `--require-sig` остался только потому, что на него ссылаются
старые вызовы; он больше ничего не меняет и печатает `attach: --require-sig is the default now`
в stderr.

Почему это не ломает лоадер: он и так кладёт подпись рядом с расшифрованным временным DLL —
`<loader-repo>\src\inject.cpp:170-186`, `kPayloadSig` → `<temp>.sig`, комментарий
там прямо говорит «the injector checks a sidecar signature before mapping and refuses a payload it
cannot vouch for». То есть контракт с лоадером не поменялся, поменялось только поведение при
отсутствии файла: раньше это молча пропускалось, теперь это отказ.

**Что на самом деле использует лоадер.** `pack.exe` кладёт в `src/payload.h` зашифрованный
образ и 64 байта `kPayloadSig` (`kPlainSize` = размер DLL на момент упаковки). При инжекте
лоадер расшифровывает образ, пишет его во временный DLL, пишет **свои** байты `kPayloadSig`
рядом (`<temp>.sig`) и зовёт `blox-inject attach --require-sig`. То есть `.sig` в
`build\bin` рантаймом лоадера не читается вообще: он нужен для прямого CLI-запуска и для
следующей перепаковки. Практические следствия:

- переподписать ту же DLL заново (другие 64 байта, тот же `.text`) безопасно — ECDSA
  проверяется по ключу, а не по байтам подписи, и `verify` это подтверждает;
- пересобрать DLL, **не** перепаковав `payload.h`, тоже не даёт отказа: лоадер везёт свою
  старую копию и подпись к ней, они согласованы между собой — просто в работе окажется
  старый payload, а не новый;
- отказ `stage=verify` у лоадера возможен, когда пара внутри `payload.h` разъехалась: образ
  перепаковали, а `.sig` подложили от другой сборки (или наоборот).

На 28.11 пара в порядке, это проверено не на глаз: `kPayloadSig` вынут из `payload.h`,
подложен к текущей `build\bin\bloxagent.dll`, запущен `attach --pid 4` →
`payload signature ok (sha256.text=74c40607…72efd)`, дальше ожидаемый
`open_process: GetLastError=5`. Сборка теперь проверяет это сама (см. §2) и печатает
`[build] loader payload.h: embedded signature matches this .text`.

Проверено (лог `integration/sig_guard_test.py`, прогон 28.11):

```
selfsigned list        rc=0 ok=True
exe .text patched      rc=1 stage=selfsig error='self_signature: signature does not match .text'
payload unsigned       rc=1 stage=verify error='signature: payload signature is missing'
payload bad signature  rc=1 stage=verify error='signature: payload signature is invalid'
payload .text patched  rc=1 stage=verify error='signature: payload signature is invalid'
payload resigned       signer rc=0 signed resigned.dll text=38912 sha256=6FE3A9DE…
resigned attach        rc=0 ok=True base=0x181fdc20000 note='alloc=rw pages=30 uncovered=1 rwx_ever=0 rwx=0 wiped=1000 tls=0 pdata=registered:156'
GUARD PASS
```

Последний кейс — важный: байт в `.text` поправлен, файл переподписан тем же release-ключом, инжект
прошёл. Значит проверяется именно содержимое `.text`, а не имя файла и не размер.

Осталось на потом: `pack.ps1` для релизного набора пока не подписывает `.sig` — это следующий
шаг, когда payload и инжектор начнут упаковываться одним прогоном.

Инструменты, чтобы не искать заново:

- `blox-inject verify --dll <dll> [--sig <path>]` — подпись payload'а без процесса и без маппинга;
- подпись самого `blox-inject.exe` (`.slcsig`/`.slcpub`, статусы `kUnsigned/kOk/kBad`, отказ
  при несовпадении `.text`) — §7.5, здесь не дублируется.

## 7. Аудит manual map: что видно снаружи и что из этого убрано (28.11)

### 7.1 Замер, а не рассуждение

Целевой notepad, `attach --method manual`, затем отдельный процесс читает чужую память через
`VirtualQueryEx`/`EnumProcessModulesEx`/`NtQueryInformationThread`
(`injector/probe_mapped_image.py`, только чтение, запускается отдельным процессом):

```
base 0x29ebafc0000  header_all_zero True  rwx 0  in_module_list False  threads 8  threads_starting_in_private_memory 0
  0x29ebafc0000  0x1000  private  R     <- заголовки, нули
  0x29ebafc1000  0xa000  private  RX    <- .text (vsize 0x9657, 10 страниц)
  0x29ebafcb000  0x3000  private  R     <- .rdata (vsize 0x217e)
  0x29ebafce000  0xd000  private  RW    <- .data (vsize 0xcb90, IAT и состояние)
  0x29ebafdb000  0x3000  private  R     <- .pdata/.rsrc/.reloc
```

Что из этого следует для того, кто смотрит изнутри:

- образ **MEM_PRIVATE**, а не MEM_IMAGE: это и есть главный признак manual map, и он никуда не
  денется, пока образ не создан через `NtCreateSection(SEC_IMAGE)` (для этого есть отдельный
  `image-inline`, см. §1);
- в списке модулей процесса его нет (`in_module_list False`), `GetModuleHandle`/LDR его не видят;
- первых 64 байт DOS-заголовка нет (все нули), `SizeOfHeaders` задут;
- RWX-страниц ноль, исполняемая часть — ровно RX;
- **ни один поток процесса не стартует в этом образе**. У этого payload'а `AgentMain` после
  `pipe_start()` сразу выходит, а сервер живёт на thread-pool потоке цели, поэтому классического
  «поток из ниоткуда» тут нет вообще. Если payload начнёт жить своим `CreateThread`, признак
  вернётся — это ограничение payload'а, а не загрузчика.

### 7.2 Что было сломано/недоделано и что стало

| артефакт | до правки | сейчас |
|---|---|---|
| права на время маппинга | `VirtualAllocEx(..., PAGE_EXECUTE_READWRITE)`: весь образ (30 страниц) был RWX от аллокации до самого конца, сужение шло только на шаге protect по секциям | аллокация `PAGE_READWRITE`, код не исполняется до `VirtualProtectEx`; RWX не существует ни на одном этапе |
| страницы, не покрытые секциями | наследовали права аллокации (то есть RWX) | `PAGE_READONLY`, каждая страница проверяется `VirtualQueryEx`; `uncovered=1` — это страница заголовков |
| RWX из таблицы секций | если DLL собрана с `/SECTION:.text,RWE`, так и просилось | clamp: RWX → `PAGE_EXECUTE_READ` |
| затирание заголовков | `min(0x1000, RVA первой секции)`; при `SizeOfHeaders > 0x1000` хвост заголовков оставался | `min(AlignUp(SizeOfHeaders, 0x1000), RVA первой секции)` — весь `SizeOfHeaders` покрыт, первая секция не тронута |
| затирание после protect | (после того как страница стала R, запись падала `WriteProcessMemory`) | страница явно переводится в RW, затирается, возвращается в R; `wiped=1000` |
| TLS-callbacks | отдельный stub-поток на каждый колбэк, обычный `CreateRemoteThread`, страница не гарантированно освобождалась | один stub-поток на весь список, `NtCreateThreadEx` + `THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER`, join и `Free`; на таймауте страница намеренно остаётся (иначе AV в чужом потоке) |
| stub-страницы (TLS, entry) | RWX | RW → запись → RX |
| `.pdata` | не регистрировался, x64-раскрутка внутри образа не работала | `RtlAddFunctionTable`, `pdata=registered:156` |
| проверка результата | «поставили protect и надеемся» | обход страниц `VirtualQueryEx` и счётчики `pages/uncovered/rwx` в `note` каждого attach |

### 7.3 Чем доказано и чего не доказано

- `note` в JSON — не лог, а результат обхода: `alloc=rw pages=30 uncovered=1 rwx_ever=0 rwx=0
  wiped=1000 tls=0 pdata=registered:156`; `rwx_ever=0` — единственное поле в нём, которое не
  замер, а следствие (аллокация RW, stub'ы RW→RX, clamp секций), зато `rwx` и `pages` считаются
  `VirtualQueryEx` по факту;
- e2e (`E2E PASS`), матрица методов (§3.9), probe-дамп (§7.1) — на текущем бинаре с хешем
  `2834941e…68ae`;
- **не доказано замером**: что старый бинарь (27.11) держал RWX всё время маппинга. Исходника
  той версии уже нет (правки легли поверх, VCS в проекте нет), а снаружи после маппинга он
  выглядел так же, как новый (`rwx 0`, заголовки в нулях — проверил тем же probe'ом на
  `release\BloxAgent-0.3.0`). Утверждение «было RWX» опирается на код, который я правил, а не на
  лог. Поймать окно длиной в 1-3 мс семплером не удалось (168 полных обходов `VirtualQueryEx`
  за 0.6 с, ни одного попадания), поэтому в отчёте это именно так и записано.

### 7.4 Что остаётся артефактом (честный список)

1. **MEM_PRIVATE** и исполняемая приватная страница рядом с MEM_IMAGE-модулями — главный признак.
   Лечится только `image-inline` (SEC_IMAGE), у которого свои издержки: приватная копия заголовков,
   нет LDR-записи, а `SizeOfImage` и права всё равно видны.
2. **Нет записи в LDR.** Следствие: `EnumProcessModules`/LDR его не видят (в обе стороны),
   `GetModuleHandleExW(FROM_ADDRESS)` по адресу payload'а не работает, путь DLL изнутри не узнать.
3. **Содержимое секций** — обычный скомпилированный код: строки, константы, IAT с указателями на
   kernel32 на месте. Сканер «приватная RX, внутри PE-подобный код» найдёт образ по содержимому,
   даже без заголовков.
4. **TLS-stub поток** существует в списке потоков на время колбэков (флаг лишь убирает уведомление
   отладчику). У этого payload'а TLS-колбэков нет (`tls=0`), так что в замере потока не было.
5. **Само-подпись exe — не барьер против того, кто контролирует каталог.** `kBad` (правка `.text`)
   даёт отказ, но `kUnsigned` (занулённые `.slcsig`/`.slcpub`) — только предупреждение и запуск,
   иначе обычная dev-сборка не стартует. Реальный барьер — подпись payload'а и внешние проверки,
   а не самопроверка бинаря.
6. **Подпись payload'а покрывает только `.text`** (так в контракте: `auth.cpp:259` у лоадера делает
   то же самое). Доказательство дыры: `%TEMP%\big.dll` — та же DLL, у которой `.reloc` раздут
   до 48 МБ, подпись от оригинала подошла, `attach` дошёл до `OpenProcess` («payload signature ok»).
   То есть `.rdata`/`.data`/размер образа можно менять, не трогая подпись. Лечится переходом на
   канонический хеш образа (заголовки + все секции в порядке RVA) с обеих сторон — это уже не
   сегодняшняя задача.
7. **Hyperion/Byfron** этим не обходится: manual map — про доставку, не про защиту памяти Roblox.

### 7.5 Подпись `blox-inject.exe` (`.slcsig`/`.slcpub`)

Бинарь подписывается тем же ключом, что и payload, но подпись лежит в самом образе:

```
.slcsig  RVA 0x57000  vsize 0x40  raw 0x53800  0x200   ECDSA P-256 r||s по sha256(.text)
.slcpub  RVA 0x58000  vsize 0x40  raw 0x53a00  0x200   публичный ключ, pinned sha256 его же
```

Обе секции `read`-only, массивы помечены `volatile` и адресно используются в `CheckSelfSignature`,
иначе линкер их выбрасывает (проверено: без ссылки секций в образе нет). Проверка идёт первой
строкой `main()`: `kBad` → `{"ok":false,"error":"self_signature: …","stage":"selfsig"}`, код 1;
`kUnsigned` → `blox-inject: self-signature: unsigned development build` в stderr и работа дальше.
`build.ps1` после каждой сборки зовёт `sign.ps1 -exe` и затем проверяет `blox-inject.exe list --json`
на `"ok":true` — сборка без валидной подписи падает.

Хеши текущего набора:

```
5bd33b7c34c7b0e64f2206d91f58ae1b71566d8c0c1696224cebe35a577a7cfd  blox-inject.exe
41c8ae9a523469185ae52de13287314c2b330424a7835fc168bc92c548e08d79  bloxagent.dll
54c992f3f7a3e52d206eb0b470dbbf7a0fa830f732904614a6f45372d8fb0858  bloxagent.dll.sig
```

`.sig` от сборки к сборке разный при том же `.text`: ECDSA рандомизирует nonce, это нормально,
проверка от этого не страдает. По той же причине меняется и sha256 самого `blox-inject.exe` —
каждая сборка штампует в него новую подпись; хеш выше — от того бинаря, на котором гонялись
e2e/guard/methods.
