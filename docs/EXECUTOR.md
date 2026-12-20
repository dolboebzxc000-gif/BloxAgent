# Executor: как payload ищет Luau и что от него ждать

Executor — не второй инжектор и не набор адресов. Он ничего не знает про Roblox заранее: при
каждом `state`/`exec`/`diagnose` он смотрит, какой offsets-файл лежит на диске, находит в нём
паттерны, сканирует образ game-модуля и только потом трогает VM. Нет файла или не совпали
паттерны — `executor_not_ready` с причиной, а не падение в рандомный адрес.

## 1. Порядок инициализации

```
ex_refresh()
  ├─ LoadOffsets()                  первый читаемый+валидный JSON из четырёх путей
  ├─ GetModuleByName(game_module)   по умолчанию RobloxPlayerBeta.dll
  ├─ ResolveFunctions()             до 5 проходов скана по образу модуля (кэш)
  ├─ ResolveLuaState()              lua_state_rva, потом эвристика по куче
  ├─ base + rva читается            иначе lua_state_cell_unreadable
  ├─ *(base + rva) != 0             иначе lua_state_null
  ├─ сам lua_State валиден          иначе lua_state_unreadable
  ├─ эвристика не нашла             иначе lua_state_not_found
  ├─ проверка required             хоть один обязательный не нашёлся → patterns_not_found
  └─ всё сошлось                    ready: true
```

Порядок важен: `lua_State` резолвится **до** проверки обязательных функций. Поэтому `diagnose` в
живом клиенте, где ни одна сигнатура не совпала, всё равно показывает состояние стека и
найденный (или ненайденный) `lua_State`, а не только «patterns_not_found».

`state` отдаёт `ready`, `reason`, `missing`, `resolved`, `offsets_file`, `diagnose`. `exec` перед
работой делает то же самое, поэтому «почему не работает» видно без чтения логов.

## 2. Файл offsets

Ищется по порядку, берётся первый, который прочитался и распарсился:

1. `BLOXAGENT_OFFSETS` — переменная окружения с полным путём к файлу (только для тестов)
2. `%LOCALAPPDATA%\BloxAgent\offsets.json`
3. `<каталог DLL>\bloxagent.offsets.json`
4. `<каталог DLL>\offsets.json`

Приоритет у `%LOCALAPPDATA%`: обновлять offsets можно, не трогая `build\bin`. Переменная
`BLOXAGENT_OFFSETS` нужна, чтобы гонять payload на notepad'е с другим конфигом и не подсовывать
общий файл живой игре. Формат — PROTOCOL.md §6, ограничения парсера: до 16 паттернов, имя до
64 байт, паттерн до 512 байт.

```json
{
  "version": 1,
  "game_module": "RobloxPlayerBeta.dll",
  "patterns": [
    {"name": "luau_load", "pattern": "48 89 5C 24 ? 48 89 6C 24 ? 56 57 41 56 48 81 EC", "offset": 0, "required": true},
    {"name": "lua_newthread", "pattern": "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC", "offset": 0, "required": true},
    {"name": "lua_pcall", "pattern": "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 41 56", "offset": 0, "required": true},
    {"name": "lua_getglobal", "pattern": "48 83 EC 28 48 8B 01", "offset": 0, "required": false},
    {"name": "lua_setglobal", "pattern": "48 83 EC 28 4C 8B 01", "offset": 0, "required": false},
    {"name": "lua_pushcclosure", "pattern": "48 89 5C 24 ? 57 48 83 EC", "offset": 0, "required": false},
    {"name": "lua_tolstring", "pattern": "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC", "offset": 0, "required": false},
    {"name": "lua_gettop", "pattern": "8B 41 10 2B 41 14", "offset": 0, "required": false},
    {"name": "lua_settop", "pattern": "48 63 C2 85 C0", "offset": 0, "required": false}
  ],
  "globals": {
    "lua_state_rva": "0x0",
    "identity_offset": "0x0",
    "userdata_offset": "0x0"
  },
  "state_offsets": {"global": "0x68", "ci": "0x58", "base": "0x78", "top": "0x80"}
}
```

Паттерны в примере — **шаблон формата, не рабочие сигнатуры**. Реальные байты зависят от версии
клиента; их надо снимать самому (см. §5) или ждать, пока кто-то снимет. С этим файлом как есть
`diagnose` честно покажет `hits=0`, а не притворится, что всё нашёл.

Правила:

- `pattern` — hex-байты через пробел, `??`/`?` — вайлдкард (байт не сравнивается).
- `offset` прибавляется к адресу первого совпадения: если сигнатура цепляет пролог с `push`-ами,
  а нужен вход функции, `offset` выравнивает.
- `required: false` — символ необязательный: если не нашёлся, `missing` его не перечислит, но
  `exec` может упереться в «required Luau functions are not resolved», если без него никак.
- `game_module` — имя модуля для поиска; по умолчанию `RobloxPlayerBeta.dll`.
- `lua_state_rva` — RVA ячейки в game-модуле, где лежит указатель на глобальный `lua_State`.
  Принимается число или hex-строка (`"0x12345"`). `0` = не настроено.
- `identity_offset`/`userdata_offset` протокол упоминает, но текущий payload их не читает:
  identity не подделывается. Не рассчитывай на них.

## 3. Символы

| имя | зачем | обязательный по умолчанию |
| --- | --- | --- |
| `luau_load` | загрузить чанк в поток | да |
| `lua_newthread` | отдельный поток под скрипт | да |
| `lua_pcall` | выполнить с перехватом ошибок | да |
| `lua_gettop` | сохранить/восстановить стек | **нет** — считается из `lua_State` |
| `lua_settop` | то же | **нет** — пишется прямо в `lua_State` |
| `lua_pushcclosure` | подменить `print`/`warn` | да |
| `lua_setglobal` | то же | да |
| `lua_tolstring` | прочитать результат и текст ошибки | да |
| `lua_getglobal` | не используется в текущем exec | нет |

`required` в файле по умолчанию `true`, если поле не указано. «Обязательность» проверяется
только для тех имён, которые есть в списке из девяти: левое имя сканируется, но ни на что не
влияет.

`lua_gettop`/`lua_settop` выведены из обязательных намеренно: в живом клиенте их может не быть
вообще (OFFSETS.md §8.5), а без них exec работал бы только на «правильных» сборках. Payload
считает `gettop = (top - base) >> 4` по `state_offsets`, а `settop` пишет `top = base + n*16` с
клампом. Если в offsets есть реальные адреса этих двух функций, они всё равно используются —
настоящий символ точнее арифметики.

## 4. lua_State: два пути

Указатель на глобальный `lua_State` ищется двумя способами, в этом порядке.

**Путь 1 — `lua_state_rva`.** RVA ячейки в game-модуле, где лежит `lua_State*`. Дёшево и точно,
если RVA снят с этой же сборки. Ошибки: `lua_state_cell_unreadable` (ячейка за `PAGE_NOACCESS`),
`lua_state_null` (ячейка есть, указателя нет — клиент ещё грузится), `lua_state_unreadable`
(указатель есть, но `top`/`base`/`ci`/`global` не сходятся).

**Путь 2 — эвристика по куче.** Включается, когда RVA нет или он не сработал. Payload идёт по
`MEM_PRIVATE` + `MEM_COMMIT` + читаемым регионам, читает их кусками по 64 КиБ (не трогая образ:
Hyperion держит ~83 % `.text` в `PAGE_NOACCESS`) и проверяет каждое выровненное слово как
кандидата в `lua_State*`:

- `global` по `state_offsets.global` указывает на читаемый объект;
- в `global_State` по смещению `state_offsets.mainthread` (по умолчанию 0) лежит обратно тот же
  указатель;
- `|global - L| <= 0x1000`: `lua_newstate` кладёт поток и его `global_State` в один блок `LG`, и
  `mainthread` — первое поле `global_State`;
- `base`/`top` валидны: `top >= base`, разница кратна 16, `base != L`, стек лежит в `MEM_PRIVATE`,
- `ci` и `global` читаемы. Всё остальное — `lua_state_unreadable`.

Бюджет — около 200 мс на проход; результат (в том числе отрицательный) кэшируется на 3 секунды,
потому что `state` зовёт `ex_refresh` дважды, а GUI опрашивает его постоянно. Сколько кандидатов
проверено и сколько мегабайт прочитано, видно в `lua_state_candidates` и `state_scan_mb`.

Насколько эвристика рабочая: на notepad'е (десятки тысяч указателей, ни одного `lua_State`) она
даёт **ноль** ложных срабатываний после того, как добавились проверки `mainthread` и `LG`-блока —
до них первый же кандидат проходил все проверки. На живом клиенте она в этой задаче не проверялась:
инжект в занятый Roblox запрещён, второй инжект его убивает. Если эвристика ошибётся, `exec` всё
равно не пойдёт: обязательные функции Luau тоже должны быть найдены, а на живой сборке паттерны
пустые.

### 4.1 `state_offsets`

Смещения внутри `lua_State`/`global_State`. Не указаны — берутся факты с живой сборки
(`version-2c6fd5e09aaf4cfa`, OFFSETS.md §8): `global 0x68`, `ci 0x58`, `base 0x78`, `top 0x80`.

```
"state_offsets": {
  "global": "0x68",
  "ci": "0x58",
  "base": "0x78",
  "top": "0x80",
  "stack_last": "0x0",
  "mainthread": "0x0"
}
```

`stack_last` — верх стека (`L->stack_last`): если задан, `settop` клампится по нему, иначе по
непрерывному читаемому региону от `base` (не больше 100000 ячеек). `mainthread` — смещение
`mainthread` в `global_State`; `0` — валидное значение, потому что в Luau это первое поле.
Принимаются числа и hex-строки, каждое значение ограничено `0x1000`.

## 5. Как читать diagnose

```powershell
python run_cli.py diagnose --json
```

```json
{
  "ready": false,
  "reason": "patterns_not_found",
  "missing": ["luau_load", "lua_pcall"],
  "resolved": {"lua_newthread": "0x7ff6a1b2e100"},
  "offsets_file": "C:\\Users\\me\\AppData\\Local\\BloxAgent\\offsets.json",
  "game_module": "RobloxPlayerBeta.dll",
  "game": {"name": "RobloxPlayerBeta.dll", "base": "0x7ff6a1000000", "size": "0x1e4f000"},
  "config_loaded": true,
  "patterns": 9,
  "scan_passes": 5,
  "state_offsets": {"global": "0x68", "ci": "0x58", "base": "0x78", "top": "0x80",
                    "stack_last": null, "mainthread": "0x0"},
  "lua_state_source": "heap",
  "lua_state_candidates": 4102,
  "state_scan_ms": 187,
  "state_scan_mb": 11,
  "lua_state": "0x2a1f3c40",
  "stack": {"base": "0x2a1f3d00", "top": "0x2a1f3f80", "count": 40, "limit": 18924},
  "diagnose": [
    {"name": "luau_load", "pattern": "48 89 5C 24 ? ...", "hits": 0, "addr": null, "required": true}
  ]
}
```

Новые поля:

| поле | что значит |
| --- | --- |
| `config_loaded` | offsets-файл прочитан и распарсился |
| `patterns` | сколько паттернов в конфиге |
| `scan_passes` | сколько проходов скана реально ушло (1–5): 5 = что-то обязательное так и не нашлось |
| `state_offsets` | с какими смещениями payload считает `lua_State` |
| `lua_state_source` | `rva`, `heap` или пусто |
| `lua_state_candidates` | сколько указателей проверено эвристикой в последнем проходе |
| `state_scan_ms` / `state_scan_mb` | сколько занял последний проход и сколько памяти прочитано |
| `stack` | `base`/`top`/`count`/`limit` найденного состояния; `null`, если состояния нет |

`hits` — сколько раз паттерн встретился во всём образе. Что делать:

- `hits = 0` — сигнатура устарела или паттерн с ошибкой. Снять заново.
- `hits > 1` — паттерн слишком общий: `resolved` возьмёт первое совпадение, и это может быть не та
  функция. Удлинить сигнатуру, добавить байты после пролога, проверить `addr` в отладчике.
- `hits = 1`, но `ready: false` — смотреть `reason`: скорее всего дело не в функциях, а в
  `lua_state_rva`/эвристике (`lua_state_not_found`, `lua_state_unreadable`).
- `scan_passes = 5` при пустом `missing` — нормальная гонка с Hyperion: страницы расшифровались
  позже, чем кончились проходы. Повторить `diagnose`.

`diagnose` всегда пересканирует (`rescan=true`), `state` — нет. После правки offsets не нужно
перезапускать игру: положить файл и вызвать `diagnose`.

## 6. Снять offsets самому

1. Открыть `RobloxPlayerBeta.dll` в IDA (x64) — тот, что реально загружен в процесс (версия
   должна совпадать с запущенной игрой).
2. Найти `luau_load`: это точка, куда приходит байткод/исходник чанка. Ищи от строк парсера
   Luau («Expected», «unexpected symbol») и от вызовов компилятора; функция принимает
   `(lua_State*, chunkname, data, size, env)` и возвращает статус.
3. `lua_newthread` — создаёт поток (в Luau он же `coroutine.create`), `lua_pcall` — вызов с
   обработкой ошибок, `lua_tolstring` — преобразование значения в строку.
4. Снять 12–20 байт пролога, заменить изменяемые операнды (`??`) на вайлдкарды, проверить в
   `diagnose`, что `hits = 1`.
5. `lua_state_rva` ищется отдельно: это глобальная ячейка, куда игра кладёт указатель на
   состояние. Найти её в IDA по обращениям к `lua_State` (или в отладчике по стеку при вызове
   `luau_load`), взять RVA = адрес − база модуля.
6. Записать RVA в `globals.lua_state_rva` и перепроверить `state`: `ready: true`, `lua_state` не
   `null`.

Если `lua_state_rva` = 0, executor гадает: путь 2 из §4. Гадание ограничено бюджетом и проверками,
но снятый RVA всё равно лучше — он не зависит от того, как игра сходится по куче, и не стоит
200 мс на `state`.

## 7. Что делает exec

- `lua_newthread` создаёт поток от глобального `lua_State`.
- `luau_load(thread, "=bloxagent", script, len, 0)` — чанк компилируется с именем `=bloxagent`
  (видно в трейсбеках).
- `lua_pcall(thread, 0, -1, 0)`: ошибка компиляции → `internal: luau_load failed: <текст>`,
  ошибка выполнения → `internal: runtime error: <текст>`.
- `print`/`warn` подменяются один раз на процесс и пишут в лог и в буфер текущего вызова.
- Результат — `tostring` последнего возвращённого значения, если оно было; иначе `null`.
- Стек восстанавливается после вызова, так что мусор в VM не копится.

Ограничения на один вызов: до 64 строк `output`, до 32 аргументов у `print`, каждый аргумент
до 400 байт, склейка табами. Всё, что не влезло, остаётся в кольцевом логе (512 строк), но в
`exec.output` не попадёт.

## 8. Границы

- Никакого `require`, файловой системы и сети из Luau: только API игры.
- `task.wait`/`yield` внутри чанка — лотерея: чанк крутится в отдельном потоке, и если он
  отдаёт управление, `lua_pcall` может вернуться раньше, чем скрипт доделает работу. Проверяй на
  своей версии, не полагайся.
- `timeout` не убивает поток: `busy` на следующем `exec`, пока старый не закончится.
- `lua_state_rva` живёт до перезапуска игры: после обновления клиента offsets почти наверняка
  протухают.
- Если поток агента умер до `pipe_start()` (так было с `map-inline` на живой сборке), пайпа нет и
  спросить нечего. Для этого есть `%LOCALAPPDATA%\BloxAgent\inject.log`: стадии `run-enter`,
  `dllmain-thread-enter`, `ex_init done`, `pipe-enter`, `pipe-ready`, `serve-loop`, `pipe-stopped`,
  `run-exit`/`agent-thread-exit` с pid/tid/ms. Файл обрезается при 64 КиБ.
- Detours/хуки в VM эта сборка не ставит: только вызовы функций по адресам из offsets.
