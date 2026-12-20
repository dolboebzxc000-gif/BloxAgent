# RESEARCH: Hyperion / Luau — внешние источники и что из них применимо

Дата: 2026-11-28. Билд: `version-2c6fd5e09aaf4cfa` (Roblox Windows 0.748.0.7481526).
Проверка версии: `GET https://clientsettingscdn.roblox.com/v2/client-version/WindowsPlayer/channel/LIVE`.

## 1. Источники

| # | ссылка | о чём | статус |
| --- | --- | --- | --- |
| 1 | https://thorioum.net/blog/robloxhyp1 | разбор хуков `NtAllocateVirtualMemory` / `ZwProtectVirtualMemory`, whitelist-множество страниц, `std::unordered_set::insert` | прочитано, пост помечен автором как устаревший (июль 2025) |
| 2 | https://thorioum.net/blog/robloxmmap | manual map под Hyperion: watcher-потоки, suspend watcher'ов, хук `GetCurrentProcessId` | прочитано |
| 3 | https://mdcontaldi.github.io/blog/posts/three-independent-ways-hyperions-code-integrity-can-be-broken/ | три способа сломать code integrity (heap manipulation, memory cloning) | прочитано |
| 4 | https://github.com/shiedless/roblox-ios-luau-vm-notes | iOS: как искать `luau_load`, `lua_pcall`, `lua_newthread`, `lua_tolstring`; layout `lua_State` | прочитано |
| 5 | https://github.com/itz-vuxqzo/YuB-X-Public/blob/09a4217f/YuB-X-Module/Roblox/Offsets.hpp | имена полей: `DataModel::ScriptContext`, `FakeDataModelToDataModel`, `GetLuaStateForInstance` | прочитано |

## 2. Что из этого подтвердилось на нашем билде

### 2.1 `RobloxPlayerBeta.dll` размапливается после инициализации

Ключевая находка, которой нет в статьях в таком виде:

- `Get-Process Modules` показывает `RobloxPlayerBeta.dll` по `0x7ff834080000`, размер `0x1150000` (17.3 МБ).
- `VirtualQueryEx` по этому адресу возвращает `State = MEM_FREE (0x10000)`, `Protect = PAGE_NOACCESS (1)`, `RegionSize = 0x6114c0000`.
- `VirtualProtectEx(..., PAGE_EXECUTE_READ)` → `0` с ошибкой `487` (ERROR_INVALID_ADDRESS); `ReadProcessMemory` → ошибка `299`.
- Дамп «по модулю» даёт 18 МБ **полных нулей**.

Вывод: Hyperion живёт не в образе DLL, а в анонимных регионах. Искать whitelist-функции «по RVA в DLL» бессмысленно — только по содержимому памяти.

### 2.2 `.text` exe читается, но только через `VirtualProtectEx`

`RobloxPlayerBeta.exe` (`0x7ff7d4e60000`, размер `0x9368000`) держит `.text` как `PAGE_EXECUTE (0x20)` — **без READ**. Наивное чтение даёт 0 байт на всех 1520 чанках.

Рабочий обход (проверен):

```
VirtualProtectEx(h, addr, n, PAGE_EXECUTE_READWRITE, &old) -> ReadProcessMemory -> VirtualProtectEx(..., old)
```

После этого живой код **побайтово совпадает** с `dumps/merge1/version-2c6fd5e09aaf4cfa/RobloxPlayerBeta.exe.merged.bin` — дамп валиден, расхождения не было.

### 2.3 Whitelist страниц (по статье 1)

Механика: при смене протекции изнутри процесса Hyperion считает хэш каждой страницы и кладёт в `std::unordered_set`; watcher-потоки снимают `exec` с того, чего в множестве нет.

```cpp
struct whitelist_entry { ULONG hashKey; char hashXor; };
pageHashKey = ((page >> 0xC) ^ whitelist_set_hash_key);
pageHashXOR = ((page >> 0x2C) ^ whitelist_set_hash_xor);
```

`whitelist_set`, `insert`, `hash_key`, `hash_xor` меняются каждый апдейт — нужен дампер, а не константы. В нашем билде адреса из статьи не проверялись.

### 2.4 Layout `lua_State`, снятый с живого кода (не из статей)

Дизасм `lua_tolstring` (`RVA 0x255DF40`, живой клиент) даёт точные смещения:

```asm
4C8B5178      mov r10, [rcx+0x78]   ; L->base
4C3B9180000000 cmp r10, [rcx+0x80]  ; L->top
4C038980000000 add r9, [rcx+0x80]   ; top + idx (отрицательные индексы)
4183790C05    cmp dword ptr [r9+0xC], 5 ; TValue.tt == LUA_TSTRING
488B4B68      mov rcx, [rbx+0x68]   ; L->global
488B4150      mov rax, [rcx+0x50]   ; global_State->rootgc
48894308      mov [rbx+8], rax      ; GCObject.next @ +8
```

Итого для этого билда: `base = L+0x78`, `top = L+0x80`, `global = L+0x68`, `GCObject.next = +0x8`, `TValue.tt = +0xC`.

`TValue.tt` по `+0xC`, а не по `+8` — поэтому все прошлые сканы по `tt` давали мусор (443 203 ложных объекта при `tt==9` по `+8`).

Найден **настоящий mainthread** по самосогласованности `L.global == G && G.mainthread == L`:
`L = 0x2da01b99d58`, `G = 0x2da01b99d90`, `base = 0x2da01b99dc0`, `top = 0x2da01b99ef0`, `[L+0x38] = L`.

### 2.5 `TString` в куче

Строки лежат встык, перед данными: `[hash:4][len:4][data]`. Пример для `print`: `hash = 0x05ec31e6`, `len = 5`, `data = 0x2da0bce7c68`.

### 2.6 Поля из YuB-X (чужой билд, сверять!)

```
DataModel::ScriptContext          = 0x440   ; совпадает с нашим
DataModel::FakeDataModelToDataModel = 0x1D0
DataModel::GameLoaded             = 0x638
ExtraSpace::ScriptContextToResume = 0x7F8   ; у нас было 0x9E8
```

Полезное: `FakeDataModel` — обёртка, настоящий `DataModel` = `*(FakeDataModel + 0x1D0)`; и есть `GetLuaStateForInstance(instance, ...)`, то есть `lua_State` можно получить от любого instance, а не только от `DataModel`.

### 2.7 `print` найден в живой куче (главный результат разведки)

По живому `TValue.tt = +0xC` узел таблицы опознаётся однозначно:

```
Node { TValue val (0x00, tt @ +0x0C); TKey key { TValue tvk (0x10); Node* next (0x20) } }
```

Фильтр по ссылкам на `TString "print"` (`data-0x18`, `tt == 5` по `+1`, `len @ data-4`, `hash @ data-8`) дал из 360 попаданий три настоящих узла:

```
node=0x2da0a8d3ba8  val_gc=0x2da0bcdad50  val_tt=7
node=0x2da0bd43998  val_gc=0x2da0bcdb7a0  val_tt=7
node=0x2da0c9f3e78  val_gc=0x2da0bd1b8c0  val_tt=7
```

`val_tt = 7` — это `LUA_TFUNCTION`, то есть рядом с ключом `"print"` лежит сама функция. Остальные 322 «кандидата» имеют `val_tt = 730` (`0x2DA`) — это не TValue, а мусор из соседних структур.

Значит для `exec` остаётся один шаг: положить на стек `mainthread` (`L = 0x2da01b99d58`) `TString "hi"` и эту `TValue`, поднять `top` и вызвать `luaD_call` (`RVA 0x2551C90`) изнутри payload.

### 2.8 Что осталось непонятным

- `L->gt` (таблица глобалов) по смещению не подтверждён: `+0x50` даёт 0 на найденном mainthread.
- `L->ci` (CallInfo) неизвестен; для `luaD_call` он нужен валидным.
- `FakeDataModel` по RVA = 0, поэтому путь `DataModel -> ScriptContext -> GetLuaStateForInstance` пока не открыт.

## 6. Roblox-Luau layout из публичного форка (YuB-X) — проверен, НЕ сходится

YuB-X тащит полный Roblox-форк Luau (`YuB-X-Module/Dependencies/Luau/VM/src/lstate.h`). Оттуда layout:

```
lua_State:      0x00 CommonHeader (tt, marked, memcat)
                0x08 namecall   0x10 end_ci   0x18 base_ci
                0x20 global     0x28 stack_last 0x30 ci
                0x38 top        0x40 base      0x48 stack
                0x50 gclist     0x58 gt        0x60 openupval
                0x68 userdata (RobloxExtraSpace)  0x70 stacksize  0x7C cachedslot
global_State:   0x58 mainthread
```

Проверка на живом клиенте (фильтр `q(L+0x20)=G && q(G+0x58)=L`, плюс `stack <= top <= stack_last`, `stack <= base`) дала 49 кандидатов за 150 с, и **все мусорные**: `gt` и `userdata` указывают вне кучи (`0x2da01004345`, `0x2fe6e218`), у большинства `stack == top == base == stack_last`, то есть это соседние объекты, а не потоки Luau.

Вывод: **на 0.748 layout lua_State не совпадает ни с upstream 0.748, ни с Roblox-форком из YuB-X**. Публичные оффсеты (YuB-X, iOS-заметки) для этого билда непригодны — нужен собственный дамп, а для него нужен доступ к живому `lua_State`, которого пока нет.

Остаётся один непротиворечивый факт из живого кода: функция по `RVA 0x255DF40` (`L, int idx, size_t* len`) читает `[L+0x78]` и `[L+0x80]`, проверяет `TValue.tt (+0xC) == 5` и возвращает `nilobject`. Что это за функция и что лежит по `+0x78` — открытый вопрос.

## 7. ИЗМЕРЕНО на билде version-2c6fd5e09aaf4cfa (Hex-Rays + живой клиент)

Layout снят с **декомпиляции этого самого exe** (`roblox_dump.exe.i64`, база 0x140000000), а не из чужих оффсетов. Подтверждено живым дизасмом на процессе.

```
lua_State:
  +0x00  tt = 8 (LUA_TTHREAD), +0x01 marked, +0x02 memcat
  +0x14  stacksize (int)
  +0x30  nCcalls (u16), +0x32 baseCcalls (u16)
  +0x50  gt          <- таблица глобалов (доказано: index2addr для LUA_GLOBALSINDEX берёт a1[10])
  +0x58  ci          <- CallInfo*
  +0x60  stack_last  <- StkId
  +0x68  global      <- global_State*
  +0x78  base        <- StkId
  +0x80  top         <- StkId
CallInfo:  +0x18 top
TValue:    +0x0C tt   (5 = LUA_TSTRING, 7 = LUA_TFUNCTION)
```

Доказательства из декомпиляции:

```c
// lua_tolstring (RVA 0x255DF40)
v6 = 16*idx + *(_QWORD *)(a1 + 120) - 16;   // base = L+0x78
if (v6 < *(_QWORD *)(a1 + 128))              // top  = L+0x80
v7 = *(_QWORD *)(a1 + 104);                  // global = L+0x68
v6[3] != 5                                   // TValue.tt = +0xC

// lua_checkstack (RVA 0x254B930)
(a1[16] - a1[15]) >> 4                       // (top - base) в TValue
a1[12] - a1[16]                              // stack_last - top
*(_QWORD *)(a1[11] + 24)                     // ci->top  => ci = L+0x58, CallInfo.top = +0x18

// luaD_call (RVA 0x2551C90)
v5 = *(_WORD *)(a1 + 48) + 1;                // nCcalls = L+0x30
v11 = *(int *)(a1 + 20);                     // stacksize = L+0x14
v8 = *(_QWORD *)(a1 + 88);                   // ci = L+0x58
```

`luaO_nilobject` = `0x1467DBCA8` → **RVA 0x67DBCA8** (прежнее `0x427DD90` было ошибкой).

## 8. Открытые вопросы по layout

- `global_State->mainthread` — оффсет **не** 0x58 (фильтр `q(G+0x58)==L` даёт 0 кандидатов).
- `stack` (низ стека) и `base_ci`/`end_ci` не определены.
- `[L+0x28]`: оператор называет его ExtraSpace, но по декомпиляции `lua_tolstring` это не проверяется; нужно подтвердить отдельно.
- 31679 «кандидатов» в `tt==8` на стеке потоков (0xeac37...) — фильтр по `tt` слабый сам по себе.

## 8. КОРЕНЬ: tt у потока = 9, а не 8 (и `global` лежит в том же блоке)

`lua_newstate` = **RVA 0x255A2D0**. Декомпиляция:

```c
result = realloc(ud, 0, 0, 22528);          // 0x5800 = lua_State + global_State одним блоком
*(_WORD *)v5 = 2313;                         // 0x0909 => tt = 9 = LUA_TTHREAD
*(_QWORD *)(v5 + 104) = v5 + 144;            // L+0x68 = global = L+0x90
*(_QWORD *)(v5 + 184) = a2;                  // L+0xB8 = ud (frealloc ud)
*(_BYTE *)(v5 + 232) = 9;                    // L+0xE8 = 9
```

В Luau enum: `TNIL=0, TBOOLEAN=1, TLIGHTUSERDATA=2, TNUMBER=3, TVECTOR=4, TSTRING=5, TTABLE=6, TFUNCTION=7, TUSERDATA=8, TTHREAD=9`.
**Поток помечен `tt = 9`.** Все прошлые сканы отбрасывали настоящие `lua_State`, потому что фильтр требовал `tt == 8`.

Следствие: `global_State` не отдельная аллокация — он **внутри** блока `lua_State` по `L+0x90`.

## 9. Таблица RVA, подтверждённых IDA (база 0x140000000)

| символ | RVA | чем подтверждено |
|---|---|---|
| `lua_newstate` | `0x255A2D0` | декомпиляция: выделяет 0x5800, пишет tt=9, `L+0x68 = L+0x90` |
| `luaD_call` | `0x2551C90` | декомпиляция: `nCcalls = L+0x30`, `ci = L+0x58`, `stacksize = L+0x14` |
| `luau_execute` | `0x259B710` | единственный вызывающий `luaD_call` (xref), size 0xCD30 |
| `luaD_rawrunprotected` | `0x2551B80` | вызывается из `lua_resume`, `luaD_pcall` |
| `lua_resume` | `0x25577C0` | декомпиляция: `sub_142554FD0` + rawrunprotected + `L+0x30` |
| `lua_checkstack` | `0x254B930` | декомпиляция: `(top-base)>>4`, `stack_last`, `ci->top(+0x18)` |
| `luaD_growstack` | `0x254B8C0` | декомпиляция: пишет `L+0x80` и `ci->top` |
| `lua_tolstring` | `0x255DF40` | декомпиляция: `base L+0x78`, `top L+0x80`, `tt +0xC == 5` |
| `luaO_nilobject` | `0x67DBCA8` | `&unk_1467DBCA8` в декомпиляции |

## 10. Живой клиент: L найден, вызов не дошёл

### Скан подтвердился на двух бинарях
- Studio: 3 `lua_State` с `G == L+0x90`, `base == top`.
- Клиент 0.748 (pid 992, place 920587237): `L = 0x1b28b8060d0`, `G = L+0x90 = 0x1b28b806160`, `top = base = 0x1b288a5fd70`, `stack_last = 0x1b288a5ffe0`.

### Что уже лежит на стеке
`TValue print` (tt=7) взят из узла `0x1b28ada8df0` (closure `0x1b28b8977a0`), `TString "hi"` = `0x1b28bd61510`.
Оба записаны в `top`, `L->top = base+0x20` — состояние готово к `luaD_call(L, base, 0)`.

### Два способа вызова и оба упёрлись
1. `CreateRemoteThread` + шеллкод в `VirtualAllocEx`: поток создался (`thread=210`), но **не выполнился** — `L->top` остался `base+0x20`, `nCcalls = 0`. Ровно то, что уже записано в `HYPERION.md`: код в приватной странице не запускается.
2. `blox-inject attach --method map-inline --export BloxExec`: `thread: no thread accepted the inline payload (threads tried: 1)` — живого потока, который можно увести, не нашлось.

Клиент после этого умер (проверено `Get-Process`). Инжект в живого клиента пока не доводит до вызова.

### Что осталось непроверенным
- `sub_142576D60` похож на `luaD_pcall` (сохраняет `top@0x80`, `ci@0x58`, `nCcalls@0x30`), но xref на него **пуст** — вызов через GOT, значит `luau_load` по нему не найти.
- `luau_load` не найден: нет ни imm `0x61754C1B`, ни `mov byte ptr [reg], 8` (tt пишется как 9).

## 11. `map-hijack` — рабочий канал, Luau-вызов пока валит клиента

### Что подтверждено на живом клиенте
`blox-inject attach --method map-hijack --dll <dll>` доводит до `DllMain` на **существующем** потоке (`tid` в логе), инжект возвращает `ok:true` за ~300-860 мс, клиент после **одного** инжекта жив.
`CreateRemoteThread` в приватной странице — **не выполняется** (302: поток создан, `L->top`/`nCcalls` не изменились).

### Скан работает изнутри процесса
DLL, читающая через `ReadProcessMemory(GetCurrentProcess(), ...)`, находит всё:
```
L=2d98c2160d0  base=top=2d98c297d70  stack_last=2d98c297fe0
printNode=2d984728290 (val=2d99b61fb50, tt=7)
hi TString=2d98c381510
```
Прямое чтение (`buf[i]`, `__try/__except`) **валит клиента** — только `ReadProcessMemory`.
Поиск `print` по **первому** `TString` даёт `node=0`; правильный фильтр — `key.tt==5 && val.tt==7 && str(key)=="print"`.

### Блокер: вызов
| вызов | адрес | результат |
|---|---|---|
| `luaD_call` напрямую | `0x2551C90` | клиент умер на входе |
| `luaD_rawrunprotected(L, Guarded, &ctx)` | `0x2551B80` | клиент умер **до** входа в `Guarded` |

RVA проверены по дампу IDA. Файл на диске зашифрован (`.text` по offset — мусор), так что сверка только по дампу.
`luaD_call` вызывается **только** из `luau_execute` (`0x259B710`) — это внутренняя функция VM, ей нужен живой `CallInfo`-контекст, а не `base_ci`.

Вывод: нужен `lua_pcall`/`luau_load` (lapi-уровень, сам создаёт `ci` и ловит ошибки), а не `luaD_call`.
### Дополнение (run 22, вечер): три способа вызова, все три валят клиента

Контекст перед вызовом был корректный: `ci == L+0x20` (base_ci), `nCcalls=0`, `base == top`, `stack_last - base = 0x270`, `print`-TValue с `tt=7`.

| способ | адрес | что видно в логе | итог |
|---|---|---|---|
| `luaD_call(L, base, 0)` | `0x2551C90` | `calling luaD_call`, дальше тишина | смерть |
| `luaD_rawrunprotected(L, fn, ud)` | `0x2551B80` | `calling rawrunprotected`, `fn` не вошёл | смерть |
| `luaD_pcall(L, fn, ud, top, 0)` | `0x2576D60` | `calling luaD_pcall`, `fn` не вошёл | смерть |

Дизасм дампа подтверждает RVA:
```
142551c90  mov [rsp+arg_8], rbx / movzx eax, word ptr [rcx+30h] / inc ax / mov [rcx+30h], ax / cmp ax, 0C8h
142551b80  mov [rsp+arg_0], rcx / mov rax, rdx / mov rdx, r8 / call cs:off_146439D40
```
`rawrunprotected` уходит в **GOT** (`off_146439D40`), поэтому переданный `fn` не вызывается и SEH не срабатывает.

Статический поиск `luau_load` по строкам `attempt to call` / `.lua` / `cannot resume` дал **ноль xref** — Hyperion не оставляет статических ссылок на строки, путь закрыт так же, как с `luaD_pcall`.

Клиенты, погибшие в run 22: `17312` (14:42:45), `6820` (после инжекта), `1236` (после второго инжекта), `13728` (на `rawrunprotected`), `15048` (на `luaD_pcall`). Ни один не убит вручную.

## 12. Run 23: новые потоки мертвы, код исполняется только hijack-ом

Проверено на `version-2c6fd5e09aaf4cfa`, клиенты запускались свои, ни один не убит вручную.

### 12.1 `CreateThread` изнутри процесса не запускается
`DllMain` -> `CreateThread(Worker)`: `CreateThread` вернул `handle=0x1F14`, `GetLastError=0`, но `Worker` **не вошёл** (в логе нет `worker start`). Клиент после этого жив.
`CreateRemoteThread` тоже мёртв. Вывод: Hyperion убивает любой новый поток до первой инструкции, внутренний или внешний.

### 12.2 `VirtualProtect` на `.text` запрещён
`VirtualProtect(luau_execute, 14, PAGE_EXECUTE_READWRITE, &old)` -> `FALSE`, `GetLastError=5` (ACCESS_DENIED). Клиент жив.
Значит inline-хук `luau_execute` (0x259B710) записью в `.text` невозможен: страница не переводится в RW.
Патч `0xFF 0x25 + addr64` не записан, хук не встал.

### 12.3 `map-inline` доводит код до выполнения, но точка плохая
`blox-inject attach --pid 11144 --dll bloxworker.dll --method map-inline --export Enter --json` вернул:
```
{"ok":true,"pid":11144,"method":"map-inline","base":"0x22753f50000",
 "note":"probe export Enter called once on ntdll.dll+0x8477f tid=18892 (no pipe expected)"}
```
Экспорт `Enter` **вызван на живом потоке** — код в mapped-образе исполняется, loader lock не мешает.
Но поток был в `ntdll.dll+0x8477f` (syscall/alert-путь), подмена RIP там ломает возврат ядра, и клиент умирает.
`HijackScore` в `injector/inject.cpp:337` возвращает `-1` для ntdll, и бинарь `blox-inject.exe` новее правки, но ntdll всё равно попал в кандидаты — фильтр надо проверять отдельно (лог score добавить).

### 12.4 Что это значит для exec
Канал доставки кода рабочий: `map-inline` -> экспорт на существующем потоке. Блокирует не доставка, а выбор потока и `luaD_call` под loader lock.
Следующий шаг: `HijackScore` сузить до `robloxplayerbeta` (score 3) и логировать score/tid/модуль каждого кандидата, чтобы видеть, кого именно берём.

### 12.5 APC: 68 поставлено, 0 сработало
`bloxapc.dll` в `DllMain` перечисляет потоки процесса и вызывает `QueueUserAPC(ApcFn, th, 0)` на каждый:
```
dllmain attach tid=8200, queueing APCs
threads=68 apc_queued=68
```
За 110 с наблюдения **ни одного** `APC FIRED` — ни один поток не вошёл в alertable wait (или Hyperion снимает чужие APC). Клиент жив.
Вывод: `NtQueueApcThread`/`QueueUserAPC` в этом билде не доставляет код.

### 12.6 `map-inline` повторно берёт ntdll и убивает клиента
После ужесточения `inject.cpp:1095` до `if (score < 3) continue;` (только потоки внутри `RobloxPlayerBeta`) и пересборки (`exe 15:25:26`):
```
{"ok":true,"method":"map-inline","note":"probe export Enter called once on ntdll.dll+0x84705 tid=10228"}
alive-after: False
```
`inline_log.txt` пуст: экспорт `Enter` до `Log` не дошёл либо не вызывался вовсе — `note` строится по `Sleep(300)` и **не является** подтверждением исполнения.
`HijackScore` для `ntdll.dll` возвращает `-1`, `ModuleNameOf` для тех же `mods` печатает `ntdll.dll` — значит поток выбран не веткой 1070-1143 либо `mods` в момент скоринга ещё не содержал ntdll. Разбирать отдельно: добавить в лог `score/tid/модуль` каждого кандидата.

### 12.7 Сводка run 23
| способ | результат |
|---|---|
| `map-hijack` -> `DllMain` | **работает**, код исполняется, клиент жив |
| `CreateThread` внутри | handle есть, поток не стартует |
| `CreateRemoteThread` | не стартует |
| `QueueUserAPC` x68 | 0 срабатываний за 110 с |
| `VirtualProtect` на `.text` | ACCESS_DENIED (5) |
| `map-inline` -> экспорт | берёт поток в ntdll, клиент умирает, лог пуст |

Единственный достоверно исполняющий код канал — `map-hijack`/`DllMain`, то есть под loader lock.

## 13. Run 24: сисколл снял стену, `luau_execute` хукнут, `luaD_call` вернулся

### 13.1 Гипотеза про user-mode хуки подтверждена
Сравнение `ntdll` в целевом процессе с чистым `ntdll` своего процесса (`%TEMP%\ntdllcmp.cpp`, лог ниже):
```
NtProtectVirtualMemory+0x162480  *** DIFFERS ***  E9 51 E8 E8 FF   JMP rel32
NtCreateThreadEx+0x163390        *** DIFFERS ***  E9 01 DB E8 FF   JMP rel32
NtAllocateVirtualMemory+0x161d80 *** DIFFERS ***  E9 11 F0 E8 FF   JMP rel32
NtTestAlert+0x1654d0             SAME             4C 8B D1 B8 D3 01 00 00
NtQueueApcThread+0x162320        SAME             4C 8B D1 B8 45 00 00 00
kernelbase!VirtualProtect        SAME
```
SSN из чистых стабов: `NtProtectVirtualMemory=0x50`, `NtCreateThreadEx=0xC9`, `NtTestAlert=0x1D3`, `NtQueueApcThread=0x45`, `NtAllocateVirtualMemory=0x18`.
Итог: `CreateThread`-запрет, `ACCESS_DENIED` на `VirtualProtect` и мёртвые APC — это **user-mode хуки Hyperion**, а не ядро.

### 13.2 Прямой сисколл проходит
Стаб `mov r10,rcx; mov eax,50h; syscall; ret` (`%TEMP%\sc.asm`, `NtProtectSC`) из mapped-образа, вызов на `luau_execute`:
```
NtProtectSC proto=0x40 status=0xc000004e old=0x1   PAGE_EXECUTE_READWRITE -> отказано
NtProtectSC proto=0x4  status=0xc000004e old=0x1   PAGE_READWRITE -> отказано
NtProtectSC proto=0x80 status=0x0        old=0x20  PAGE_EXECUTE_WRITECOPY -> ПРИНЯТ
PROTECT CHANGED with proto=0x80
inline hook INSTALLED on luau_execute
```
Страница `luau_execute`: base `RobloxPlayerBeta.exe+0x259b000`, size `0xf000`, `state=MEM_COMMIT`, `protect=PAGE_EXECUTE_READ`, `type=MEM_MAPPED (0x40000)`, `alloc_prot=PAGE_EXECUTE_WRITECOPY (0x80)`.
Именно `0x80` проходит, потому что секция создана как executable writable-copy; RWX и RW на ней запрещены.

### 13.3 Детур вошёл на живом Luau-потоке, `luaD_call` вернулся
`bloxsys.dll`, `map-hijack` -> `DllMain` -> сисколл -> патч `0xFF 0x25 + DetourStub` в `luau_execute` -> клиент сам входит в детур:
```
detour L=0000017E18500A10 tid=17992 top=0000017E1C60B510 sl=17e1c60b720
calling luaD_call from live luau thread
luaD_call returned
hook removed
```
`luaD_call` из **родного** Luau-потока **не падает** — в отличие от вызова с hijacked-потока. Гипотеза «Luau не потокобезопасен» подтверждена.
Клиент после этого умер: `luaD_call` оставил `L->ci` на фрейме `print`, и оригинальный `luau_execute` продолжил с чужим `ci`.

### 13.4 Восстановление `ci`/`nCcalls` нестабильно
Добавлено сохранение/восстановление `ci (+0x58)`, `top (+0x80)`, `nCcalls (+0x30)`, `baseCcalls (+0x32)` вокруг вызова. Второй прогон:
```
detour L=000002479E0B1160 tid=11996 top=00000247A19F5970 sl=247a19f5b80
saved ci=247a1424768 top=247a19f5970 nCcalls=1
calling luaD_call from live luau thread
(тишина, клиент умер)
```
То есть с `nCcalls=1` вызов падает внутри, а на первом прогоне (`nCcalls` не логировался) вернулся. Вывод не попал ни в один `Player_*.log` — `print` в Roblox пишет в консоль, не в FLog, так что подтверждения вывода пока нет.

### 13.5 Что осталось
- Вызов на входе `luau_execute` пишет в `L->top`, который занят аргументами текущего фрейма. Нужна точка, где стек свободен: детур на выходе, либо вызов через `luaD_pcall` (сам восстанавливает `ci`/`top`), либо отдельный «пустой» фрейм.
- Вывод `print` не подтверждён. Нужен свой C-приёмник или перехват `stdout`/`LogService`.
## 15. Run 25: exec в живом клиенте получен, но патч `.text` детектится

### 15.1 Что сделано и чем подтверждено

1. **Поиск объектов вынесен ИЗ процесса.** `%TEMP%\scanx.cpp` → `scanx.exe <pid>` читает чужой адрес через
   `ReadProcessMemory` и находит: TValue функции рядом с TString `"print"`, TValue функции рядом с TString `"tick"`,
   и TString с данными `"hi"` (тег `TString` — байт по `+0x8`, НЕ `+0xC`; `+0x14` длина, `+0x18` данные).
   Полный проход ~2.3 ГБ за **8 с**, клиент при этом жив (в отличие от скана внутри `DllMain`: тот валил клиент за 1–3 мин).
   Результат пишется в `%TEMP%\nodes.txt` (три адреса в десятичном виде).
   Строки `"hi"` в куче клиента нет — она не интернирована, поэтому в тестах вместо неё использовался `tick`.

2. **`exec` в живой VM подтверждён.** `bloxsys5.dll`: детур `luau_execute` вызывает `luaD_call(L, tick, 1)`.
   Лог `sys5_log.txt`:
   ```
   hit#1 tid=3988 L=000002A9B2EB30E0 ci=2a9b8925cd8 top=2b61f4a5560 sl=2b61f4a5b60 nc=1 room=1536
   calling tick via luaD_call
   luaD_call returned
   result tt=3 value=1795884665.800093
   state restored
   ```
   `tt=3` — TNUMBER, значение — юникс-тайм. Код **исполнился внутри Luau игрового клиента** и вернул значение,
   которое прочитано обратно. Это первый настоящий exec, а не «вызов вернулся».

3. **Найден баг стаба.** В `sc.asm` `rcx` (первый аргумент, `lua_State*`) лежит на `[rsp+48h]`, а код читал `[rsp+50h]` —
   это `rax`. Исправлено; `OnHit` теперь получает настоящий `L`.

4. **Трамплин.** Вход `luau_execute` — целые инструкции ровно на 24 байта:
   ```
   48 89 4C 24 08              mov  [rsp+8], rcx
   55                          push rbp
   56                          push rsi
   41 54                       push r12
   48 8D AC 24 10 FD FF FF     lea  rbp, [rsp-0x2F0]
   48 81 EC F0 03 00 00        sub  rsp, 0x3F0
   ```
   Патч на 14 байт резал `lea` пополам и поэтому не мог быть восстановлен корректно. Рабочая схема: патч **24 байта**
   (`FF 25 00 00 00 00` + адрес + `90`×10), трамплин = эти же 24 байта + `jmp [rip+0]` на `entry+24`,
   `jmp` из стаба идёт в трамплин, а не в патченный вход. Трамплин живёт в `.data` нашей DLL, которой мы сами выдали
   `PAGE_EXECUTE_READWRITE` через `NtProtectSC`.

### 15.2 Что НЕ работает: сам факт записи в `.text`

| Вариант | Что делает детур | Время жизни клиента |
|---|---|---|
| контроль, без инжекта | — | **180 с и далее, жив** |
| `bloxsys7` | ничего (`g_hits++`), трамплин, патч остаётся | жив 100 с, мёртв к 120 с |
| `bloxsys8` | на первом хите возвращает исходные 24 байта | **мёртв < 20 с** |
| `bloxsys5` | `luaD_call(tick)` + откат состояния | exec получен, мёртв после форварда |

Вывод: убивает не логика детура и не трамплин (чистый форвард отработал 100 с и клиент не завис), а сама
**модификация страницы `luau_execute`**. Откат байтов ускоряет смерть — второй `NtProtectVirtualMemory` по той же
странице, судя по всему, и есть триггер. Страница `luau_execute`: `MEM_MAPPED`, `alloc_prot=PAGE_EXECUTE_WRITECOPY`;
после нашей записи она становится приватной COW-копией, и это отличимо от оригинального image-section.

Принимаемая протекция — **только `0x80` (`PAGE_EXECUTE_WRITECOPY`)**; `0x40` (RWX), `0x04` (RW), `0x20` возвращают
`STATUS_INVALID_PAGE_PROTECTION (0xC000004E)`.

### 15.3 Следующий заход — без единой записи в `.text`

1. **Hardware breakpoint + VEH.** `DR0 = luau_execute`, `DR7` execute-break, обработчик — `AddVectoredExceptionHandler`
   в нашей DLL. Код игры не меняется вообще, страница не трогается. Ловим первый же вход, делаем `luaD_call`,
   снимаем `DR7` на этом потоке. Ставить `DR` надо на конкретный поток (`SetThreadContext` того, кто в Luau),
   а не глобально.
2. **Хук через Closure.** У C-функции в Luau указатель `lua_CFunction` лежит в куче (`Closure`), а не в коде.
   Подмена `c.f` у часто вызываемой глобальной функции (`task.wait`, `warn`, `print`) даёт исполнение на настоящем
   Luau-потоке **без патча кода**. Требует точного смещения `c.f` в `Closure` — искать по TValue функции из `scanx`.
3. **`luau_load` / `luau_compile` RVA** всё ещё неизвестны: сейчас можно вызвать только существующую C-функцию,
   а не произвольный скрипт. Искать в IDA по якорям `%s:%d:` / `attempt to call`.

### 15.4 Что осталось верным из прошлых выводов

- `CreateRemoteThread`, внутренний `CreateThread`, APC — мертвы (APC: 68 поставлено, 0 сработало).
- `luaD_call` обязан идти с настоящего Luau-потока (`nCcalls=1`).
- Свободное место под `L->top` в момент входа в `luau_execute` — всего **416–1776 байт**; меньше `LUA_MINSTACK` (20 слотов)
  плюс запас, поэтому вызов надо делать только когда `sl - top >= 0x800`, иначе `luaD_growstack` переносит стек и
  сохранённые `ci`/`top` протухают — это и был краш в `bloxsys6`.
- Гиперон хукает user-mode стабы `ntdll` (`NtProtectVirtualMemory`, `NtCreateThreadEx`, `NtAllocateVirtualMemory`),
  но `NtTestAlert`, `NtQueueApcThread` чистые; собственный сисколл-стаб работает.
## 16. Run 26: DR0 отпадает, но образ НЕ палится — палится хук

### 16.1 Hardware breakpoint (DR0 + VEH) — закрыт

`bloxdr.dll`: `Dr0 = luau_execute`, `Dr7 |= 1`, VEH на `EXCEPTION_SINGLE_STEP`, в обработчике `luaD_call`.
Ни одной записи в `.text`.

- Массовая установка на 61 поток из `DllMain` → клиент мёртв за **< 20 с**, ни одного хита.
- Установка на **3 потока** с `RIP` внутри модуля → жив 120 с, мёртв к 140 с, тоже **0 хитов**.
- При снятии контекста вскрылось главное: у потока **уже стояли** `Dr0=0x7ffae220a210`, `Dr7=0x455`
  (включены L0–L3). Hyperion держит **все четыре** debug-регистра под собственную защиту.
  Любая наша запись в `DR0..DR7` ломает его механизм — отсюда и смерть без хита.

Вывод: hardware breakpoints на этом билде непригодны. Не «может быть заметят», а «регистры уже заняты».

### 16.2 Что НЕ детектится: сам ручной маппинг

Контрольный опыт, `bloxnoop.dll` (пустой `DllMain`, один лог, ничего больше), тот же `map-hijack`:

| DLL | что делает | время жизни |
|---|---|---|
| `bloxnoop.dll` | ничего | **300 с, жив** (проверка каждые 20 с, дальше не гоняли) |
| `bloxsys7.dll` | патч 24 байта + чистый форвард | 100 с, мёртв к 120 с |
| `bloxsys8.dll` | патч + откат байтов на первом хите | мёртв < 20 с |
| `bloxdr.dll` | DR0 на 3 потока | 120 с, мёртв к 140 с |

То есть образ вне `PEB`-списка модулей Hyperion не смущает минимум 5 минут. Убивает конкретное
**вмешательство**: изменённая страница кода или занятые debug-регистры. Проверка периодическая — окно
примерно 100–140 с, поэтому «прожил 30 с» ничего не доказывает.

### 16.3 Closure-хук: подход верный, лэйаут пока не найден

Идея: у C-функции Luau указатель `lua_CFunction` лежит в куче (`Closure`), а не в коде. Подмена `c.f`
даёт исполнение на настоящем Luau-потоке без патча `.text` и без DR — то, что осталось.

Что уже есть: `%TEMP%\closure2.py` находит TString по содержимому (`+0x8` тег, `+0x14` длина, `+0x18` данные)
и умеет искать указатель на неё по всей куче. Чего нет: **точного лэйаута `Closure`** в этом билде.

Отрицательный результат, который надо зафиксировать: пара `[TValue tt=7][TValue tt=5 "print"]`, которую находит
`scanx`, — **не** `[функция][имя]`. `gc` из этого TValue не имеет `GCObject`-заголовка
(`tt` по `+0x8` там не 7), то есть это не `Closure`, а фрагмент чего-то другого. Дамп `gc` (0x60 байт) даёт
повторяющийся блок 0x30 с модульными указателями на `+0x28`/`+0x58` — похоже на узлы таблицы, а не на замыкание.
Все прошлые «TValue print» были мусором по этой же причине.

### 16.4 Порядок следующего захода

1. **Лэйаут `Closure` — из IDA, не угадыванием.** В `lua_newstate` / `luaF_newCclosure` искать запись `env` и `c.f`;
   сверить с дампом живой памяти. Без этого closure-хук — лотерея с падением клиента.
2. **Триггер — самая горячая C-функция**, которую зовёт сам игровой скрипт (`task.wait`, `tick`, `warn`),
   а не `print`: нужен вход каждые миллисекунды, чтобы не ждать.
3. Наша подмена обязана быть **прозрачной**: `return orig(L)` после полезной работы, иначе игровые скрипты
   получат `nil` вместо числа и положат игру.
4. Критерий стабильности — **300+ с** с активным хуком (эталон — `bloxnoop`), а не 30.
## 17. Run 27: лэйаут Closure из IDA, и он же — тупик

### 17.1 Лэйаут получен дизасмом, не угадыванием

`luaD_call` (0x2551C90), сайт вызова C-замыкания:

```
1425522fb  cmp  byte ptr [rsi+6], 0     ; isC
1425522ff  jnz  loc_1425523CD
14255230c  mov  rdx, [rsi+18h]         ; cl->l.p (Proto*) для Lua-замыкания
142551fa6  movzx eax, byte ptr [rsi+3] ; cl->stacksize
1425523cd  mov  rax, [rsi+28h]         ; cl->c.f
1425523d1  mov  rcx, rbx               ; L
1425523d4  call ...                    ; вызов C-функции
```

Итог по `Closure` в `version-2c6fd5e09aaf4cfa`: `+0x01` tt (=7), `+0x03` stacksize, `+0x06` isC,
`+0x18` `Proto*` (L-замыкание), **`+0x28` `c.f`** (C-замыкание). От `TValue` (tt=7) до `Closure*` — один
разыменованный указатель: `clos = *(u64*)tvalue`. Это подтвердилось и дампом живой памяти (у найденных
объектов `+1 = 7`, `+6 = 1`, `+0x28` — адрес в `.text` модуля).

### 17.2 Подмена c.f: клиент убивают за ~40 с, ни разу не вызвав подмену

A/B на одном и том же коде (`bloxnoopw.dll` против `bloxbare.dll`), разница ровно в одном: что записано
в `c.f`. Все 8 замыканий — `warn`/`typeof`/`game`/`Instance`/`workspace`, все записи `ok=1`, read-back совпал.

| что записали | клиент |
|---|---|
| обратно тот же `c.f` (no-op) | **жив 120 с**, проверка каждые 12 с |
| адрес своего стаба `return 0` | **мёртв между 36 и 48 с** |
| адрес своего стаба с вызовом `orig` | мёртв < 5 с |

Ключевое: в варианте со стабом счётчики `g_hits[8]` в памяти нашей DLL читались снаружи каждые 12 с и
остались **нулями** — то есть ни одно подменённое замыкание не вызывалось, наш код не исполнялся вообще.
Писал их адрес в `c.f`, и через полминуты клиента не стало.

Доказательство, что это не падение: дампов WER нет. Ключ
`HKCU\...\Windows Error Reporting\LocalDumps\RobloxPlayerBeta.exe` включён (DumpType=2, папка `<dumps>`),
и в ней **ни одного дампа RobloxPlayerBeta** за все сегодняшние смерти. Процесс молча `TerminateProcess`-ят —
это реакция Hyperion, а не креш.

Плюс контроль, который уже был: `bloxnoop.dll` (пустой `DllMain`) живёт **300 с**. Ручной маппинг и наш код в
адресном пространстве сами по себе не наказуемы. Наказуемо — изменённый указатель в объекте VM.

Вывод: Hyperion проверяет содержимое кучи VM (как минимум указатели `c.f` замыканий), причём сканом, а не в
момент вызова. Окно — десятки секунд, поэтому «выжил 30 с» снова ничего не значит.

### 17.3 Побочный, но важный факт про сканер

`closcan` находит ~9800 пар `[TValue tt=7][TValue tt=5 "имя"]` и валидирует замыкание структурно
(`+6 == 1`, `+0x28` в `.text`). Но подменённые `typeof`/`warn` за 36 с **ни разу не вызвались**, хотя `typeof`
в клиенте зовётся постоянно. Значит пары берутся из чужой/неживой VM (CoreScripts-состояние), а не из той,
где крутится игра. Привязка «имя рядом с TValue» — по-прежнему не доказательство принадлежности.

### 17.4 Что осталось

Три способа исполнения закрыты фактически: патч `.text` (~100–140 с), debug-регистры (заняты Hyperion),
`c.f` замыканий (~40 с, сканом). Не тронуто и не проверено:

1. **Перехват потока, который уже внутри `luau_execute`** — без записи в код, без DR, без правки объектов VM.
   В `luau_execute` после пролога `L` лежит по `[rsp+0x410]` (пролог: `mov [rsp+8],rcx; push rbp/rsi/r12;
   lea rbp,[rsp-0x2F0]; sub rsp,0x3F0`), то есть `L` восстанавливается из контекста прерванного потока.
   Задача сводится к: снять контекст, подменить `RIP/RSP` на свой стаб, выполнить `luaD_call`, восстановить
   контекст через `SetThreadContext`. Нужен `resume`-стаб на MASM, потому что в x64 MSVC нет инлайн-ассемблера.
2. Создать **свой** `lua_newstate` (RVA 0x255A2D0) внутри клиента и гонять скрипты в отдельной VM —
   докажет, что Luau в клиенте исполняет наш код, но не даст доступа к игре.
3. Ничего не менять вообще: раз `map-hijack` с пустой DLL живёт 300 с, а исполнение в чужой VM ловится,
   вопрос уже не в «как выполнить код», а в том, **что именно Hyperion считает инвариантом**.

## 14. Тупики, которые уже пройдены

- `FakeDataModel`, `TaskScheduler`, `VisualEngine` по RVA `0x8E14768`, `0x8DA7B58`, `0x8896E18` — **нули** и в живом процессе, и в `merged.bin`; вокруг `0x8E14768` ±0x100 байт тоже все нули. Либо RVA не для этого билда, либо глобалы создаются не там.
- Строка `unordered_map/set too long` в процессе есть (16 вхождений), но она стандартная для MSVC STL и встречается в системных DLL — как якорь не годится без xref внутри Hyperion-региона.
- `E8`-скан вызовов `luaD_pcall` / `luaD_protectedparser` бесполезен: вызовы идут через SEH-обёртку (`luaD_rawrunprotected`, RVA `0x2551B80`) и непрямые переходы.
- `rbxoffsets.com` для этого билда отдаёт только class/field-оффсеты (1727 / 1460 / 394), Lua-функций там нет.

## 4. Порядок работ, который следует из этого

1. **Стабильность (whitelist / watcher).** Без неё любой exec бессмысленен: клиент живёт 6–7 минут и умирает.
2. **`lua_State` через `ScriptContext`.** `FakeDataModel*` → `+0x1D0` → `DataModel` → `+0x440` → `ScriptContext` → `GetLuaStateForInstance`.
3. **`luau_load` / `lua_newthread` / `lua_pcall`** — по методике из источника 4 (якоря на строках, обход call graph вручную).
4. **Полигон — Roblox Studio**: там нет Hyperion, `LoadLibrary` работает, layout Luau тот же по структуре. Сначала `print("hi")` в Studio, потом перенос в клиент.

## 5. Ссылки, которые ещё не читаны

- https://github.com/luau-lang/luau — исходники VM: `lstate.h`, `lapi.cpp`, `ldo.cpp` (эталон layout, сверять с живым дизасмом).

## 18. Thread hijack: запуск кода в живой VM (2026-11-29)

Путь, который дошёл до реального исполнения нашего кода внутри `luau_execute` без единой правки байтов кода и без DR-регистров.

### 18.1 Механизм

1. Внешний процесс (`bloxhj2.exe`) перебирает потоки клиента через `CreateToolhelp32Snapshot`, на каждом `SuspendThread` + `GetThreadContext(CONTEXT_FULL)`.
2. Кандидат — поток, чей `Rip` лежит в `base+0x259B710 .. base+0x25A8440` (`luau_execute`).
3. `L` берётся из `[rsp+0x410]`: в прологе `mov [rsp+8],rcx / push rbp / push rsi / push r12 / lea rbp,[rsp-0x2F0] / sub rsp,0x3F0`, поэтому `lua_State*` живёт в этом слоте весь кадр.
4. Пишем в DLL-глобалы `g_origRip`, `g_payloadL`, затем `ctx.Rip = dllBase+HijackStub` и `SetThreadContext`.
5. Стаб (`hijack.asm`, MASM) сохраняет `rax rcx rdx rbx rbp rsi rdi r8–r15`, `pushfq`, все `xmm0–15` (`movdqu`), выравнивает стек, зовёт `StubEnter` и `PayloadC`, восстанавливает всё и делает `ret` на исходный `RIP`.

Что подтверждено в логе: `STUB ENTER` → `PAYLOAD begin` → полный дамп `L+0x28..0x90` → поток продолжает работу (`post rip=7ffcab3856e4 (exec=0)` — уже вне VM, клиент жив).

### 18.2 CFG: почему `((fn)ptr)(...)` убивал клиента без исключения

`RobloxPlayerBeta.exe` собран с `/guard:cf`. Любой **непрямой** вызов на `luaD_call`/`luaD_rawrunprotected` из нашей DLL проходит через `__guard_check_icall_fptr`; цель не в CFG-битмапе → `FAST_FAIL_CFG_VIOLATION` → процесс умирает **мгновенно и без VEH** (наш `AddVectoredExceptionHandler` не получает ничего, поэтому в логе не было ни `VEH code`, ни `pcall status`).

Обход — тонкий MASM-тхунк, в котором компилятор не вставляет guard-проверку:

```asm
CallFn PROC            ; u64 CallFn(void *fn, u64 a, u64 b, u64 c)
    mov rax, rcx
    mov rcx, rdx
    mov rdx, r8
    mov r8, r9
    call rax
    ret
CallFn ENDP
```

Через него идут оба вызова: `CallFn(g_raw, L, CallThunk, args)` и внутри колбэка `CallFn(g_call, L, funcTv, nres)`. После этого клиент перестал умирать на вызове.

### 18.3 `SetThreadContext` применяется не всегда — и это не проверяется контекстом

`applied=1` (повторный `GetThreadContext` вернул наш `RIP`) **не означает**, что стаб исполнится. Если поток в момент `SuspendThread` стоял в ядре, при возврате в user-mode ядро восстанавливает `KTRAP_FRAME`, и правка `RIP` теряется. Наблюдалось ~1 успех из 3.

Практический вывод: единственный достоверный признак — маркер из самого payload в логе. Внешний цикл должен перезапускать клиент, если после `applied=1` маркера нет, потому что неудачный хиджак обычно уносит единственный VM-поток (дальше `thrsurvey` даёт `hitExec=0`).

### 18.4 Стек: `growstack` из-под интерпретатора — гарантированный крах

`luaD_call` проверяет `L->stack_last - L->top <= LUA_MINSTACK` и при нехватке вызывает `growstack`, который **переносит** `L->stack`/`base`/`top` в новую память. Регистры прерванного `luau_execute` при этом остаются указывать на старый буфер — поток мгновенно читает освобождённую память.

Поэтому перед вызовом: `room = *(u64*)(L+0x60) - *(u64*)(L+0x80)`, вызов занимает 2 слота (`0x20`), порог `room >= 0x1A0` (26 слотов). Меньше — payload пишет `reject: room too small` и выходит, не трогая `L->top`.

### 18.5 Layout, который подтвердился на живой памяти

| поле | смещение |
| --- | --- |
| `lua_State.tt` | `+0x01` (**не** `+0x00`) |
| `L->gt` | `+0x50` |
| `L->ci` | `+0x58` |
| `L->stack_last` | `+0x60` |
| `L->global` | `+0x68` |
| `L->stack` | `+0x70` |
| `L->base` | `+0x78` |
| `L->top` | `+0x80` |
| `TValue.tt` | `+0x0C`, размер 16 |
| `Closure.tt / stacksize / isC / c.f` | `+0x01 / +0x03 / +0x06 / +0x28` |

Отдельно: `CallInfo.func` у базового кадра равен `0`, поэтому проверка «`ci` непустой и `*ci != 0`» отбрасывает валидный `L`. А `L->gt` в этом билде — таблица на 1–2 узла, а не script globals: `print`/`tick` через неё не находятся.

`TValue` для функции синтезируется без чтения узлов таблицы: `*(u64*)tv = closureAddr; *(u32*)(tv+0x0C) = 7`. Адреса `Closure` для `print`/`tick` даёт скан кучи по `c.f` RVA (`0x58C5EB0` для `print`, `0x58BBA90` для `tick` — `closcan.exe`).

### 18.6 Что ещё важно

- `.text` на диске зашифрован Hyperion: дизасм `RobloxPlayerBeta.exe` статически даёт мусор, валиден только дамп живой памяти.
- `VEH` не видит CFG-нарушения (это `FAST_FAIL`, не исключение) и не видит `TerminateProcess` от Hyperion — отсутствие записей в логе ничего не доказывает само по себе.
- `resume rc=1` — поток был приостановлен дважды (наш `SuspendThread` + чужой), это нормально.
- После успешного `PayloadC` нельзя забывать `*(u64*)(L+0x80) = savedTop`: иначе `L->top` остаётся сдвинутым и следующий `luaD_call` пишет мимо стека.
### 18.7 Почему стаб в своей DLL перестал работать: поток убивают за RIP вне модуля

Проверено тремя контрольными прогонами на одном клиенте:

| что подставили в `RIP` | результат |
| --- | --- |
| исходный `RIP` (no-op через `SetThreadContext`) | поток жив, `post rip` в ntdll, VM работает |
| `HijackRet` в DLL (`jmp [g_origRip]`, полезной работы ноль) | поток мёртв: `post suspend failed`, VM встал |
| `HijackStub` в DLL | `hits=0`, поток мёртв, в логе ни строчки `STUB ENTER` |

То есть дело не в стабе и не в payload: сам факт `RIP` в приватной памяти убивает поток раньше, чем он успевает выполнить первую инструкцию. Гипотеза «ядро не применяет контекст, если поток был в kernel-mode» отпала: no-op проходит, а прыжок на тот же адрес вне модулей — нет.

Сам стаб при этом исправен: `stubtest.exe` (обычный процесс, `LoadLibrary` нашей DLL) зашёл в `HijackStub`, вызвал `PayloadC`, вернулся по `g_origRip=0` и упал на `0xC0000005` — ровно как должен.

Единственный успех 2026-11-28 22:52 (там `STUB ENTER` и полный payload отработали) — гонка: Hyperion не успел за 50 мс. Повторить не удалось ни разу из ~20 попыток.

### 18.8 Рабочая схема: `RIP := luaD_call` без своего кода

Вместо стаба подставляем `RIP = exeBase + 0x2551C90` (`luaD_call`) — адрес внутри подписанного модуля. Тогда наша DLL вообще не исполняется, Hyperion нечего ловить.

Подготовка (всё — запись в память, кода не касаемся):

1. `slot = L->top`; пишем туда `TValue` функции (`value = closureAddr`, `tt = 7`).
2. `L->top = slot + 0x10`.
3. `[origRsp - 8] = origRip` — наш `luaD_call` вернётся ровно туда, откуда его сняли.
4. `ctx.Rcx = L`, `ctx.Rdx = slot`, `ctx.R8 = 1`, `ctx.Rsp = origRsp - 8`, `ctx.Rip = luaD_call`; остальные регистры — как были.
5. `SetThreadContext` → `ResumeThread`.

Почему регистры можно не спасать: `luaD_call` — обычная `__fastcall`-функция, callee-saved (`rbx rbp rdi rsi r12-r15 xmm6-15`) она сохраняет сама, а caller-saved в точке перехвата интерпретатора всё равно мертвы — он и сам вызывает `luaD_call` обычным `call`.

Результат виден снаружи: после возврата читаем `slot` — `tt=3` и число означает, что `tick()` реально исполнился в VM, а не «должен был».

Грабли: `room = stack_last - top` обязателен `>= 0x1A0`. При `room=0x150` после сдвига `top` остаётся ровно `LUA_MINSTACK` (0x140), `luaD_call` вызывает `growstack`, стек переезжает, и интерпретатор возвращается в освобождённую память — клиент умирает через несколько секунд.

Контрольный прогон: `tid=7748 rip=7ff72708c239 L=2973aa8c350 room=150` → поток пережил вызов (`post rip=7ffc45ab68e7`), но клиент умер позже из-за `growstack`. С гейтом `0x1A0` — см. следующий прогон.

- https://github.com/luau-lang/luau/blob/master/VM/include/lua.h — публичный API (`lua_newthread`, `luaL_loadbuffer`, `lua_pcall`).
