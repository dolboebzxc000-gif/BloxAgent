# BloxAgent — состояние дел

Коротко: **инжектор в живой Roblox работает и доказан логами**. Пайп, протокол, GUI, MCP — работают.
Исполнитель Luau **не готов**: перехват VM-потока и безопасный откат сделаны, но вызов `luaD_call`
бросает `lua_exception` внутри самого Luau, и мы пока не знаем причину — разбирательство ниже.

## Работает (проверено артефактами)

| часть | статус | доказательство |
| --- | --- | --- |
| инжект в Roblox (`map-hijack` / `map-inline`) | работает | `blox-inject attach` → `"base":"0x..."`, пайп поднимается |
| DLL внутри клиента, VEH стоит | работает | `hijack5_log.txt`: `=== attach ===`, `veh=...`, `=== dllmain end ===` |
| перехват VM-потока (`luau_execute`) | работает | `STUB rip=...`, `applied=1 want=... got=...`, `hits=1` |
| безопасный откат после исключения | работает | `CAUGHT luau throw -> restore saved ctx`, `restored rip=...`, `alive=True` |
| протокол | работает | `ping/state/console/diagnose/shutdown`, 200 ping подряд |
| GUI (`start.ps1`) | работает | 19 тестов GUI OK |
| MCP для ИИ | работает | `agent\run_mcp.py`, 16 инструментов |
| e2e живой инжект | работает | `LIVE E2E PASS: 86 ok, 0 fail` |
| юнит-тесты | работают | 94 OK |
| стресс протокола | 34/37 | 3 фейла — обрыв клиента посреди кадра, пайп залипает (см. ниже) |
| исполнитель Luau | **нет** | `luaD_call` → `lua_exception` (`.?AVlua_exception@@`) |

## Где именно застрял исполнитель

Что сделано:

1. Найдены RVA под `version-2c6fd5e09aaf4cfa` (`0.748.0.7481526`): `luaD_call 0x2551C90`,
   `luau_execute 0x259B710..0x25A8440`, `lua_resume 0x25577C0`, `lua_checkstack 0x254B930`,
   `lua_newstate 0x255A2D0`, `luaO_nilobject 0x67DBCA8`.
2. Найден живой `lua_State` (`L`) в VM-потоке: `[rsp+0x410]` на входе в `luau_execute`.
3. Найдены глобальные `print` и `tick`: TValue в таблице глобалов, `Closure::c.f`
   `0x58C8030` / `0x58BCE90`.
4. Перехват потока через `SetThreadContext` (RIP → стаб), стаб сохраняет регистры,
   прыгает в C++ payload, тот зовёт Luau.
5. Прямой `luaD_call` (через `CallFn`, обходя CFG) **бросает** `lua_exception` — даже на `print()`
   без аргументов. Перехвачено VEH, объект исключения прочитан: RTTI `.?AVlua_exception@@`.
6. Откат контекста (полный `CONTEXT` 0x4D0) через `EXCEPTION_CONTINUE_EXECUTION` — **работает**,
   клиент остаётся жив (`alive=True`), поток возвращается на `luau_execute`.
7. `luaD_call` вызывается и **из собственного потока** внутри процесса (`CreateRemoteThread`,
   без перехвата чужого контекста) — исключение то же самое. Значит дело не в потоке и не в
   регистрах, а в самом вызове: Luau бросает `lua_exception` со `status=2` (`LUA_ERRRUN`).
8. Объект исключения разобран по смещениям: `*(ev+0x18) = L`, `*(ev+0x20) = status`,
   `*(ev+0x38) = exe+0x254FC6E` (внутри `luaD_throw`). Такой же `lua_exception` со `status=2`
   прилетает и **от самой игры** — то есть это штатный механизм ошибки Luau, а не отказ вызова.
9. Проверена гипотеза про `errorJmp`: собран защищённый путь `luaD_rawrunprotected`
   (`0x2551B80`) + свой thunk; статус вызова в лог (`pcall status`) пока не доходит —
   доставка до `L` нестабильна (см. ниже), сам вызов проверяется отдельно.


**Ревизия 30.11 (важное).** Разбор `luaD_throw` показал: `lua_exception` не хранит текст —
он пакует только `(L, status)`; сообщение лежит на стеке в `L->top-0x10` как обычный `TValue`
(`luaD_seterrorobj 0x25535EB` копирует его в `oldtop`). Сама строка: `len u32 @+0x14`,
`data @+0x18` (`+0x10` — хеш, поэтому чтение «+0x10» давало мусор).

И главное: `0x58C8030`, который `closcan` выдавал за `print`, — **не print**, а call-through
обёртка (зовёт `base[0]`, остальное в аргументы). Все прошлые «падения на `print()`» были
нормальным ответом VM на вызов строки: `luaD_call` **работает**, неверен был адрес функции.
Вывод: маппинг «имя → `c.f`» в `closcan` сдвинут, искать глобалы нужно иначе.

Что осталось: получить `status` из защищённой рамки и текст ошибки (`L->top-0x10`), затем либо
подделать окружение вызова, либо загрузить скрипт через `luau_load`. Гипотеза о «чужом потоке»
закрыта — она опровергнута пунктом 7.

## Ревизия 01.12: резолвер переписан, сигнатуры признаны мёртвыми

Главное открытие: **весь файл сигнатур был мусором**, и именно поэтому исполнитель не поднимался
дальше состояния.

- Прогнал `scripts\luau_signatures.json` по единственному дампу (`offsetlab\bin\dump\
  version-f0ea5da9412f4e35\RobloxPlayerBeta.exe.merged.bin`, 147.9 МБ, image base 0x140000000):
  пролог `luau_load` (`48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 57 41 54 ...`) даёт **50 попаданий**
  на случайные функции, «уточнённый» пролог `40 55 53 56 57 ... 48 8D AC 24` — тоже 50.
  Сигнатуры `lua_newthread`, `lua_pcall`, `lua_pushcclosure`, `lua_tolstring` — **0 попаданий**.
  Ни одна из них не описывает то, что должна.
- `build\bin\bloxagent.offsets.json` при этом вообще не содержал `patterns` (`[]`), а таблицу
  `rva` (адреса, снятые IDA с дампа) payload **не читал**. То есть резолверу нечего было резолвить,
  а всё, что уже было измерено, лежало мёртвым грузом.

Что сделано в `payload\executor.cpp`:

1. Читается `"rva"`: адрес берётся как `base + rva` и проходит три проверки — внутри модуля,
   читаемость через `VirtualQuery`, первый байт не `CC` и не ноль. Плохая запись не убивает
   резолвер, а просто игнорируется (`rva-unreadable` / `rva-stub` в логе).
2. Добавлен слот `luaD_rawrunprotected` (десятый символ).
3. `luau_load` теперь не ищется сигнатурой, а выводится из графа вызовов:
   `luaD_rawrunprotected` ← `luaD_protectedparser` ← `luau_load`. Первый отличается тем, что
   передаёт указатель парсера через `lea rdx,[rip+x]` прямо перед `call` (у `luaD_pcall` он
   приходит в регистре), второй — единственный вызывающий `luaD_protectedparser`.
   Кандидаты отдаются в `status` полями `rva_used`, `xref_calls`, `load_candidates[]`
   и строками лога `rawrun-calls`, `protectedparser`, `load-cand=0x...`.
4. `load_probe: 1` в offsets-файле разрешает автоматически принять единственного кандидата
   (для случая, когда граф дал ровно одну функцию).

5. Появился **урезанный путь исполнения**. Полный путь требует шести символов
   (`luau_load`, `lua_newthread`, `lua_pcall`, `lua_tolstring`, `lua_pushcclosure`, `lua_setglobal`),
   из которых есть только `lua_tolstring`. Теперь, если этих символов нет, но есть
   `luau_load + luaD_rawrunprotected + luaD_call + lua_tolstring`, скрипт грузится прямо
   в текущий `lua_State` и вызывается из своего thunk внутри `luaD_rawrunprotected`
   (`RawCallThunk`: closure лежит на `top-0x10`, статус возвращается как `LUA_ERRRUN`).
   В этом режиме `print` не перехватывается — результат берётся из возврата скрипта
   (`lua_tolstring` по `top-1`). Режим виден в логе строкой
   `exec: reduced path (rawrunprotected + luaD_call), print is not captured`.
   Ключ `luaD_call` добавлен в таблицу символов (индекс 10) и уже есть в offsets-файле
   как `0x2551C90`.

Сборка: `bloxagent.dll` 58368 байт,
SHA256 `EE38E950A42F157145F13969E6AF88245313FE56F607107B554A25DD741EC5C4`,
`.sig` `5CCF2EB38B2913D53C424E179A7C8D026EB80E42921D9B3C182E5990194F8DDB`.
Внутри проверены маркеры: `load-cand`, `rva-used`, `rawrun-calls`, `protectedparser`,
`load_candidates`, `reduced path`, `runtime error: status=0x`.

Живой прогон на `version-2c6fd5e09aaf4cfa` (инжект 03:00, `status` 03:06) дал
`protocol error: поток закрыт после 0 из 4 байт` — пайп умер вместе с клиентом, ответа нет.
Событий краша в журнале Windows нет. То есть первый блин: либо скан `.text` под Hyperion
роняет клиент, либо Byfron снимает процесс сам. Разбирать надо по шагам: сначала `status`
без discovery (`luaD_rawrunprotected` убрать из `rva`), потом с ним.

Следующий шаг: живой прогон по шагам — снять `status` без discovery, затем с ним, взять
`load_candidates`, проверить кандидата `exec` и зафиксировать RVA уже как факт.

Доставка внутрь (пункты 7-9) упирается в другое: поток `luau_execute` живёт только пока клиент
реально в игре, а `SuspendThread` по всем потокам в цикле (30 проходов) **убивает клиент** —
сканировать нужно один раз, сразу после инжекта, либо брать `L` из `global_State.mainthread`.

## Известные ограничения

- **Повторный инжект в один процесс** роняет клиент (несколько manual map подряд).
- **Обрыв клиента посреди кадра** (`proto_stress`) оставляет пайп занятым: следующий коннект
  получает `ERROR_PIPE_BUSY` (231). Воспроизводится 3 из 37 проверок.
- Hyperion/Byfron: инжект проходит на текущем билде, но обход не «вечный» — см. `docs\HYPERION.md`.

## Как запустить

```powershell
cd <repo>
.\start.ps1              # дашборд в браузере, Roblox подхватится сам
```

Или: `build\bin\blox-inject.exe attach --process RobloxPlayerBeta.exe --method map-inline --dll build\bin\bloxagent.dll`,
дальше `python agent\run_cli.py status`.

## Тесты

```powershell
cd <repo>
$env:PYTHONPATH="$PWD\agent"
python -m unittest discover -s agent\tests -t agent     # 94 OK
python agent\e2e_live.py                                  # 86 ok
python integration\proto_stress.py                        # 34/37
python -m unittest integration.test_gui_server            # 19 OK
```