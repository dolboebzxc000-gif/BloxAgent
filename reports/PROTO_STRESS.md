# PROTO_STRESS - стресс-тест пайпа BloxAgent

Сгенерировано `integration/proto_stress.py`. Цель - свой `notepad.exe`, метод `manual`, Roblox не использовался.

## 1. Окружение

| что | значение |
| --- | --- |
| время | `2026-11-27 07:16:31` |
| pid цели | `1728` |
| DLL | `<repo>\build\bin\bloxagent.dll` |
| sha256 DLL | `fd1aa77a48bced15b0e2d59617645e0e80fe1da594aa3b3fa1118fe640974eb8` |
| инжектор | `<repo>\build\bin\blox-inject.exe` |
| sha256 инжектора | `e0495e63cd9d24a95091c4f679e39a67365b19beb45d50403b2951dbfc325d4d` |
| метод | `manual` |
| attach, мс | `0` |
| база образа | `0x2081ff20000` |
| python | `3.12.10` |
| время прогона, с | `4.6` |

## 2. Чек-лист

Проверок: 43, прошло: 42, провалилось: 1.

| проверка | результат | детали |
| --- | --- | --- |
| attach: ok, pid совпал | OK | base='0x2081ff20000', 0 мс |
| пайп поднялся после attach | OK | \\.\pipe\BloxAgent.1728 |
| ping: pong=true, pid и version на месте | OK | pid=1728 version='1.0.0' |
| 200 ping в одном соединении без разрыва | OK | n=200 |
| 10 кадров одним write: 10 ответов в том же порядке | OK | id: [201, 202, 203, 204, 205, 206, 207, 208, 209, 210], 2.56 мс |
| после bad_request сервер не сбился с границы кадра | OK | ok=false id=0 error='bad_request: malformed json object' stage='request' -> ok=true id=211, ключи: arch,id,ok,pid,pong,uptime_ms,version |
| второй клиент получает busy, а не висит | OK | CreateFile \\.\pipe\BloxAgent.1728: winerror=231 за 819 мс |
| первый клиент жив после busy | OK | 0.67 мс |
| state: модулей столько же во всех 50 ответах | OK | модулей=39, вариантов=1 |
| state: размер кадра не скачет | OK | 3081..3081 байт (разница только из-за разрядности uptime_ms) |
| state: executor.ready=false на notepad | OK | reason='game_module_not_found' |
| state: module_found=false на notepad | OK | game=None |
| console(limit=200) после clear = 0 строк | OK | строк=0, кадр=31 байт, 0.27 мс |
| console(limit=1) на пустом = 0 строк | OK | [] |
| console(limit=0) отвергнут кодом bad_request | OK | error='bad_request: limit must be within 1..512' |
| console(limit=513) отвергнут кодом bad_request | OK | error='bad_request: limit must be within 1..512' |
| console без limit = 200 по умолчанию | OK | [] |
| лог забит: 520/520 подключений прошли | OK | 0.5 c |
| console(limit=512) на забитом = 512 строк | OK | строк=512, кадр=28702 байт, 1.47 мс |
| кольцо отдаёт свежие записи, а не мусор | OK | все text=client connected, t и level на месте |
| console(limit=1) на забитом = 1 строка | OK | 1 строк |
| console(limit=200) на забитом = 200 строк | OK | 200 строк |
| console без limit на забитом = 200 строк | OK | 200 строк |
| злой кадр "длина 0": агент отвечает | OK | ok=false id=0 error='bad_request: malformed json object' stage='request'; pong в том же соединении, 0.33 мс |
| злой кадр "длина 17 МиБ (> 16 МиБ)": агент отвечает | OK | ok=false id=0 error='bad_request: frame exceeds 16 MiB' stage='request'; pong после переподключения, 0.65 мс |
| злой кадр "невалидный JSON": агент отвечает | OK | ok=false id=0 error='bad_request: malformed json object' stage='request'; pong в том же соединении, 0.42 мс |
| unknown_cmd вернул id=5 | OK | id=5 |
| злой кадр "неизвестный cmd": агент отвечает | OK | ok=false id=5 error='unknown_cmd: nope' stage='request'; pong в том же соединении, 0.40 мс |
| злой кадр "id строкой": агент отвечает | OK | ok=true id=0, ключи: arch,id,ok,pid,pong,uptime_ms,version; pong в том же соединении, 0.24 мс |
| злой кадр "id null": агент отвечает | OK | ok=true id=0, ключи: arch,id,ok,pid,pong,uptime_ms,version; pong в том же соединении, 0.23 мс |
| ответ на обрезанный cmd остаётся UTF-8 JSON | **FAIL** | тело ответа не декодируется: 'utf-8' codec can't decode byte 0xd0 in position 71: invalid continuation byte |
| злой кадр "cmd 40 байт кириллицей": агент отвечает | OK | не JSON ('utf-8' codec can't decode byte 0xd0 in position 71: invalid continuation byte): b'{"id":3,"ok":false,"error":"unknown_cmd: \xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0","stage'; pong после переподключения, 0.88 мс |
| злой кадр "100 КБ вложенности, глубина 20": агент отвечает | OK | ok=true id=1, ключи: arch,id,ok,pid,pong,uptime_ms,version; pong в том же соединении, 0.36 мс |
| злой кадр "100 КБ вложенности, глубина 60": агент отвечает | OK | ok=false id=0 error='bad_request: malformed json object' stage='request'; pong в том же соединении, 0.32 мс |
| злой кадр "ровно 16 МиБ": агент отвечает | OK | ok=true id=9, ключи: arch,id,ok,pid,pong,uptime_ms,version; pong в том же соединении, 0.95 мс |
| полукадр (заголовок 64 + 20 байт) и обрыв: снова принимает | OK | сервер вернулся в accept за 1 мс, pong 0.37 мс |
| 5 x connect+close: агент жив | OK | сбоев подключения=0, pong 0.34 мс |
| shutdown: ok=true | OK | 0.38 мс |
| shutdown: соединение закрыто после ответа | OK | winerror=109 |
| пайп исчез после shutdown | OK | за 0 мс |
| пайп не воскрес через 1 c | OK | BloxAgent.1728 |
| подключиться к исчезнувшему пайпу нельзя | OK | CreateFile \\.\pipe\BloxAgent.1728: winerror=2 |
| процесс жив после shutdown | OK | pid=1728 |

## 3. Латентности

| операция | n | min | avg | p50 | p99 | max |
| --- | --- | --- | --- | --- | --- | --- |
| 200 x ping | 200 | 0.19 | 0.33 | 0.23 | 1.21 | 1.27 |
| 50 x state | 50 | 1.08 | 1.83 | 1.68 | 7.97 | 7.97 |
| console | 2 | 0.27 | 0.87 | 0.27 | 1.47 | 1.47 |
| ping после злого кадра | 10 | 0.23 | 0.48 | 0.36 | 0.95 | 0.95 |

Всё в миллисекундах, замер от записи кадра до разбора ответа.

## 4. state

- модулей в ответе: 39, вариантов по 50 вызовам: 1;
- размер кадра: 3081..3081 байт, вариантов: 1;
- `executor.ready`=False, reason='game_module_not_found', version='1.0.0'.

## 5. console

Забитый лог: 512 строк в ответе на `limit=512`, кадр 28702 байт, 1.47 мс.

## 6. Злые кадры

| кейс | отправлено | ждали | что пришло | соединение | ping после |
| --- | --- | --- | --- | --- | --- |
| длина 0 | 04: 00 00 00 00 | bad_request, соединение живо | ok=false id=0 error='bad_request: malformed json object' stage='request' | соединение живо | pong в том же соединении, 0.33 мс |
| длина 17 МиБ (> 16 МиБ) | 04: 00 00 01 01 (17825792) | bad_request и закрытие, без зависания | ok=false id=0 error='bad_request: frame exceeds 16 MiB' stage='request' | ответ есть, дальше обрыв: закрыто на write, winerror=233 | pong после переподключения, 0.65 мс |
| невалидный JSON | {"id":1,"cmd": | bad_request | ok=false id=0 error='bad_request: malformed json object' stage='request' | соединение живо | pong в том же соединении, 0.42 мс |
| неизвестный cmd | {"id":5,"cmd":"nope"} | unknown_cmd, id=5 | ok=false id=5 error='unknown_cmd: nope' stage='request' | соединение живо | pong в том же соединении, 0.40 мс |
| id строкой | {"id":"abc","cmd":"ping"} | id копируется из запроса (PROTOCOL.md §2) | ok=true id=0, ключи: arch,id,ok,pid,pong,uptime_ms,version | соединение живо | pong в том же соединении, 0.24 мс |
| id null | {"id":null,"cmd":"ping"} | id копируется из запроса (PROTOCOL.md §2) | ok=true id=0, ключи: arch,id,ok,pid,pong,uptime_ms,version | соединение живо | pong в том же соединении, 0.23 мс |
| cmd 40 байт кириллицей | {"id":3,"cmd":"п" x 20} (40 байт UTF-8) | unknown_cmd, ответ остаётся валидным UTF-8 JSON | не JSON ('utf-8' codec can't decode byte 0xd0 in position 71: invalid continuation byte): b'{"id":3,"ok":false,"error":"unknown_cmd: \xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0\xbf\xd0","stage' | ответ не кадр | pong после переподключения, 0.88 мс |
| 100 КБ вложенности, глубина 20 | {"id":1,"cmd":"ping","x":{"n":...}} (100 КБ, 20 уровней) | ok: валидный JSON, глубина ниже лимита | ok=true id=1, ключи: arch,id,ok,pid,pong,uptime_ms,version | соединение живо | pong в том же соединении, 0.36 мс |
| 100 КБ вложенности, глубина 60 | {"id":1,"cmd":"ping","x":{"n":...}} (60 уровней) | bad_request по лимиту глубины, без падения | ok=false id=0 error='bad_request: malformed json object' stage='request' | соединение живо | pong в том же соединении, 0.32 мс |
| ровно 16 МиБ | {"id":9,"cmd":"ping","pad":"A" x 16 МиБ} | ok: кадр на верхней границе контракта | ok=true id=9, ключи: arch,id,ok,pid,pong,uptime_ms,version | соединение живо | pong в том же соединении, 0.95 мс |

## 7. Наблюдения

- **id не число: ответ приходит с id=0** - ответ пришёл с id=0: payload подставляет дефолт json_int, клиент, сверяющий id, его не примет
  ждали: поле id копируется из запроса (PROTOCOL.md §2, §3); место: `payload/pipe.cpp:184 (HandleFrame -> json_int(json_get(root, "id"), 0))`
- **обрезанный по байтам cmd ломает UTF-8 в ответе** - payload режет имя команды до 31 байта без учёта UTF-8 (pipe.cpp:193) и пишет байты в JSON как есть (util.cpp:273-274): в ответе битая последовательность, строгий клиент его не разберёт
  ждали: кадр ответа - UTF-8 JSON (PROTOCOL.md §2); место: `payload/pipe.cpp:193 (nc = min(clen, sizeof(name)-1))`
- свой notepad pid=1728 убит после прогона

## 8. Итог

**FAIL**: 42/43 проверок.

Провалены:
- ответ на обрезанный cmd остаётся UTF-8 JSON (тело ответа не декодируется: 'utf-8' codec can't decode byte 0xd0 in position 71: invalid continuation byte)


<!-- MANUAL: разбор -->

## 9. Разбор находок

### 9.1. `unknown_cmd` с многобайтовым именем отдаёт не-UTF-8 (подтверждено, баг payload'а)

**Место.** `payload/pipe.cpp:192-195`:

```c
char name[32];
u32 nc = clen < sizeof(name) - 1 ? clen : (u32)sizeof(name) - 1;
for (u32 i = 0; i < nc; i++) name[i] = cmd[i];
name[nc] = 0;
```

и `payload/util.cpp:252-279` (`out_str`): байты `>= 0x20` уходят в JSON как есть, UTF-8 не проверяется.

**Что происходит.** Имя команды режется по 31-му **байту**, а не по символу. Кириллица в UTF-8 — два байта,
поэтому `cmd` из 20 символов `п` (40 байт) обрезается посередине 16-го символа: на проводе остаётся
`... 0xBF 0xD0`, и вторая половина пары теряется. Тело ответа:

```
{"id":3,"ok":false,"error":"unknown_cmd: пппппппппппппппп<0xD0>","stage":"request"}
```

`0xD0` без продолжения — невалидный UTF-8. `docs/PROTOCOL.md:17` требует ровно обратного: тело кадра — UTF-8 JSON.

**Репро.** Кейс `cmd 40 байт кириллицей` в `integration/proto_stress.py`. Штатным клиентом —
`python -c "from bloxagent.client import Client; c=Client(<pid из §1>); c.request('п'*20)"`:
`agent/bloxagent/protocol.py:126-128` падает в `ProtocolError("тело кадра не UTF-8: ...")`,
`client.py:211-218` после этого рвёт соединение.

**Последствия.** Ответ не разбирает ни один строгий парсер: `bytes.decode("utf-8")` (наш клиент), `JsonDocument.Parse`,
валидаторы в тестах. Пользователь вместо `bad_request`/`unknown_cmd` получает «протокол сломался» и закрытый коннект.
Сам агент при этом жив, следующий коннект работает — то есть это порча одного ответа, а не падение транспорта.

**Severity: низкая.** Нужен клиент, который сам шлёт мусорное имя команды длиннее 31 байта. Но это ровно тот класс
«битый ответ ломает клиента», от которого протокол и должен защищать.

**Как чинить (не моя зона, payload не трогал).** Любое из трёх:

1. резать по границе UTF-8 — перед копированием `while (nc && ((u8)cmd[nc] & 0xC0) == 0x80) nc--;`
2. не тащить имя в текст ошибки: `EmitError(b, id, "unknown_cmd", "unknown command", "request")`;
3. в `out_str` экранировать невалидные байты (`\uFFFD` или `\u00XX`) — лечит сразу все строки, не только эту.

### 9.2. `id` не число → ответ приходит с `id:0` (расхождение с контрактом)

**Место.** `payload/pipe.cpp:184`:

```c
i64 id = json_int(json_get(root, "id"), 0);
```

**Что происходит.** `json_int` отдаёт дефолт для не-числа, поэтому `{"id":"abc","cmd":"ping"}` и
`{"id":null,"cmd":"ping"}` получают ответ `{"id":0,"ok":true,...}`. `docs/PROTOCOL.md:18`: «Поле `id` копируется
из запроса» — без оговорок про тип.

**Последствия.** Штатный клиент всегда шлёт целые id, так что на практике не стреляет. Но клиент, который сверяет
id (а наш сверяет — `client.py:219-222`), на таком ответе получит `ProtocolError` и закроет соединение, хотя сервер
ответил `ok:true`. Для строкового/UUID-подобного id это гарантированный рассинхрон.

**Severity: низкая, но контракт нарушен.** Чинить одним из двух: либо `bad_request` при нечисловом `id`
(одна строка, строгий вариант), либо эхом отдавать исходное значение `id` из дерева (как написано в контракте).

### 9.3. Латентно: буфер ответа 512 КБ против контрактных 16 МиБ (не воспроизведено)

**Место.** `payload/pipe.cpp:7` (`#define OUT_CAP (512 * 1024)`), `pipe.cpp:221/224` (`palloc(OUT_CAP)`,
`out_init(&b, mem, OUT_CAP)`) и `pipe.cpp:33-38` — при переполнении `SendFrame` подменяет ответ на
`{"id":0,"ok":false,"error":"internal: response too large"}`.

**Суть.** Контракт разрешает кадр до 16 МиБ в обе стороны, клиент (`protocol.py:14`) держит `FRAME_MAX = 16 МиБ`,
а ответ сервера физически ограничен 512 КБ. При переполнении клиент получает `id:0` — и по `client.py:219`
это `ProtocolError`, а не внятная ошибка.

**Почему в этом прогоне не поймано.** На notepad самый большой ответ — `state` (3 КБ) и `console(limit=512)`
(28 КБ, 512 строк по ~30 байт). Чтобы дотянуть до 512 КБ, нужен лог из длинных строк или `exec` с большим выводом,
а на notepad `executor.ready=false`. На реальном процессе это стоит проверить отдельно (лог из игры, `exec` с большим
`print`), но это уже не notepad-прогон. Пока это несогласованность кода и контракта, а не наблюдённый баг.

## 10. Что подтверждено как рабочее

- 200 `ping` в одном соединении: 0 разрывов, p99 и max — порядка 2 мс (точные цифры в §3).
- 50 `state`: 39 модулей в каждом ответе, размер кадра 3081..3082 байт (гуляет на байт из-за разрядности `uptime_ms`, это не дефект).
- Пайплайнинг: 10 кадров одним `write` → 10 ответов в исходном порядке, единицы миллисекунд на пачку.
- Ресинхронизация: битый кадр и валидный `ping` в одном `write` → сначала `bad_request`, потом нормальный `pong`. Граница кадра не теряется.
- `busy`: второй клиент при занятом пайпе получает `ERROR_PIPE_BUSY` (231) и не висит; первый клиент после этого отвечает за доли миллисекунды.
  (сотни миллисекунд в §2 — это мой клиент долбит `CreateFile` до конца своего бюджета; сервер отказывает сразу.)
- `console`: пустой лог после `clear` — 0 строк; `limit=0`/`513` — `bad_request`; без `limit` — 200 по умолчанию;
  забитое кольцо — ровно 512 строк, все свежие, порядок и поля (`t`, `level`, `text`) на месте.
- Кадр ровно 16 МиБ принимается и обрабатывается (`ok:true`, единицы миллисекунд) — верхняя граница контракта держится,
  буфер запроса (`palloc(len+1)`) не режется `OUT_CAP`.
- 17 МиБ: `bad_request: frame exceeds 16 MiB` и закрытие — без зависания и без чтения тела.
- Полукадр (заголовок 64 + 20 байт) с обрывом хендла: сервер вернулся в accept за единицы миллисекунд и принял нового клиента.
- 5 подряд `connect`+`close` без кадров: ни одного сбоя подключения, агент отвечает.
- `shutdown`: ответ за доли миллисекунды, соединение закрыто (winerror 109), пайп исчез сразу, через 1 с не воскрес,
  `CreateFile` даёт winerror 2, процесс жив.

## 11. Чего в прогоне нет и почему

- **Повторного attach в тот же процесс нет.** Второй инжект в один процесс его роняет — известное ограничение,
  проверять его на живом блокноте значит гарантированно получить мёртвую цель посреди сценария. Поэтому `shutdown` — последняя фаза.
- **Roblox не трогался вообще.** Все проверки на своём `notepad.exe`, чужой процесс (в том числе RobloxPlayerBeta)
  не открывался даже на чтение памяти.
- **`exec`/`diagnose` не гонялись по кругу:** на notepad `executor.ready=false`, `exec` вернёт `executor_not_ready`
  и ничего не проверит по существу. На реальном процессе это отдельный тест.
- **Долгого сока нет** (часы, утечки). Прогон — секунды, задача была про протокол, а не про утечки.
- **Конкурентных клиентов больше двух нет:** payload держит один инстанс пайпа, третий клиент упрётся в тот же `busy`.
- **16 МиБ с битым `cmd`** не слал: лимит проверяется до разбора, поведение уже покрыто кейсом 17 МиБ.

## 12. Как перезапускать

```
python integration/proto_stress.py --report reports/PROTO_STRESS.md
python integration/proto_stress.py --pid 1234          # свой уже запущенный notepad
python integration/proto_stress.py --keep              # не убивать свой notepad
```

Скрипт сам поднимает `notepad.exe`, инжектит `build/bin/bloxagent.dll` методом `manual`, гоняет фазы и убивает
только свой процесс. Отказ от работы: цель не `notepad.exe`, в процессе уже есть пайп (второй инжект уронит),
нет артефактов сборки. Повторный прогон перегенерирует §1-§8 и сохраняет этот ручной разбор по маркеру
`<!-- MANUAL: разбор -->`.
