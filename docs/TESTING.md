# Тесты BloxAgent: что гонять и что означают коды

Коротко: сначала сборка, потом unit, потом `notepad.exe`, только потом живой Roblox.
Живой тест не убивает клиент; если пайп есть, а `ping` нет — это код 2, а не успех.

## 0. Порядок

1. `build.ps1` — собрать инжектор и payload.
2. Unit-тесты Python — проверить протокол, клиент, MCP.
3. `integration\e2e_test.py` — notepad: `manual`, пайп, все команды.
4. `integration\inject_methods_test.py` — notepad: матрица методов.
5. `integration\sig_guard_test.py` — подпись: отказы без/с битой подписью, само-подпись exe.
6. `integration\live_injection_test.py --dry-run` — найти клиент и окно, ничего не инжектить.
7. `integration\live_injection_test.py` — живой клиент, который запустил ты сам.

## 1. Сборка

```powershell
cd <корень BloxAgent>
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Ожидаемо: `[build] ok` и файлы в `build\bin`:

```
blox-inject.exe   350208 bytes   (было 346112 — размер плывёт от правок)
bloxagent.dll      58368 bytes   (было 52224; в архиве 0.3.0 — ~42 КБ)
bloxagent.dll.sig      64 bytes
probe.dll          12800 bytes   (тестовый payload, тоже подписан)
pipeprobe.exe     180736 bytes
```

Цифры выше — сняты с `build\bin` 18.12.2026. Размеры не контракт, контракт — `[build] ok`
и совпавший `sha256` из вывода сборки. Старые значения (346112 / 52224) остались в тексте
как история: по ним нельзя судить, та ли DLL собрана.

В конце сборка печатает `sha256` всех артефактов и требует `blox-inject.exe list --json`
→ `"ok":true` (само-подпись `.slcsig`/`.slcpub` сошлась).

Размеры могут меняться от правок; важен `[build] ok`. В логе бывает
`warning C4189: windowThread ... не использована` — это старое предупреждение в
`inject.cpp`, к сборке не относится.

Проверка подписи и usage после сборки:

```powershell
.\build\bin\blox-inject.exe verify --dll .\build\bin\bloxagent.dll   # {"ok":true,"text_sha256":"..."}
.\build\bin\blox-inject.exe
```

Подпись, которой нет на диске (например, вынутая из `payload.h` лоадера):

```powershell
.\build\bin\blox-inject.exe verify --dll .\build\bin\bloxagent.dll --sig %TEMP%\embedded.sig
```

Сборка сама решает, надо ли переподписывать: если `verify` проходит, `.sig` не меняется
(ECDSA рандомизирован, иначе каждый прогон давал бы новые байты). И она же сверяет
`kPayloadSig` из `..\bloxagent-loader\src\payload.h` с текущей DLL и печатает
`[build] loader payload.h: embedded signature matches this .text` — если строки нет,
а есть `WARNING ... DIFFERENT .text`, лоадер везёт старую пару и его надо перепаковать
(`pack.exe` + пересборка лоадера).

Должен быть код 1 и список методов:
`manual|crt|apc|hijack|map-hijack|map-inline|diag-hijack|diag-write|diag-call`.

## 2. Unit-тесты Python

```powershell
cd agent
python -m unittest discover -s tests -t . -v
```

Ожидаемо: `Ran 79 tests`, `OK`, код 0. Покрытие:

- `test_protocol.py` — кадры, little-endian, лимиты, ошибки;
- `test_client.py` — клиент против TCP-мока, ретраи, версии;
- `test_mcp.py` — живой процесс MCP: `initialize`, `tools/list`, `tools/call`,
  `notepad` attach/detach, чистый `stdout`, обход `..`;
- `test_injector.py` — `pick_method` (Roblox/чужой процесс/pid без имени) и
  проброс `--method` в `run_injector` без живого инжекта, а также
  `mcp_server.tool_attach` без `method` (Roblox → `map-inline`).

Тесты MCP сами запускают и убивают **свой** `notepad.exe`. Roblox они не трогают.

## 3. E2E на notepad

```powershell
python integration\e2e_test.py
```

Что делает: запускает `notepad.exe`, инжектит `manual`, ждёт пайп, шлёт
`ping/state/exec/console/diagnose/shutdown`, проверяет, что notepad жив, и убивает
**свой** notepad в `finally`.

Ожидаемо: `E2E PASS`, код 0. В `state` будет 42–43 модуля, `executor.ready=false`
(`game_module_not_found` — в notepad нет Roblox).

## 4. Матрица методов на notepad

```powershell
python integration\inject_methods_test.py
```

Проверяет `manual`, `map-hijack`, `map-inline`, `crt`, `apc`, `hijack`: attach,
пайп, `ping`, `state`, `shutdown`, что процесс жив. Отдельный кейс `fallback`
принимает для `map-inline` либо `ok` без `note`, либо `ok` с
`note=effective_method=manual` (фолбэк на notepad). Каждый метод — свой notepad,
который тест запустил и сам убивает.

Ожидаемо (27.11.2026):

```
manual      base=0x... pong=True modules=39 shutdown=True alive=True
map-hijack  base=0x... pong=True modules=39 shutdown=True alive=True
map-inline  base=0x... pong=True modules=39 shutdown=True alive=True
crt         base=0x... pong=True modules=40 shutdown=True alive=True
apc         base=0x... pong=True modules=40 shutdown=True alive=True
hijack      base=0x... pong=True modules=40 shutdown=True alive=True
fallback    OK pong=True modules=39 shutdown=True alive=True без note (inline сработал)

manual      OK
map-hijack  OK
map-inline  OK
crt         OK
apc         OK
hijack      OK
fallback    OK
```

`diag-*` в этот скрипт не входят и проверяются отдельными прогонами (см.
`docs/INJECTION.md`). `map-inline` может уйти в фолбэк `manual` — это валидный
PASS, отдельный кейс проверяет `note`.

## 4a. Подпись (28.11.2026)

```powershell
python integration\sig_guard_test.py
```

`attach` теперь **всегда** проверяет `<dll>.sig` до `OpenProcess`, а сам `blox-inject.exe`
проверяет свою `.slcsig`/`.slcpub` до разбора аргументов. Скрипт это и проверяет:

```
selfsigned list        rc=0 ok=True
exe .text patched      rc=1 stage=selfsig   (правленый .text -> отказ)
payload unsigned       rc=1 stage=verify    "payload signature is missing"
payload bad signature  rc=1 stage=verify    "payload signature is invalid"
payload .text patched  rc=1 stage=verify    "payload signature is invalid"
payload resigned       rc=0                 (правка + переподпись ключом release -> attach идёт)
GUARD PASS
```

Всё делается на копиях в `build\sigguard\`, оригиналы не трогаются; target — свой
`notepad.exe`, Roblox не участвует. Если поменял payload — `build.ps1` подпишет его сам,
руками `sign_payload.ps1` нужен только для нестандартных копий.

## 5. Живой тест Roblox

```powershell
# только посмотреть, что нашёл бы, ничего не инжектить
python integration\live_injection_test.py --dry-run

# использовать уже запущенный клиент, новый не запускать
python integration\live_injection_test.py --no-launch

# найти/запустить клиент и инжектить map-inline
python integration\live_injection_test.py

# конкретный pid (всё равно проверит, что это RobloxPlayerBeta.exe)
python integration\live_injection_test.py --pid 1234
```

Что делает скрипт:

1. Ищет `RobloxPlayerBeta.exe` через `CreateToolhelp32Snapshot`; если нет — берёт самый
   свежий `%LOCALAPPDATA%\Roblox\Versions\version-*\RobloxPlayerBeta.exe` по mtime и
   запускает его (если не `--no-launch`).
2. Ждёт видимое top-level окно (`EnumWindows` + `IsWindowVisible`), иначе не инжектит.
3. Зовёт `blox-inject.exe attach --pid <pid> --method map-inline --json`.
4. Ждёт пайп `WaitNamedPipeW`, открывает `r+b`, шлёт сырые кадры `<uint32 LE><JSON>`:
   `ping`, потом `state`.
5. Печатает `ping`, число модулей, `game.name`, `executor.ready/reason`.
6. Клиент **не убивает** и `shutdown` не шлёт.

Флаги: `--injector`, `--dll`, `--window-timeout`, `--settle`, `--attach-timeout`,
`--pipe-timeout`, `--ping-timeout`, `--state-timeout`, `--allow-preexisting`.

### 5.1 Коды возврата

| код | что значит | что делать |
| ---: | --- | --- |
| 0 | `ping` и `state` прошли | это успех; клиент оставлен работать |
| 1 | не дошли до attach: нет клиента/окна, ошибка запуска, пайп уже был до attach, `attach` вернул ошибку; либо ping прошёл, а state сломался | читать `ERROR`/DIAG, чинить инжект или окружение |
| 2 | attach вернул `ok`, но `ping` не пришёл: пайп не появился/не открылся/таймаут/закрылся | это известное состояние Hyperion, **не успех**; смотреть DIAG |

Код 2 специально отделён от 1, чтобы «пайп есть, сервер молчит» не выглядело как
«инжектор сломался». Если `attach` сам упал — это 1.

### 5.2 DIAG

При ошибке (код 1 или 2) печатается блок `=== DIAG ===`:

- `target` — pid, exe, режим (`existing`/запущен);
- `launched` — если скрипт сам запускал клиент;
- `window` — title/class/area;
- `pipe_path`, `pipe_preexisting` — пайп до attach (старый агент?);
- `attach_rc`, `attach_ok`, `attach_base`, `attach_elapsed_ms`;
- `pipe_appeared`, `pipe_opened`;
- `ping`, `state` — что успели получить;
- `process_alive` — жив ли клиент после теста;
- `blox pipes` — все `BloxAgent.*` в системе (могут быть stale);
- `inline marker` — последние строки `%TEMP%\inline_marker.txt`;
- `attach stderr` — последние 30 строк диагностики инжектора;
- `hint` — напоминание, что `attach ok` не равен рабочему серверу.

### 5.3 Старый пайп до attach

Если пайп `\\.\pipe\BloxAgent.<pid>` уже существовал **до** attach, тест по умолчанию
отказывается инжектить и возвращает 1. Причина: `WaitNamedPipeW` увидит старый инстанс,
`attach` вернёт `ok`, а `ping` может ответить старый агент. Доказать, что новый
`map-inline` вообще что-то сделал, нельзя — это ложный PASS.

В этом случае:

- перезапусти клиент (свой!) и повтори;
- либо запусти с `--allow-preexisting`, если тебе нужен именно «есть ли вообще
  живой сервер», а не проверка нового инжекта. Тогда в DIAG будет
  `preexisting_allowed: true`, и успех всё равно мутный.

`pipe_preexisting.exists=true` в DIAG — это не ошибка инжектора, это грязь на стенде.

### 5.4 Чего скрипт не делает

- Не убивает Roblox ни при каком коде.
- Не шлёт `shutdown`; поток, занятый `map-inline`, остаётся занятым.
- Не инжектит в notepad/чужой процесс: `pid` проверяется по имени образа.
- Не лезет в клиент, если нет видимого окна.

## 6. Что уже проверено

27.11.2026, Release-сборка:

- `build.ps1` — `[build] ok`, три бинаря на месте.
- usage — все 9 методов в строке attach.
- unit — `Ran 62 tests`, `OK`.
- `e2e_test.py` — `E2E PASS`, `manual`, ping/state, notepad жив.
- `inject_methods_test.py` — все 5 методов `OK`.
- `live_injection_test.py --dry-run` — нашёл уже запущенный клиент, окно `Roblox`
  класса `WINDOWSCLIENT`, ничего не инжектил.
- `live_injection_test.py --pid <текущий> --settle 0` — увидел, что пайп уже был до
  attach, отказался инжектить и вернул 1 с DIAG. Это проверка защиты от ложного PASS,
  а не живой инжект.

Живой `map-inline` в этом сеансе **не запускался**: единственный клиент был запущен не
мной, а по правилам цепляться к нему нельзя. По журналу прошлых прогонов: пайп
`\\.\pipe\BloxAgent.<pid>` появляется, `ping` не отвечает, в одном запуске клиент
умер примерно через 50 с. Это состояние и должен ловить код 2.

## 7. Если не работает

| симптом | причина | что делать |
| --- | --- | --- |
| `ERROR: ... нет инжектора` | не собрано | `build.ps1` |
| `ERROR: ни у одного ... нет видимого окна` | клиент свёрнут/в лоадере/не тот процесс | развернуть окно, зайти в место, повторить |
| `attach rc=... ok=False` | инжектор не смог | смотреть `attach stderr` в DIAG; для `map-inline` — `thread: no thread accepted...` |
| код 2, `pipe_appeared=true`, `ping=timeout` | пайп создан, сервер не читает | известное состояние; не считать успехом |
| код 2, `pipe_appeared=false` | attach ok, но пайп не появился | возможно, `ok` — ложный `WaitNamedPipeW`; смотреть stale-пайпы |
| код 1, `pipe_preexisting.exists=true` | старый агент уже был | перезапустить свой клиент или `--allow-preexisting` (результат мутный) |
| код 2, `ping` чужой pid | старый агент на том же имени | перезапустить клиент/убить старый процесс-владелец (свой!) |
| код 1, state timeout после ping | сервер ответил, но `state` завис | баг payload/executor; смотреть лог |

## 8. Уборка

- Временные файлы — только `%TEMP%` (`inline_marker.txt`, `hijack_ok.txt`).
- Тестовые notepad'ы убивают сами тесты; Roblox не убивает никто.
- После `map-inline` без `shutdown` поток клиента занят; это ожидаемо и лечится
  перезапуском клиента, а не убийством чужого процесса.

## 9. Ветки map-inline и фолбэк manual (27.11.2026)

- `agent\tests\test_injector.py` — `pick_method`: Roblox в любом регистре,
  чужой процесс, pid без имени (через `list_processes`), ошибка
  `list_processes`. Плюс `attach(method=None)` с моком `run_injector`:
  для Roblox в argv уходит `--method map-inline`, для notepad — `manual`.
  Там же — `mcp_server.tool_attach` без `method`.
  Живого инжекта в этих тестах нет.
- `integration\inject_methods_test.py` — `map-inline` добавлен в матрицу;
  у всех методов проверяются `pong`, `state`, `shutdown` и что процесс жив.
  Кейс `fallback`: PASS, если `map-inline` вернул `ok` без `note` (inline
  сработал) или `ok` с `note=effective_method=manual ...`; FAIL — только
  `ok:false`.
- `integration\test_gui_server.py` — `gui\blox.py attach()` без method
  доносит `--method map-inline` (мок `run_injector`), явный `map-inline`
  через `POST /api/attach` принимается, дефолт `map-inline` есть в
  `index.html`/`app.js`. Кейс `POST /api/attach` без `method` помечен
  `expectedFailure`: `gui\server.py` в `do_POST` жёстко подставляет
  `"manual"`. Файл в запрете на правку; фикс — одна строка
  `APP.attach(pid=body.get("pid"), method=body.get("method") or "map-inline")`.
  После фикса
  unittest покажет unexpected success — декоратор снять.

Прогон 27.11.2026:

```
cd agent && python -m unittest discover -s tests -t . -v   # Ran 79 tests, OK
python agent\e2e_live.py                                  # LIVE E2E PASS: 78 ok, 0 fail
python integration\inject_methods_test.py                 # 6 методов + fallback, всё OK
python integration\test_gui_server.py -v                  # Ran 19 tests, OK (expected failures=1)
```

На этом notepad `map-inline` попал в inline-ветку (без `note`); фолбэк
`manual` тем же кейсом принимается как валидный PASS, если сработает.

Прогон 29.11.2026 (после переезда консоли на файл-лог):

```
cd <repo>
$env:PYTHONPATH="$PWD\agent"
python -m unittest discover -s agent\tests -t agent      # Ran 94 tests, OK
python agent\e2e_live.py                                  # LIVE E2E PASS: 86 ok, 0 fail
python integration\test_gui_server.py -v                  # Ran 19 tests, OK
python integration\proto_stress.py                        # 34/37, FAIL=3
```

Три фейла стресса — один сценарий: клиент рвёт соединение посреди кадра
(заголовок 64 + 20 байт тела), после чего пайп остаётся занятым и следующий
коннект получает `ERROR_PIPE_BUSY` (231). Лечится пересозданием экземпляра
по таймауту; в остальном протокол держит 200 ping, 520 подключений и злые кадры.