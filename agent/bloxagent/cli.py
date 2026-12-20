"""CLI BloxAgent: attach/status/exec/run/tail/wait/console/repl/inject/detach."""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any, Dict, List

from . import __version__, injector, luau
from .client import Client
from .protocol import BloxError, ProtocolError

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2


def _fix_streams() -> None:
    """Не падать на символах, которых нет в кодовой странице консоли."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def _dump(obj: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))


def _print_state(state: Dict[str, Any], as_json: bool = False) -> None:
    if as_json:
        _dump(state, True)
        return
    executor = state.get("executor") or {}
    game = state.get("game") or {}
    print("pid:        %s" % state.get("pid"))
    print("version:    %s" % state.get("version"))
    print("uptime_ms:  %s" % state.get("uptime_ms"))
    print("модулей:    %d" % len(state.get("modules") or []))
    print("game:       %s @ %s (%s)" % (game.get("name"), game.get("base"), game.get("size")))
    if executor.get("ready"):
        print("executor:   ready")
    else:
        print("executor:   NOT ready (%s)" % executor.get("reason"))
    if executor.get("missing"):
        print("missing:    %s" % ", ".join(str(name) for name in executor["missing"]))
    resolved = executor.get("resolved") or {}
    if resolved:
        print("resolved:   %s" % ", ".join("%s=%s" % item for item in resolved.items()))
    if executor.get("offsets_file"):
        print("offsets:    %s" % executor.get("offsets_file"))


def _print_lines(lines: List[Dict[str, Any]]) -> None:
    if not lines:
        print("# лог пуст")
        return
    for line in lines:
        stamp = time.strftime("%H:%M:%S", time.localtime((line.get("t") or 0) / 1000.0))
        print("[%s] %-5s %s" % (stamp, line.get("level") or "?", line.get("text")))


def _guess_pid(args: argparse.Namespace) -> int:
    try:
        info = injector.find(injector=args.injector)
    except injector.InjectorError as exc:
        raise SystemExit("error: %s\nнужен --pid <pid>: искать процесс нечем" % exc)
    pids = info.get("pids") or []
    main = info.get("main_pid") or (pids[0] if pids else None)
    if not main:
        raise SystemExit("error: процесс %s не найден, нужен --pid" % injector.DEFAULT_PROCESS)
    if len(pids) > 1:
        print("# найдено %d процессов, беру main_pid=%s" % (len(pids), main), file=sys.stderr)
    return int(main)


def _client(args: argparse.Namespace) -> Client:
    if args.address:
        host, _, port = args.address.rpartition(":")
        if not host or not port.isdigit():
            raise SystemExit("error: --address ждёт host:port")
        return Client(address=(host, int(port)), connect_timeout=args.timeout)
    if args.pipe:
        return Client(pipe=args.pipe, connect_timeout=args.timeout)
    pid = args.pid if args.pid is not None else _guess_pid(args)
    # Каждый запрос поднимает payload заново: резидентный агент в Hyperion живёт секунды.
    # --resident оставлен для отладки самого инжектора.
    oneshot = not getattr(args, "resident", False)
    return Client(pid=pid, connect_timeout=args.timeout, oneshot=oneshot)


def cmd_attach(args: argparse.Namespace) -> int:
    client = _client(args)
    client.connect()
    try:
        state = client.state()
        _print_state(state, args.as_json)
        if not args.as_json:
            print("# пайп: %s, payload %s, pid %s" % (client.target,
                                                     client.payload_info.get("version"),
                                                     client.payload_info.get("pid")))
    finally:
        client.close()
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    client = _client(args)
    client.connect()
    try:
        _print_state(client.state(), args.as_json)
    finally:
        client.close()
    return EXIT_OK


def _read_script(args: argparse.Namespace) -> str | None:
    """Скрипт из --file (UTF-8) или позиционного аргумента; None — не задан."""
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8-sig") as handle:
                return handle.read()
        except OSError as exc:
            raise ValueError("не прочитать %s: %s" % (args.file, exc)) from exc
    return args.script


def _stdin_script() -> str | None:
    if sys.stdin.isatty():
        print("error: нужен скрипт аргументом, --file или stdin", file=sys.stderr)
        return None
    return sys.stdin.read()


def cmd_exec(args: argparse.Namespace) -> int:
    script = _read_script(args)
    if script is None:
        script = _stdin_script()
        if script is None:
            return EXIT_USAGE
    client = _client(args)
    client.connect()
    try:
        result = client.exec(script, timeout_ms=args.timeout_ms)
    finally:
        client.close()
    if args.as_json:
        _dump(result, True)
        return EXIT_OK
    for line in result.get("output") or []:
        print(line)
    if result.get("result") is not None:
        print("= %s" % result.get("result"))
    print("# %s ms" % result.get("duration_ms"), file=sys.stderr)
    return EXIT_OK


def cmd_console(args: argparse.Namespace) -> int:
    client = _client(args)
    client.connect()
    try:
        lines = client.console(args.limit)
    finally:
        client.close()
    if args.as_json:
        _dump({"count": len(lines), "lines": lines}, True)
    else:
        _print_lines(lines)
    return EXIT_OK


def cmd_tail(args: argparse.Namespace) -> int:
    client = _client(args)
    client.connect()
    try:
        lines = client.tail(args.n)
    finally:
        client.close()
    if args.as_json:
        _dump({"count": len(lines), "lines": lines}, True)
    elif lines:
        _print_lines(lines)
    else:
        print("# новых строк нет")
    return EXIT_OK


def cmd_wait(args: argparse.Namespace) -> int:
    client = _client(args)
    client.connect()
    try:
        result = client.wait_for(args.pattern, timeout_ms=args.timeout_ms,
                                 since_index=args.since_index)
    finally:
        client.close()
    if args.as_json:
        _dump(result, True)
    else:
        if result.get("lines"):
            _print_lines(result["lines"])
        if result.get("ok"):
            print("# совпало: %s (%s мс)" % (result.get("match"), result.get("elapsed_ms")),
                  file=sys.stderr)
        else:
            print("error: совпадений нет за %s мс" % result.get("timeout_ms"),
                  file=sys.stderr)
    return EXIT_OK if result.get("ok") else EXIT_ERROR


def cmd_run(args: argparse.Namespace) -> int:
    script = _read_script(args)
    if script is None:
        script = _stdin_script()
        if script is None:
            return EXIT_USAGE
    client = _client(args)
    client.connect()
    try:
        result = client.exec_and_wait(script, pattern=args.pattern,
                                      timeout_ms=args.timeout_ms)
    finally:
        client.close()
    if args.as_json:
        _dump(result, True)
    else:
        for line in result.get("lines") or []:
            print(line.get("text"))
        exec_payload = result.get("exec") or {}
        if exec_payload.get("result") is not None:
            print("= %s" % exec_payload.get("result"))
        if result.get("matched"):
            print("# совпало: %s" % result.get("match"), file=sys.stderr)
        if not result.get("ok"):
            if result.get("error"):
                print("error: %s" % result.get("error"), file=sys.stderr)
            elif result.get("reason") == "error":
                print("error: в логе ошибка: %s"
                      % (result.get("matched") or {}).get("text"), file=sys.stderr)
            else:
                print("error: нет совпадения с pattern за %s мс" % result.get("timeout_ms"),
                      file=sys.stderr)
        print("# %s мс" % result.get("elapsed_ms"), file=sys.stderr)
    return EXIT_OK if result.get("ok") else EXIT_ERROR


def cmd_diagnose(args: argparse.Namespace) -> int:
    client = _client(args)
    client.connect()
    try:
        executor = client.diagnose()["executor"]
    finally:
        client.close()
    if args.as_json:
        _dump(executor, True)
        return EXIT_OK
    print("ready:    %s" % executor.get("ready"))
    print("reason:   %s" % executor.get("reason"))
    print("missing:  %s" % (", ".join(executor.get("missing") or []) or "-"))
    print("offsets:  %s" % executor.get("offsets_file"))
    for item in executor.get("diagnose") or []:
        print("  %-16s hits=%s addr=%s" % (item.get("name"), item.get("hits"), item.get("addr")))
        if item.get("pattern"):
            print("                   %s" % item.get("pattern"))
    return EXIT_OK


def cmd_inject(args: argparse.Namespace) -> int:
    data, client = injector.attach_and_connect(
        pid=args.pid, process=args.process, dll=args.dll, method=args.method,
        injector=args.injector, connect_timeout=args.timeout)
    try:
        state = client.state()
        if args.as_json:
            payload = dict(data)
            payload["state"] = state
            _dump(payload, True)
            return EXIT_OK
        print("инжект: pid=%s method=%s base=%s elapsed_ms=%s" % (data.get("pid"),
                                                                data.get("method"),
                                                                data.get("base"),
                                                                data.get("elapsed_ms")))
        print("пайп:   %s" % (data.get("pipe") or client.pipe))
        print("payload: version=%s arch=%s" % (client.payload_info.get("version"),
                                               client.payload_info.get("arch")))
        _print_state(state)
    finally:
        client.close()
    return EXIT_OK


def cmd_detach(args: argparse.Namespace) -> int:
    result = injector.detach(pid=args.pid, injector=args.injector, process=args.process)
    if args.as_json:
        _dump(result, True)
    else:
        print("detach: %s" % result.get("note", "ok"))
    return EXIT_OK


def _repl_help() -> None:
    print(":status          состояние payload'а")
    print(":console [n]    последние n строк лога (по умолчанию 50)")
    print(":clear          очистить лог")
    print(":diagnose       перезапуск скана паттернов")
    print(":quit           выход")
    print("Luau-строки уходят в exec; строка с \\ в конце — продолжение скрипта.")


def _repl_command(client: Client, line: str) -> bool:
    name, _, rest = line.partition(" ")
    rest = rest.strip()
    if name in (":quit", ":q", ":exit"):
        return True
    if name == ":help":
        _repl_help()
    elif name == ":status":
        _print_state(client.state())
    elif name == ":console":
        limit = int(rest) if rest.isdigit() else 50
        _print_lines(client.console(limit))
    elif name == ":clear":
        client.clear()
        print("# лог очищен")
    elif name == ":diagnose":
        print(json.dumps(client.diagnose()["executor"], ensure_ascii=False, indent=2))
    else:
        print("? неизвестная команда: %s (:help)" % name)
    return False


def cmd_repl(args: argparse.Namespace) -> int:
    client = _client(args)
    client.connect()
    info = client.payload_info
    print("bloxagent %s | pid=%s | %s" % (__version__, info.get("pid"), client.target))
    print(":help — команды, :quit — выход")
    buffer: List[str] = []
    try:
        while True:
            prompt = "blox> " if not buffer else "   ..> "
            try:
                line = input(prompt)
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not buffer and line.strip().startswith(":"):
                try:
                    if _repl_command(client, line.strip()):
                        break
                except (BloxError, ProtocolError) as exc:
                    print("! %s" % exc, file=sys.stderr)
                continue
            if line.endswith("\\"):
                buffer.append(line[:-1])
                continue
            buffer.append(line)
            script = "\n".join(buffer)
            buffer = []
            if not script.strip():
                continue
            try:
                result = client.exec(script)
            except (BloxError, ProtocolError) as exc:
                print("! %s" % exc, file=sys.stderr)
                continue
            for out in result.get("output") or []:
                print(out)
            if result.get("result") is not None:
                print("= %s" % result.get("result"))
    finally:
        client.close()
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bloxagent",
        description="BloxAgent: пайп в Roblox, Luau-скрипты и MCP-сервер",
    )
    parser.add_argument("--version", action="version", version="bloxagent " + __version__)
    sub = parser.add_subparsers(dest="command", metavar="КОМАНДА")

    def command(name: str, help_text: str) -> argparse.ArgumentParser:
        item = sub.add_parser(name, help=help_text)
        item.add_argument("--pid", type=int, default=None, help="PID целевого процесса")
        item.add_argument("--pipe", default=None, help="явный путь пайпа")
        item.add_argument("--address", default=None, help="host:port мок-сервера вместо пайпа")
        item.add_argument("--timeout", type=float, default=5.0, help="ретрай подключения, с")
        item.add_argument("--injector", default=None, help="путь к blox-inject.exe")
        item.add_argument("--resident", action="store_true",
                          help="держать резидентный агент вместо one-shot (для отладки)")
        item.add_argument("--json", action="store_true", dest="as_json", help="сырой JSON")
        return item

    attach = command("attach", "подключиться к уже поднятому пайпу")
    attach.set_defaults(func=cmd_attach)

    status = command("status", "state: модули, game, готовность executor'а")
    status.set_defaults(func=cmd_status)

    run = command("exec", "выполнить Luau-скрипт")
    run.add_argument("script", nargs="?", default=None, help="текст скрипта")
    run.add_argument("--file", default=None, help="файл со скриптом (UTF-8)")
    run.add_argument("--timeout-ms", type=int, default=15000, help="таймаут, мс (1..120000)")
    run.set_defaults(func=cmd_exec)

    repl = command("repl", "интерактивный REPL")
    repl.set_defaults(func=cmd_repl)

    console = command("console", "кольцевой буфер print/warn")
    console.add_argument("--limit", type=int, default=200, help="строк, 1..512")
    console.set_defaults(func=cmd_console)

    tail_cmd = command("tail", "только новые строки лога с прошлого чтения")
    tail_cmd.add_argument("n", nargs="?", type=int, default=50, help="строк, 1..512")
    tail_cmd.set_defaults(func=cmd_tail)

    wait_cmd = command("wait", "ждать в логе строку по регулярке")
    wait_cmd.add_argument("pattern", help="регулярка по тексту строки")
    wait_cmd.add_argument("--timeout-ms", type=int, default=15000, help="таймаут, мс")
    wait_cmd.add_argument("--since-index", type=int, default=0,
                          help="с какой строки окна начать скан")
    wait_cmd.set_defaults(func=cmd_wait)

    run = command("run", "exec + ожидание строки лога одним вызовом")
    run.add_argument("script", nargs="?", default=None, help="текст скрипта")
    run.add_argument("--file", default=None, help="файл со скриптом (UTF-8)")
    run.add_argument("--pattern", default=None, help="регулярка, которую ждём в логе")
    run.add_argument("--timeout-ms", type=int, default=30000,
                     help="бюджет exec+wait, мс (1..120000)")
    run.set_defaults(func=cmd_run)

    inject_cmd = command("inject", "blox-inject.exe attach + ожидание пайпа")
    inject_cmd.add_argument("--process", default=injector.DEFAULT_PROCESS, help="имя процесса")
    inject_cmd.add_argument("--dll", default=None, help="путь к bloxagent.dll")
    inject_cmd.add_argument("--method", default=injector.DEFAULT_METHOD,
                            choices=injector.METHODS, help="метод инжекта")
    inject_cmd.set_defaults(func=cmd_inject)

    detach_cmd = command("detach", "best-effort detach")
    detach_cmd.add_argument("--process", default=injector.DEFAULT_PROCESS)
    detach_cmd.set_defaults(func=cmd_detach)

    diagnose = command("diagnose", "перезапустить скан паттернов")
    diagnose.set_defaults(func=cmd_diagnose)

    snippets = command("snippet", "напечатать готовый Luau-сниппет")
    snippets.add_argument("name", choices=luau.SNIPPET_NAMES)
    snippets.add_argument("args", nargs="*", help="аргументы сниппета")
    snippets.set_defaults(func=cmd_snippet)

    return parser


def cmd_snippet(args: argparse.Namespace) -> int:
    values: List[Any] = []
    for raw in args.args:
        if raw.lower() in ("true", "false"):
            values.append(raw.lower() == "true")
            continue
        try:
            values.append(float(raw))
        except ValueError:
            values.append(raw)
    kwargs = {}
    positional = list(values)
    print(luau.render(args.name, *positional, **kwargs))
    return EXIT_OK


def main(argv: List[str] | None = None) -> int:
    _fix_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "func", None)
    if handler is None:
        parser.print_help()
        return EXIT_USAGE
    try:
        return handler(args) or EXIT_OK
    except BloxError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except injector.InjectorError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except ProtocolError as exc:
        print("protocol error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
