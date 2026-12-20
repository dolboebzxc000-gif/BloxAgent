"""python -m bloxagent.selftest — прогон клиента против TCP-мока пайпа (без Roblox).

Поднимает MockPayload на 127.0.0.1, гоняет реальный Client по контракту PROTOCOL.md
и печатает по строке на проверку. Код возврата 0 — всё зелёное, 1 — есть падения.
"""

from __future__ import annotations

import socket
import struct
import sys
from typing import Any, Callable, Dict

from .client import Client
from .mock import MockPayload, TcpMockServer
from .protocol import BloxError, ProtocolError

FAIL = 0
OK = 0


def expect(condition: Any, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def expect_error(code: str, fn: Callable[[], Any]) -> BloxError:
    try:
        fn()
    except BloxError as exc:
        expect(exc.code == code, "ждали код %s, получили %s" % (code, exc))
        return exc
    raise AssertionError("ждали BloxError %s, но ошибки не было" % code)


def check(name: str, fn: Callable[[], Any]) -> None:
    global FAIL, OK
    try:
        detail = fn()
    except Exception as exc:
        FAIL += 1
        print("FAIL %-40s %s: %s" % (name, type(exc).__name__, exc))
        return
    OK += 1
    print("ok   %-40s %s" % (name, detail or ""))


def run() -> int:
    global FAIL, OK
    FAIL = 0
    OK = 0
    payload = MockPayload(pid=31337, executor_ready=False)
    server = TcpMockServer(payload).start()
    client = Client(address=server.address, connect_timeout=3.0)
    print("BloxAgent selftest: TCP-мок %s:%d, pid=31337" % server.address)

    def c_ping() -> str:
        client.connect()
        info = client.payload_info
        expect(info.get("pong") is True, "нет pong")
        expect(info.get("pid") == 31337, "pid=%r" % info.get("pid"))
        expect(info.get("version") == "1.0.0", "version=%r" % info.get("version"))
        return "pid=%s version=%s arch=%s" % (info.get("pid"), info.get("version"),
                                             info.get("arch"))

    def c_state() -> str:
        state = client.state()
        expect(state.get("module_found") is True, "module_found != True")
        modules = state.get("modules")
        expect(isinstance(modules, list) and modules, "modules пуст")
        executor = state.get("executor") or {}
        expect(executor.get("ready") is False, "executor внезапно ready")
        expect(executor.get("reason") == "patterns_not_found",
               "reason=%r" % executor.get("reason"))
        return "modules=%d reason=%s" % (len(modules), executor.get("reason"))

    def c_exec_not_ready() -> str:
        exc = expect_error("executor_not_ready", lambda: client.exec("print('hi')"))
        expect(exc.stage == "exec", "stage=%r" % exc.stage)
        return "code=%s stage=%s" % (exc.code, exc.stage)

    def c_console_empty() -> str:
        lines = client.console(10)
        expect(lines == [], "лог не пуст: %r" % (lines,))
        return "0 строк"

    def c_exec_ok() -> str:
        payload.executor_ready = True
        result = client.exec("print('hi'); print('world')")
        expect(result.get("output") == ["hi", "world"],
               "output=%r" % (result.get("output"),))
        expect(result.get("result") == "nil", "result=%r" % (result.get("result"),))
        return "output=%r duration_ms=%s" % (result.get("output"), result.get("duration_ms"))

    def c_console_tail() -> str:
        lines = client.console(5)
        texts = [line.get("text") for line in lines]
        expect(texts == ["hi", "world"], "lines=%r" % (texts,))
        return "tail=%r" % (texts,)

    def c_clear() -> str:
        client.clear()
        expect(client.console(5) == [], "лог не очистился")
        return "лог пуст"

    def c_diagnose() -> str:
        executor = client.diagnose()["executor"]
        expect(executor.get("ready") is True, "ready != True")
        hits = [item.get("hits") for item in executor.get("diagnose") or []]
        expect(hits and all(hit == 1 for hit in hits), "hits=%r" % (hits,))
        return "patterns=%d" % len(hits)

    def c_unknown_cmd() -> str:
        expect_error("unknown_cmd", lambda: client.request("nope"))
        return "unknown_cmd пойман"

    def c_bad_args() -> str:
        try:
            client.exec("print(1)", timeout_ms=0)
        except ValueError:
            return "timeout_ms=0 отбит до отправки"
        raise AssertionError("timeout_ms=0 не отбит")

    def c_id_mismatch() -> str:
        payload.wrong_id = True
        try:
            try:
                client.request("ping")
            except ProtocolError as exc:
                expect("id" in str(exc), "непонятный текст: %s" % exc)
            else:
                raise AssertionError("id mismatch не пойман")
        finally:
            payload.wrong_id = False
        client.connect()
        expect(client.ping().get("pong") is True, "переподключение не удалось")
        return "ProtocolError + переподключение"

    def c_huge_frame() -> str:
        raw = socket.create_connection(server.address, timeout=3)
        raw.sendall(struct.pack("<I", 0xFFFFFFF0))
        raw.close()
        fresh = Client(address=server.address, connect_timeout=3)
        fresh.connect()
        fresh.close()
        return "сервер выжил после заявленных 4 ГиБ"

    def c_truncated_frame() -> str:
        raw = socket.create_connection(server.address, timeout=3)
        raw.sendall(struct.pack("<I", 64) + b"abc")
        raw.close()
        fresh = Client(address=server.address, connect_timeout=3)
        fresh.connect()
        fresh.close()
        return "сервер выжил после обрыва кадра"

    def c_shutdown() -> str:
        before = len(payload.commands)
        client.shutdown()
        expect(client.connected is False, "клиент считает себя живым")
        expect(payload.commands[before:] == ["shutdown"],
               "мок не получил shutdown: %r" % (payload.commands[before:],))
        return "пайп закрыт, shutdown дошёл"

    def c_reconnect() -> str:
        fresh = Client(address=server.address, connect_timeout=3)
        fresh.connect()
        expect(fresh.ping().get("pong") is True, "новый клиент не подключился")
        fresh.close()
        return "новое соединение работает"

    try:
        check("connect + ping", c_ping)
        check("state: модули и executor", c_state)
        check("exec без executor'а", c_exec_not_ready)
        check("console: пустой лог", c_console_empty)
        check("exec: output и result", c_exec_ok)
        check("console: хвост лога", c_console_tail)
        check("clear: лог очищен", c_clear)
        check("diagnose: скан паттернов", c_diagnose)
        check("неизвестная команда", c_unknown_cmd)
        check("валидация аргументов", c_bad_args)
        check("id mismatch", c_id_mismatch)
        check("огромный кадр", c_huge_frame)
        check("оборванный кадр", c_truncated_frame)
        check("shutdown закрывает пайп", c_shutdown)
        check("переподключение после shutdown", c_reconnect)
    finally:
        client.close()
        server.stop()

    total = OK + FAIL
    print("-" * 60)
    print("SELFTEST %s: %d/%d проверок" % ("PASS" if FAIL == 0 else "FAIL", OK, total))
    return 0 if FAIL == 0 else 1


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    return run()


if __name__ == "__main__":
    raise SystemExit(main())