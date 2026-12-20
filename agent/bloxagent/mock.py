"""Мок payload'а BloxAgent: TCP и named-pipe серверы для работы без Roblox.

Повторяет docs/PROTOCOL.md §3-4 (ping/state/exec/console/clear/diagnose/shutdown)
с теми же кодами ошибок. Нужен для selftest, unit-тестов и отладки CLI/MCP,
когда C++-часть ещё не собрана.

Запуск вручную:
    python -m bloxagent.mock --transport pipe --pid 4242 [--executor-ready]
    python -m bloxagent.mock --transport tcp --port 0
"""

from __future__ import annotations

import argparse
import ctypes
import select
import socket
import struct
import sys
import threading
import time

from .protocol import (
    CONSOLE_LIMIT_DEFAULT,
    CONSOLE_LIMIT_MAX,
    CONSOLE_LIMIT_MIN,
    EXEC_TIMEOUT_DEFAULT_MS,
    EXEC_TIMEOUT_MAX_MS,
    EXEC_TIMEOUT_MIN_MS,
    FRAME_MAX,
    PROTOCOL_VERSION,
    BloxError,
    FrameTooLarge,
    ProtocolError,
    TruncatedFrame,
    decode_frame,
    encode_frame,
    read_exact,
)

GAME_MODULE = "RobloxPlayerBeta.dll"
MOCK_PIPE_PREFIX = "\\\\.\\pipe\\BloxAgent."
MOCK_OFFSETS_PATH = "C:\\Users\\mock\\AppData\\Local\\BloxAgent\\offsets.json"
CONSOLE_RING = 512


def _pipe_name(pid: int) -> str:
    return "%s%d" % (MOCK_PIPE_PREFIX, int(pid))


def _string_calls(script: str, name: str) -> list:
    """Вытаскивает строковые аргументы name("...") — тот же эффект, что ждёт payload."""
    out = []
    head = name + "("
    for chunk in script.split(head)[1:]:
        quote = chunk[0:1]
        if quote != chr(34) and quote != chr(39):
            continue
        end = chunk.find(quote, 1)
        if end > 0:
            out.append(chunk[1:end])
    return out


class MockPayload:
    """Логика payload'а без транспорта: получает dict-запрос, отдаёт dict-ответ."""

    def __init__(self, pid: int = 4242, version: str = PROTOCOL_VERSION,
                 executor_ready: bool = False, arch: str = "x64") -> None:
        self.pid = int(pid)
        self.version = str(version)
        self.executor_ready = bool(executor_ready)
        self.arch = str(arch)
        self.started = time.monotonic()
        self.lines = []
        self.lock = threading.Lock()
        self.handled = 0
        self.shutdown_requested = False
        self._shutdown_owner = None
        self.wrong_id = False
        self.commands: list[str] = []

    def _uptime_ms(self) -> int:
        return int((time.monotonic() - self.started) * 1000)

    def _ok(self, request: dict, **fields) -> dict:
        response = {"id": request.get("id"), "ok": True}
        response.update(fields)
        if self.wrong_id:
            response["id"] = (response["id"] or 0) + 1
        return response

    def _err(self, request: dict, code: str, message: str, stage: str | None = None) -> dict:
        response = {"id": request.get("id"), "ok": False, "error": "%s: %s" % (code, message)}
        if stage:
            response["stage"] = stage
        return response

    def _log(self, text: str, level: str = "print") -> None:
        self.lines.append({"t": int(time.time() * 1000), "level": level, "text": str(text)})
        if len(self.lines) > CONSOLE_RING:
            del self.lines[: len(self.lines) - CONSOLE_RING]

    def take_shutdown(self, request: dict) -> bool:
        """True, если shutdown пришёл именно в этом запросе (флаг одноразовый)."""
        with self.lock:
            if self.shutdown_requested and self._shutdown_owner == id(request):
                self.shutdown_requested = False
                self._shutdown_owner = None
                return True
            return False

    def _executor(self) -> dict:
        ready = self.executor_ready
        return {
            "ready": ready,
            "reason": None if ready else "patterns_not_found",
            "missing": [] if ready else ["luau_load", "lua_newthread", "lua_pcall"],
            "resolved": {"luau_load": "0x7ff6a1b2c3d4"} if ready else {},
            "offsets_file": MOCK_OFFSETS_PATH,
            "diagnose": [
                {"name": "luau_load", "pattern": "48 89 5C 24 ?? 48 89 6C 24 ?? 56 57",
                 "hits": 1 if ready else 0, "addr": "0x7ff6a1b2c3d4" if ready else None},
                {"name": "lua_pcall", "pattern": "48 89 5C 24 ?? 55 56 57 41 54",
                 "hits": 1 if ready else 0, "addr": "0x7ff6a1b2e900" if ready else None},
            ],
        }

    def handle(self, request: dict) -> dict:
        with self.lock:
            self.handled += 1
            if not isinstance(request, dict):
                return {"id": None, "ok": False, "error": "bad_request: кадр не объект"}
            cmd = request.get("cmd")
            if not isinstance(cmd, str) or not cmd:
                return self._err(request, "bad_request", "cmd must be a string")
            self.commands.append(cmd)
            if cmd == "ping":
                return self._ok(request, pong=True, pid=self.pid, version=self.version,
                                arch=self.arch, uptime_ms=self._uptime_ms())
            if cmd == "state":
                return self._ok(request, pid=self.pid, version=self.version,
                                uptime_ms=self._uptime_ms(),
                                modules=[{"name": GAME_MODULE, "base": "0x7ff6a1b00000",
                                          "size": "0x1e4f000"},
                                         {"name": "KERNEL32.DLL", "base": "0x7ffb10000000",
                                          "size": "0xc0000"}],
                                game={"name": GAME_MODULE, "base": "0x7ff6a1b00000",
                                      "size": "0x1e4f000"},
                                module_found=True, executor=self._executor())
            if cmd == "exec":
                return self._exec(request)
            if cmd == "console":
                return self._console(request)
            if cmd == "clear":
                self.lines.clear()
                return self._ok(request)
            if cmd == "diagnose":
                return self._ok(request, executor=self._executor())
            if cmd == "shutdown":
                self.shutdown_requested = True
                self._shutdown_owner = id(request)
                return self._ok(request)
            return self._err(request, "unknown_cmd", "unknown command: %s" % cmd)

    def _exec(self, request: dict) -> dict:
        script = request.get("script")
        if not isinstance(script, str):
            return self._err(request, "bad_request", "script must be a string", "exec")
        timeout = request.get("timeout_ms", EXEC_TIMEOUT_DEFAULT_MS)
        if isinstance(timeout, bool) or not isinstance(timeout, int):
            return self._err(request, "bad_request", "timeout_ms must be an integer", "exec")
        if not (EXEC_TIMEOUT_MIN_MS <= timeout <= EXEC_TIMEOUT_MAX_MS):
            return self._err(request, "bad_request", "timeout_ms out of range 1..120000", "exec")
        if not self.executor_ready:
            return self._err(request, "executor_not_ready", "game module not found", "exec")
        if "MOCK_TIMEOUT" in script:
            return self._err(request, "timeout", "script still running", "exec")
        output = []
        for value in _string_calls(script, "print"):
            output.append(value)
            self._log(value, "print")
        for value in _string_calls(script, "warn"):
            output.append(value)
            self._log(value, "warn")
        return self._ok(request, output=output, result="nil" if script.strip() else None,
                        duration_ms=1 + len(script) // 64)

    def _console(self, request: dict) -> dict:
        limit = request.get("limit", CONSOLE_LIMIT_DEFAULT)
        if isinstance(limit, bool) or not isinstance(limit, int):
            return self._err(request, "bad_request", "limit must be an integer", "console")
        if not (CONSOLE_LIMIT_MIN <= limit <= CONSOLE_LIMIT_MAX):
            return self._err(request, "bad_request", "limit out of range 1..512", "console")
        return self._ok(request, lines=[dict(line) for line in self.lines[-limit:]])


class TcpMockServer:
    """Мок payload'а на localhost:TCP — база для selftest и unit-тестов.

    Каждое подключение обслуживается своим потоком: как и настоящий payload, сервер
    отвечает по одному запросу, но не блокирует новые коннекты, пока жив старый.
    """

    def __init__(self, payload: MockPayload | None = None, host: str = "127.0.0.1",
                 port: int = 0) -> None:
        self.payload = payload or MockPayload()
        self.host = host
        self.port = int(port)
        self.connections = 0
        self._sock = None
        self._thread = None
        self._threads: list[threading.Thread] = []
        self._clients: set = set()
        self._clients_lock = threading.Lock()
        self._stop = threading.Event()

    def start(self) -> "TcpMockServer":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(8)
        sock.settimeout(0.2)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._run, name="blox-mock-tcp", daemon=True)
        self._thread.start()
        return self

    @property
    def address(self):
        return (self.host, self.port)

    def _run(self) -> None:
        sock = self._sock
        if sock is None:
            return
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            worker = threading.Thread(target=self._serve, args=(conn,),
                                      name="blox-mock-conn", daemon=True)
            self._threads.append(worker)
            worker.start()
            self._threads = [item for item in self._threads if item.is_alive()]

    def _serve(self, conn: socket.socket) -> None:
        with self._clients_lock:
            self._clients.add(conn)
        conn.settimeout(10.0)
        try:
            while not self._stop.is_set():
                readable, _, _ = select.select([conn], [], [], 0.2)
                if not readable:
                    continue
                header = read_exact(conn.recv, 4)
                length = struct.unpack("<I", header)[0]
                if length > FRAME_MAX:
                    raise FrameTooLarge("клиент заявил %d байт" % length)
                request = decode_frame(read_exact(conn.recv, length))
                response = self.payload.handle(request)
                conn.sendall(encode_frame(response))
                if self.payload.take_shutdown(request):
                    return
        except (OSError, ProtocolError, BloxError):
            return
        finally:
            with self._clients_lock:
                self._clients.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        with self._clients_lock:
            clients = list(self._clients)
            self._clients.clear()
        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        for thread in [self._thread] + list(self._threads):
            if thread is not None:
                thread.join(timeout=3.0)
        self._thread = None
        self._threads = []

    def __enter__(self) -> "TcpMockServer":
        return self.start()

    def __exit__(self, *exc_info) -> None:
        self.stop()

class PipeMockServer:
    """Мок payload'а на именованном пайпе Windows (ctypes + kernel32).

    Пайп создаётся один раз и переиспользуется: ConnectNamedPipe -> serve -> Disconnect.
    Клиент может отваливаться и переподключаться сколько угодно.
    """

    PIPE_ACCESS_DUPLEX = 0x00000003
    PIPE_TYPE_BYTE = 0x00000000
    PIPE_READMODE_BYTE = 0x00000000
    PIPE_WAIT = 0x00000000
    PIPE_UNLIMITED_INSTANCES = 255
    ERROR_PIPE_CONNECTED = 535
    BUFFER = 1 << 16

    def __init__(self, payload: MockPayload | None = None, pid: int = 4242,
                 path: str | None = None) -> None:
        self.payload = payload or MockPayload(pid=pid)
        self.path = path or _pipe_name(self.payload.pid)
        self._thread = None
        self._handle = None
        self._k32 = None
        self._stop = threading.Event()
        self.connected = 0

    def _load(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError("PipeMockServer работает только на Windows")
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create = k32.CreateNamedPipeW
        create.restype = ctypes.c_void_p
        create.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                           ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                           ctypes.c_uint32, ctypes.c_void_p]
        connect = k32.ConnectNamedPipe
        connect.restype = ctypes.c_int
        connect.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        disconnect = k32.DisconnectNamedPipe
        disconnect.restype = ctypes.c_int
        disconnect.argtypes = [ctypes.c_void_p]
        read_file = k32.ReadFile
        read_file.restype = ctypes.c_int
        read_file.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                              ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
        write_file = k32.WriteFile
        write_file.restype = ctypes.c_int
        write_file.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                               ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
        close = k32.CloseHandle
        close.restype = ctypes.c_int
        close.argtypes = [ctypes.c_void_p]
        self._k32 = k32

    def start(self) -> "PipeMockServer":
        self._load()
        k32 = self._k32
        handle = k32.CreateNamedPipeW(
            self.path,
            self.PIPE_ACCESS_DUPLEX,
            self.PIPE_TYPE_BYTE | self.PIPE_READMODE_BYTE | self.PIPE_WAIT,
            self.PIPE_UNLIMITED_INSTANCES,
            self.BUFFER,
            self.BUFFER,
            0,
            None,
        )
        if not handle or handle == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_last_error(), "CreateNamedPipeW(%s)" % self.path)
        self._handle = handle
        self._thread = threading.Thread(target=self._run, name="blox-mock-pipe", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        k32 = self._k32
        handle = self._handle
        try:
            while not self._stop.is_set():
                ok = k32.ConnectNamedPipe(handle, None)
                if not ok and not self._stop.is_set():
                    break
                self.connected += 1
                self.payload.shutdown_requested = False
                self._serve()
                k32.DisconnectNamedPipe(handle)
        finally:
            k32.CloseHandle(handle)
            self._handle = None

    def _read_exact(self, size: int) -> bytes:
        k32 = self._k32
        handle = self._handle
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_uint32(0)
        total = 0
        while total < size:
            ok = k32.ReadFile(handle, ctypes.byref(buf, total), size - total,
                              ctypes.byref(got), None)
            if not ok:
                raise OSError(ctypes.get_last_error(), "ReadFile")
            if got.value == 0:
                raise TruncatedFrame("пайп закрыт на %d из %d байт" % (total, size))
            total += got.value
        return buf.raw[:size]

    def _write(self, data: bytes) -> None:
        k32 = self._k32
        handle = self._handle
        sent = 0
        while sent < len(data):
            chunk = data[sent:sent + self.BUFFER]
            buf = ctypes.create_string_buffer(chunk, len(chunk))
            written = ctypes.c_uint32(0)
            ok = k32.WriteFile(handle, buf, len(chunk), ctypes.byref(written), None)
            if not ok:
                raise OSError(ctypes.get_last_error(), "WriteFile")
            sent += written.value

    def _serve(self) -> None:
        try:
            while not self._stop.is_set():
                header = self._read_exact(4)
                length = struct.unpack("<I", header)[0]
                if length > FRAME_MAX:
                    raise FrameTooLarge("клиент заявил %d байт" % length)
                request = decode_frame(self._read_exact(length))
                response = self.payload.handle(request)
                self._write(encode_frame(response))
                if self.payload.shutdown_requested:
                    return
        except (OSError, ProtocolError, BloxError):
            return

    def stop(self) -> None:
        self._stop.set()
        # Пустое подключение будит ConnectNamedPipe/ReadFile.
        try:
            handle = open(self.path, "r+b", buffering=0)
            handle.close()
        except OSError:
            pass
        thread = self._thread
        self._thread = None
        if thread is not None:
            thread.join(timeout=3.0)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bloxagent-mock", description="Мок payload'а BloxAgent")
    parser.add_argument("--transport", choices=("pipe", "tcp"), default="pipe")
    parser.add_argument("--pid", type=int, default=4242)
    parser.add_argument("--port", type=int, default=0, help="TCP-порт (0 — свободный)")
    parser.add_argument("--path", default=None, help="явный путь пайпа")
    parser.add_argument("--executor-ready", action="store_true",
                        help="сразу считать executor готовым (exec вернёт output)")
    args = parser.parse_args(argv)

    payload = MockPayload(pid=args.pid, executor_ready=args.executor_ready)
    if args.transport == "pipe":
        server = PipeMockServer(payload, path=args.path)
        target = server.path
    else:
        server = TcpMockServer(payload, port=args.port)
        target = "tcp 127.0.0.1:%d" % server.port
    server.start()
    if args.transport == "tcp":
        target = "tcp 127.0.0.1:%d" % server.port
    print("мок payload'а слушает %s (Ctrl+C — стоп)" % target, file=sys.stderr)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())