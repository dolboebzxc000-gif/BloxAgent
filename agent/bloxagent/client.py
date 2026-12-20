"""Клиент пайпа BloxAgent: подключение с ретраем и команды протокола v1."""

from __future__ import annotations

import os
import socket
import subprocess
import time
from typing import Any, Dict, List, Tuple

from . import watch as _watch
from .protocol import (
    CONSOLE_LIMIT_DEFAULT,
    CONSOLE_LIMIT_MAX,
    CONSOLE_LIMIT_MIN,
    EXEC_TIMEOUT_DEFAULT_MS,
    EXEC_TIMEOUT_MAX_MS,
    EXEC_TIMEOUT_MIN_MS,
    PROTOCOL_MAJOR,
    PROTOCOL_VERSION,
    BloxError,
    ProtocolError,
    Stream,
)

PIPE_PREFIX = "\\\\.\\pipe\\BloxAgent."
CONNECT_TIMEOUT = 5.0
IO_TIMEOUT = 150.0
RETRY_DELAY = 0.1

# Коды, которые чаще всего видит пользователь на connect. Python на Windows кладёт
# в OSError.errno то errno, то winerror, поэтому ключи продублированы.
ERRNO_FILE_NOT_FOUND = 2
ERRNO_INVALID_ARGUMENT = 22
ERRNO_ACCESS_DENIED = 13
WINERROR_ACCESS_DENIED = 5
WINERROR_PIPE_BUSY = 231
WSAECONNREFUSED = 10061

_HINTS = {
    ERRNO_FILE_NOT_FOUND: ("пайп не создан: bloxagent.dll не загружена в процесс "
                           "(вызови attach/blox_attach) или процесс уже завершился"),
    ERRNO_INVALID_ARGUMENT: ("пайп занят другим клиентом (GUI или предыдущий процесс): "
                             "закрой его и повтори"),
    WINERROR_PIPE_BUSY: ("пайп занят другим клиентом (GUI или предыдущий процесс): "
                         "закрой его и повтори"),
    ERRNO_ACCESS_DENIED: "нет прав на пайп: другой пользователь или уровень целостности",
    WINERROR_ACCESS_DENIED: "нет прав на пайп: другой пользователь или уровень целостности",
    WSAECONNREFUSED: "порт закрыт: мок payload'а не запущен",
}


def error_hint(code: int | None) -> str:
    """Человеческая подсказка к connect_failed по errno/winerror."""
    if not code:
        return ""
    hint = _HINTS.get(int(code))
    return " — " + hint if hint else ""


def pipe_path(pid: int) -> str:
    """Путь пайпа payload'а: PIPE_PREFIX + pid (PROTOCOL.md §2)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError("pid должен быть положительным целым, получено %r" % (pid,))
    return "%s%d" % (PIPE_PREFIX, pid)


def parse_version(text: Any) -> Tuple[int, int, int]:
    """Разбирает "1.0.0" в (1, 0, 0); мусор считается нулями."""
    parts: List[int] = []
    for chunk in str(text or "").split("."):
        digits = ""
        for char in chunk:
            if not char.isdigit():
                break
            digits += char
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


class Client:
    """Одно соединение с payload'ом.

    Цель задаётся одним из трёх способов (в порядке приоритета):
      * address=(host, port) — TCP-мок, используется тестами;
      * pipe="\\\\.\\pipe\\BloxAgent.1234" — явный путь;
      * pid=1234 — путь строится по PROTOCOL.md §2.

    connect() ретраит открытие пайпа до connect_timeout секунд (контракт: 5000 мс),
    затем делает ping и сверяет version. request() подключается лениво.
    Методы возвращают ответ payload'а как dict; console() — список строк лога.
    """

    def __init__(self, pid: int | None = None, pipe: str | None = None,
                 address: Tuple[str, int] | None = None,
                 connect_timeout: float = CONNECT_TIMEOUT,
                 handshake: bool = True, io_timeout: float = IO_TIMEOUT,
                 oneshot: bool | None = None, injector: str | None = None,
                 dll: str | None = None) -> None:
        if pipe is None and pid is None and address is None:
            env_pipe = os.environ.get("BLOXAGENT_PIPE")
            env_pid = os.environ.get("BLOXAGENT_PID")
            if env_pipe:
                pipe = env_pipe
            elif env_pid and env_pid.isdigit():
                pid = int(env_pid)
        if pipe is None and pid is not None:
            pipe = pipe_path(int(pid))
        self.pid = int(pid) if pid is not None else None
        self.pipe = pipe
        self.address = (address[0], int(address[1])) if address else None
        self.connect_timeout = float(connect_timeout)
        self.io_timeout = float(io_timeout)
        self.handshake = bool(handshake)
        # One-shot mode: every request injects the DLL again, the payload serves exactly one
        # frame and returns. A resident server loses the client within minutes (see notes/),
        # so this is the default whenever a real pid and local binaries are available.
        self.injector = injector
        self.dll = dll
        self.oneshot_wait = 8.0
        if oneshot is None:
            oneshot = False
        self.oneshot = bool(oneshot)
        self.payload_info: Dict[str, Any] = {}
        self.last_response: Dict[str, Any] | None = None
        self._stream: Stream | None = None
        self._next_id = 1
        self._console_cursor: _watch.ConsoleCursor | None = None

    def __repr__(self) -> str:
        return "<Client target=%s connected=%s>" % ("connected" if self.connected else "closed",
                                                    self.target)

    @property
    def target(self) -> str:
        if self.address is not None:
            return "tcp://%s:%d" % self.address
        return self.pipe or "<не задан>"

    @property
    def connected(self) -> bool:
        return self._stream is not None and not self._stream.closed

    def _open_once(self) -> Stream:
        try:
            if self.address is not None:
                sock = socket.create_connection(self.address, timeout=2.0)
                sock.settimeout(self.io_timeout)
                return Stream(sock, "tcp://%s:%d" % self.address)
            if not self.pipe:
                raise BloxError("not_connected",
                                "цель не задана: нужен --pid, --pipe, --address или BLOXAGENT_PID",
                                stage="connect")
            handle = open(self.pipe, "r+b", buffering=0)
            return Stream(handle, self.pipe)
        except BloxError:
            raise
        except OSError as exc:
            error = BloxError("connect_failed", "%s: %s" % (self.target, exc),
                              stage="connect")
            # Код нужен вызывающему, чтобы объяснить причину человеческим языком.
            error.os_code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
            raise error from exc

    def connect(self, timeout: float | None = None) -> "Client":
        """Открывает соединение с ретраем до timeout секунд и делает ping."""
        if self.oneshot:
            if self.pid is None:
                raise BloxError("not_connected", "one-shot режим требует pid", stage="connect")
            return self
        if self.connected:
            return self
        budget = self.connect_timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + max(0.0, budget)
        attempt = 0
        last: BloxError | None = None
        while True:
            try:
                self._stream = self._open_once()
                break
            except BloxError as exc:
                if exc.code != "connect_failed":
                    raise
                last = exc
                attempt += 1
                if time.monotonic() >= deadline:
                    assert last is not None
                    raise BloxError("connect_failed",
                                    "%s за %.1f c (%d попыток): %s%s"
                                    % (self.target, budget, attempt, last.message,
                                       error_hint(getattr(last, "os_code", None))),
                                    stage="connect") from last.__cause__
                time.sleep(RETRY_DELAY)
        if not self.handshake:
            return self
        try:
            info = self.request("ping")
            version = parse_version(info.get("version"))
            if version[0] != PROTOCOL_MAJOR:
                raise BloxError("unsupported_version",
                                "payload %r, клиент ждёт %s" % (info.get("version"),
                                                                PROTOCOL_VERSION),
                                stage="ping")
        except Exception:
            # Не оставляем полуоткрытое соединение: connect() либо удался, либо нет.
            self.close()
            raise
        self.payload_info = info
        if self.pid is None and isinstance(info.get("pid"), int):
            self.pid = int(info["pid"])
        return self

    # ------------------------------------------------------------ one-shot transport
    def _default_bin(self, name: str) -> str:
        here = os.path.dirname(os.path.abspath(__file__))
        root = os.path.dirname(os.path.dirname(here))
        return os.path.join(root, "build", "bin", name)

    def _injector_path(self) -> str:
        return self.injector or os.environ.get("BLOXAGENT_INJECTOR") or self._default_bin("blox-inject.exe")

    def _dll_path(self) -> str:
        return self.dll or os.environ.get("BLOXAGENT_DLL") or self._default_bin("bloxagent.dll")

    def _oneshot_stream(self) -> Stream:
        """Поднимает payload инжектором и подключается к его одноразовому пайпу.

        Хайджек потока не гарантирован (поток мог уйти в syscall), поэтому неудачная
        попытка просто повторяется: каждая инъекция независима и ничего не держит.
        """
        if self.pid is None:
            raise BloxError("not_connected",
                            "one-shot режим требует pid", stage="connect")
        exe = self._injector_path()
        dll = self._dll_path()
        if not os.path.isfile(exe):
            raise BloxError("inject_failed", "нет инжектора: %s" % exe, stage="attach")
        if not os.path.isfile(dll):
            raise BloxError("inject_failed", "нет payload: %s" % dll, stage="attach")
        cmd = [exe, "attach", "--pid", str(int(self.pid)), "--dll", dll,
               "--method", "map-inline", "--export", "BloxOnce", "--json"]
        last: BloxError | None = None
        for attempt in range(3):
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            self._last_proc = proc
            deadline = time.monotonic() + self.oneshot_wait
            while time.monotonic() < deadline:
                try:
                    handle = open(self.pipe, "r+b", buffering=0)
                    return Stream(handle, self.pipe)
                except OSError:
                    pass
                if proc.poll() is not None:
                    out = (proc.stdout.read() if proc.stdout else "") or ""
                    if proc.returncode:
                        raise BloxError("inject_failed",
                                        "инжектор вернул %d: %s"
                                        % (proc.returncode, out.strip()[:300]),
                                        stage="attach")
                    break  # инжектор сказал ok, но пайпа нет — пробуем ещё раз
                time.sleep(0.02)
            else:
                proc.kill()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            self._last_proc = None
            last = BloxError("connect_failed",
                             "%s не появился за %.1f c (попытка %d)"
                             % (self.pipe, self.oneshot_wait, attempt + 1),
                             stage="connect")
            time.sleep(0.1)
        assert last is not None
        raise last

    def _oneshot_request(self, cmd: str, fields: Dict[str, Any]) -> Dict[str, Any]:
        request: Dict[str, Any] = {"id": self._new_id(), "cmd": cmd}
        request.update(fields)
        stream = self._oneshot_stream()
        try:
            stream.send(request)
            response = stream.recv()
        finally:
            stream.close()
            proc = getattr(self, "_last_proc", None)
            if proc is not None:
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()
                self._last_proc = None
        if response.get("id") != request["id"]:
            raise ProtocolError("id не совпал: ждали %r, пришло %r" % (request["id"], response.get("id")))
        if not isinstance(response.get("ok"), bool):
            raise ProtocolError("в ответе нет булева поля ok: %r" % (response,))
        if not response["ok"]:
            raise BloxError.from_response(response)
        self.last_response = response
        return response

    def _new_id(self) -> int:
        value = self._next_id
        self._next_id += 1
        return value

    def request(self, cmd: str, **fields: Any) -> Dict[str, Any]:
        """Один запрос-ответ. ok=false превращается в BloxError, обрыв — в закрытие."""
        if not isinstance(cmd, str) or not cmd:
            raise ValueError("cmd должен быть непустой строкой")
        if self.oneshot:
            return self._oneshot_request(cmd, fields)
        if not self.connected:
            self.connect()
        request: Dict[str, Any] = {"id": self._new_id(), "cmd": cmd}
        request.update(fields)
        assert self._stream is not None
        try:
            self._stream.send(request)
            response = self._stream.recv()
        except (ProtocolError, BloxError):
            # Любой обрыв (в том числе на отправке) закрывает соединение целиком:
            # иначе следующий запрос снова упадёт на мёртвом handle вместо реконнекта.
            self.close()
            raise
        if response.get("id") != request["id"]:
            self.close()
            raise ProtocolError("id не совпал: ждали %r, пришло %r" % (request["id"],
                                                                    response.get("id")))
        if not isinstance(response.get("ok"), bool):
            self.close()
            raise ProtocolError("в ответе нет булева поля ok: %r" % (response,))
        if not response["ok"]:
            raise BloxError.from_response(response)
        self.last_response = response
        return response

    def ping(self) -> Dict[str, Any]:
        return self.request("ping")

    def state(self) -> Dict[str, Any]:
        return self.request("state")

    def exec(self, script: str, timeout_ms: int = EXEC_TIMEOUT_DEFAULT_MS) -> Dict[str, Any]:
        """Выполняет Luau-чанк. Возвращает {"output": [...], "result": ..., "duration_ms": int}."""
        if not isinstance(script, str):
            raise ValueError("script должен быть строкой")
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
            raise ValueError("timeout_ms должен быть целым")
        if not (EXEC_TIMEOUT_MIN_MS <= timeout_ms <= EXEC_TIMEOUT_MAX_MS):
            raise ValueError("timeout_ms вне диапазона %d..%d" % (EXEC_TIMEOUT_MIN_MS,
                                                                EXEC_TIMEOUT_MAX_MS))
        return self.request("exec", script=script, timeout_ms=timeout_ms)

    def console(self, limit: int = CONSOLE_LIMIT_DEFAULT) -> List[Dict[str, Any]]:
        """Возвращает последние limit строк кольцевого буфера: [{"t","level","text"}, ...]."""
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit должен быть целым")
        if not (CONSOLE_LIMIT_MIN <= limit <= CONSOLE_LIMIT_MAX):
            raise ValueError("limit вне диапазона %d..%d" % (CONSOLE_LIMIT_MIN,
                                                            CONSOLE_LIMIT_MAX))
        response = self.request("console", limit=limit)
        lines = response.get("lines")
        if not isinstance(lines, list):
            raise ProtocolError("console: поле lines не список")
        return lines

    @property
    def console_cursor(self) -> _watch.ConsoleCursor:
        """Курсор чтения лога, общий для tail()/wait_for()/exec_and_wait()."""
        cursor = self._console_cursor
        if cursor is None:
            cursor = _watch.ConsoleCursor()
            self._console_cursor = cursor
        return cursor

    def tail(self, n: int = _watch.TAIL_DEFAULT) -> List[Dict[str, Any]]:
        """Новые строки лога с прошлого чтения (не больше n), без дублей."""
        return _watch.tail(self, n)

    def wait_for(self, pattern: str,
                 timeout_ms: int = _watch.WAIT_TIMEOUT_DEFAULT_MS,
                 since_index: int = 0,
                 poll_interval_ms: int = _watch.POLL_INTERVAL_DEFAULT_MS) -> Dict[str, Any]:
        """Ждать строку лога под регулярку: matched + lines + elapsed_ms."""
        return _watch.wait_for(self, pattern, timeout_ms=timeout_ms,
                               since_index=since_index,
                               poll_interval_ms=poll_interval_ms)

    def exec_and_wait(self, script: str, pattern: str | None = None,
                      timeout_ms: int = _watch.RUN_TIMEOUT_DEFAULT_MS,
                      poll_interval_ms: int = _watch.POLL_INTERVAL_DEFAULT_MS,
                      exec_timeout_ms: int | None = None) -> Dict[str, Any]:
        """exec + ожидание строки: {ok, lines, matched, elapsed_ms, exec, ...}."""
        return _watch.exec_and_wait(self, script, pattern=pattern,
                                    timeout_ms=timeout_ms,
                                    poll_interval_ms=poll_interval_ms,
                                    exec_timeout_ms=exec_timeout_ms)

    def clear(self) -> Dict[str, Any]:
        return self.request("clear")

    def diagnose(self) -> Dict[str, Any]:
        """Перезапускает скан паттернов; возвращает {"executor": {...}}."""
        response = self.request("diagnose")
        if not isinstance(response.get("executor"), dict):
            raise ProtocolError("diagnose: поле executor не объект")
        return response

    def shutdown(self) -> Dict[str, Any]:
        """Просит payload закрыть пайп (DLL остаётся в памяти)."""
        try:
            return self.request("shutdown")
        finally:
            self.close()

    def close(self) -> None:
        stream = self._stream
        self._stream = None
        if stream is not None:
            stream.close()

    def __enter__(self) -> "Client":
        return self.connect()

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

