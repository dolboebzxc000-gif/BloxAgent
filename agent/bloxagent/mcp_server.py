"""MCP-сервер BloxAgent: stdio JSON-RPC 2.0, только инструменты.

Методы: initialize, notifications/initialized, ping, tools/list, tools/call, shutdown.
stdout — исключительно строки JSON-RPC (ASCII-safe JSON), вся диагностика идёт в stderr.
Инструменты: blox_attach, blox_detach, blox_status, blox_exec, blox_exec_file,
blox_console, blox_wait_console, blox_tail_console, blox_run, blox_diagnose,
blox_list_scripts, blox_read_script, blox_write_script, blox_run_script, blox_players. Файловые инструменты работают только внутри scripts\
(защита от path traversal: .., абсолютные пути и симлинки наружу отбиваются).
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__, luau
from .client import Client
from .injector import DEFAULT_PROCESS, METHODS, pick_method
from .injector import InjectorError
from .injector import attach_and_connect
from .injector import detach as injector_detach
from .injector import find as find_process
from .injector import oneshot_ready
from .injector import project_root
from .protocol import BloxError, ProtocolError

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "bloxagent"
MAX_SCRIPT_BYTES = 4 * 1024 * 1024

INSTRUCTIONS = (
    "BloxAgent gives you a live Luau executor inside a running Roblox client. "
    "Call blox_attach once, then blox_status to see whether the executor is ready. "
    "blox_run executes Luau and waits for a matching console line in one call; "
    "blox_exec/blox_run_script only execute, blox_tail_console returns lines since the "
    "previous tail/wait (no duplicates), blox_wait_console polls the log until a regex "
    "matches. blox_console returns the raw ring buffer. "
    "Executor functions are not exposed in this build: you drive the game through the "
    "Roblox Luau API with game:GetService plus LocalPlayer. Scripts are stateless: every "
    "exec runs a fresh chunk, so keep state in globals or a file under scripts/. "
    "File tools accept paths relative to the scripts/ directory only."
)


def _text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2)


def _bad(message: str) -> BloxError:
    return BloxError("bad_request", message, stage="mcp")


def _int_arg(args: Dict[str, Any], name: str, default: Optional[int] = None,
             minimum: Optional[int] = None, maximum: Optional[int] = None) -> Optional[int]:
    value = args.get(name, default)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise _bad("%s должен быть целым, пришло %r" % (name, value))
    if minimum is not None and value < minimum:
        raise _bad("%s должен быть >= %d, пришло %d" % (name, minimum, value))
    if maximum is not None and value > maximum:
        raise _bad("%s должен быть <= %d, пришло %d" % (name, maximum, value))
    return value


def _str_arg(args: Dict[str, Any], name: str, default: Optional[str] = None,
             required: bool = False, limit: int = MAX_SCRIPT_BYTES) -> Optional[str]:
    value = args.get(name, default)
    if value is None or value == "":
        if required:
            raise _bad("нужен аргумент %s" % name)
        return None
    if not isinstance(value, str):
        raise _bad("%s должен быть строкой, пришло %r" % (name, type(value).__name__))
    if len(value.encode("utf-8")) > limit:
        raise _bad("%s больше %d байт" % (name, limit))
    return value


class Runtime:
    """Общее состояние MCP-сессии: каталог скриптов, цель и живой клиент."""

    def __init__(self, project: Optional[str] = None, scripts: Optional[str] = None,
                 pid: Optional[int] = None, pipe: Optional[str] = None,
                 address: Optional[Tuple[str, int]] = None,
                 connect_timeout: float = 5.0,
                 process: str = DEFAULT_PROCESS) -> None:
        root = Path(project).expanduser() if project else project_root()
        self.project = root
        self.scripts_dir = ((Path(scripts).expanduser().resolve() if scripts else root / "scripts")
                            .resolve())
        self.pid = pid
        self.pipe = pipe
        self.address = address
        self.connect_timeout = connect_timeout
        self.process = process or DEFAULT_PROCESS
        self._client: Optional[Client] = None

    # --- соединение ---

    def _guess_pid(self) -> int:
        try:
            info = find_process(process=self.process)
        except InjectorError as exc:
            raise BloxError(
                "not_connected",
                "pid не задан, и найти процесс игры не удалось (%s). "
                "Вызови blox_attach с pid или process." % exc,
                stage="connect",
            ) from exc
        pids = info.get("pids") or []
        main = info.get("main_pid") or (pids[0] if pids else None)
        if not main:
            raise BloxError("not_connected",
                            "pid не задан, процесс %s не найден: запусти игру или передай "
                            "blox_attach pid/process" % self.process, stage="connect")
        self.pid = int(main)
        return self.pid

    @property
    def client(self) -> Client:
        if self._client is not None and self._client.connected:
            return self._client
        if self.pipe:
            client = Client(pipe=self.pipe, connect_timeout=self.connect_timeout)
        elif self.address is not None:
            client = Client(address=self.address, connect_timeout=self.connect_timeout)
        else:
            target = self.pid or self._guess_pid()
            client = Client(pid=target, connect_timeout=self.connect_timeout,
                            oneshot=oneshot_ready(target))
        client.connect()
        self._client = client
        if self.pid is None and client.pid is not None:
            self.pid = client.pid
        return client

    def attach(self, pid: Optional[int], process: str, dll: Optional[str],
               method: str) -> Tuple[Dict[str, Any], Client]:
        data, client = attach_and_connect(pid=pid, process=process, dll=dll,
                                          method=method,
                                          connect_timeout=self.connect_timeout)
        self._client = client
        if isinstance(data.get("pid"), int):
            self.pid = int(data["pid"])
        return data, client

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    # --- scripts ---

    def script_path(self, name: str, must_exist: bool = False) -> Path:
        """Резолвит путь внутри scripts\\ и отбивает traversal/абсолютные пути."""
        raw = name.strip().replace("\\", "/")
        if not raw:
            raise _bad("пустой path")
        if "\x00" in raw:
            raise _bad("path содержит NUL")
        if raw.startswith("/") or (len(raw) > 1 and raw[1] == ":"):
            raise _bad("абсолютные пути запрещены: %s" % name)
        parts = [part for part in raw.split("/") if part not in ("", ".")]
        if not parts:
            raise _bad("пустой path: %s" % name)
        if any(part == ".." for part in parts):
            raise _bad("выход из scripts\\ запрещён: %s" % name)
        root = self.scripts_dir.resolve()
        path = root.joinpath(*parts).resolve()
        if path != root and root not in path.parents:
            raise BloxError("bad_request", "path вне scripts\\: %s" % name, stage="mcp")
        relative = path.relative_to(root).as_posix()
        if must_exist and not path.is_file():
            raise BloxError("not_found", "скрипт не найден: %s" % relative, stage="scripts")
        return path

    def relative(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.scripts_dir.resolve()).as_posix()
        except ValueError:
            return path.name

    def list_scripts(self) -> List[Dict[str, Any]]:
        root = self.scripts_dir
        if not root.is_dir():
            return []
        items = []
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix.lower() in (".lua", ".luau", ".txt"):
                items.append({"path": self.relative(path), "bytes": path.stat().st_size})
        return items

    def read_script(self, name: str) -> Tuple[Path, str]:
        path = self.script_path(name, must_exist=True)
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            raise BloxError("internal", "не прочитать %s: %s" % (self.relative(path), exc),
                            stage="scripts") from exc
        return path, text

    def write_script(self, name: str, content: str) -> Tuple[Path, int]:
        path = self.script_path(name)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")
        except OSError as exc:
            raise BloxError("internal", "не записать %s: %s" % (self.relative(path), exc),
                            stage="scripts") from exc
        return path, len(content.encode("utf-8"))


# --- инструменты ---


def _exec_payload(response: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "output": response.get("output") or [],
        "result": response.get("result"),
        "duration_ms": response.get("duration_ms"),
    }


def tool_attach(runtime: Runtime, args: Dict[str, Any]) -> str:
    pid = _int_arg(args, "pid", minimum=1)
    process = _str_arg(args, "process", default=runtime.process) or runtime.process
    dll = _str_arg(args, "dll")
    method = _str_arg(args, "method", default="") or pick_method(process=process, pid=pid)
    if method not in METHODS:
        raise _bad("method должен быть одним из: %s" % ", ".join(METHODS))
    data, client = runtime.attach(pid, process, dll, method)
    state = client.state()
    executor = state.get("executor") or {}
    return _text({
        "ok": True,
        "pid": data.get("pid"),
        "method": data.get("method"),
        "dll": data.get("dll"),
        "base": data.get("base"),
        "pipe": data.get("pipe") or client.pipe,
        "elapsed_ms": data.get("elapsed_ms"),
        "version": (client.payload_info or {}).get("version"),
        "arch": (client.payload_info or {}).get("arch"),
        "executor_ready": executor.get("ready"),
        "executor_reason": executor.get("reason"),
        "missing": executor.get("missing") or [],
    })


def tool_detach(runtime: Runtime, args: Dict[str, Any]) -> str:
    pid = _int_arg(args, "pid", minimum=1)
    client = runtime._client
    if client is not None and client.oneshot:
        # В one-shot режиме резидентно ничего не живёт: каждый запрос поднимал payload
        # заново и тот вернулся. Отключать нечего.
        runtime.close()
        return _text({"ok": True, "pid": pid or runtime.pid, "note": "one-shot: агент не резидентный"})
    live = client if client is not None and client.connected else None
    result = injector_detach(pid=pid or runtime.pid, client=live,
                             process=runtime.process)
    runtime.close()
    return _text(result)


def tool_status(runtime: Runtime, args: Dict[str, Any]) -> str:
    client = runtime.client
    state = client.state()
    state["target"] = client.target
    return _text(state)


def tool_exec(runtime: Runtime, args: Dict[str, Any]) -> str:
    script = _str_arg(args, "script", required=True)
    timeout_ms = _int_arg(args, "timeout_ms", default=15000, minimum=1, maximum=120000)
    response = runtime.client.exec(script, timeout_ms=timeout_ms)
    return _text(_exec_payload(response))


def tool_exec_file(runtime: Runtime, args: Dict[str, Any]) -> str:
    name = _str_arg(args, "path", required=True)
    timeout_ms = _int_arg(args, "timeout_ms", default=15000, minimum=1, maximum=120000)
    path, text = runtime.read_script(name)
    response = runtime.client.exec(text, timeout_ms=timeout_ms)
    payload = _exec_payload(response)
    payload["path"] = runtime.relative(path)
    return _text(payload)


def tool_console(runtime: Runtime, args: Dict[str, Any]) -> str:
    limit = _int_arg(args, "limit", default=200, minimum=1, maximum=512)
    lines = runtime.client.console(limit)
    return _text({"count": len(lines), "lines": lines})


def tool_wait_console(runtime: Runtime, args: Dict[str, Any]) -> str:
    pattern = _str_arg(args, "pattern", required=True)
    timeout_ms = _int_arg(args, "timeout_ms", default=15000, minimum=1, maximum=120000)
    since_index = _int_arg(args, "since_index", default=0, minimum=0)
    result = runtime.client.wait_for(pattern, timeout_ms=timeout_ms,
                                     since_index=since_index or 0)
    return _text(result)


def tool_tail_console(runtime: Runtime, args: Dict[str, Any]) -> str:
    n = _int_arg(args, "n", default=50, minimum=1, maximum=512)
    lines = runtime.client.tail(n)
    return _text({"count": len(lines), "lines": lines})


def tool_run(runtime: Runtime, args: Dict[str, Any]) -> str:
    script = _str_arg(args, "script")
    path = _str_arg(args, "path")
    if bool(script) == bool(path):
        raise _bad("нужен ровно один из script или path")
    pattern = _str_arg(args, "pattern")
    timeout_ms = _int_arg(args, "timeout_ms", default=30000, minimum=1, maximum=120000)
    if path:
        path_obj, text = runtime.read_script(path)
        result = runtime.client.exec_and_wait(text, pattern=pattern,
                                              timeout_ms=timeout_ms)
        result["path"] = runtime.relative(path_obj)
    else:
        result = runtime.client.exec_and_wait(script, pattern=pattern,
                                              timeout_ms=timeout_ms)
    return _text(result)


def tool_diagnose(runtime: Runtime, args: Dict[str, Any]) -> str:
    return _text(runtime.client.diagnose()["executor"])


def tool_list_scripts(runtime: Runtime, args: Dict[str, Any]) -> str:
    return _text({
        "scripts_dir": str(runtime.scripts_dir),
        "scripts": runtime.list_scripts(),
        "snippets": list(luau.SNIPPET_NAMES),
    })


def tool_read_script(runtime: Runtime, args: Dict[str, Any]) -> str:
    name = _str_arg(args, "path", required=True)
    path, text = runtime.read_script(name)
    return _text({"path": runtime.relative(path), "bytes": len(text.encode("utf-8")),
                  "content": text})


def tool_write_script(runtime: Runtime, args: Dict[str, Any]) -> str:
    name = _str_arg(args, "path", required=True)
    content = _str_arg(args, "content", required=True)
    path, size = runtime.write_script(name, content)
    return _text({"ok": True, "path": runtime.relative(path), "bytes": size})


def tool_run_script(runtime: Runtime, args: Dict[str, Any]) -> str:
    name = _str_arg(args, "path", required=True)
    timeout_ms = _int_arg(args, "timeout_ms", default=15000, minimum=1, maximum=120000)
    path, text = runtime.read_script(name)
    response = runtime.client.exec(text, timeout_ms=timeout_ms)
    payload = _exec_payload(response)
    payload["path"] = runtime.relative(path)
    return _text(payload)


def tool_players(runtime: Runtime, args: Dict[str, Any]) -> str:
    timeout_ms = _int_arg(args, "timeout_ms", default=15000, minimum=1, maximum=120000)
    response = runtime.client.exec(luau.players(), timeout_ms=timeout_ms)
    return _text(_exec_payload(response))


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "blox_attach",
        "description": ("Inject bloxagent.dll into the game (or attach to an already "
                        "injected process), wait for the named pipe and report executor "
                        "readiness. Pass pid, or process name to use its main pid."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer", "minimum": 1, "description": "target process id"},
                "process": {"type": "string",
                            "description": "process name, default RobloxPlayerBeta.exe"},
                "dll": {"type": "string", "description": "path to bloxagent.dll"},
                "method": {"type": "string", "enum": ["manual", "crt", "apc", "hijack"],
                           "description": "injection method, default manual"},
            },
        },
    },
    {
        "name": "blox_detach",
        "description": ("Ask the payload to shut its pipe down (best effort) and drop the "
                        "client. The DLL stays mapped in the target process."),
        "inputSchema": {
            "type": "object",
            "properties": {"pid": {"type": "integer", "minimum": 1}},
        },
    },
    {
        "name": "blox_status",
        "description": ("Payload state: pid, version, uptime, loaded modules, game module, "
                        "executor readiness and why it is not ready."),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "blox_state",
        "description": ("Alias of blox_status (same payload state): pid, version, uptime, "
                        "loaded modules, game module, executor readiness and why it is not "
                        "ready."),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "blox_exec",
        "description": ("Execute a Luau chunk in the game. Returns output lines captured "
                        "from print/warn plus the chunk return value. Every call is a fresh "
                        "chunk: state must live in globals or a script file."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "script": {"type": "string", "description": "Luau source"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 120000,
                               "description": "exec timeout, default 15000"},
            },
            "required": ["script"],
        },
    },
    {
        "name": "blox_exec_file",
        "description": "Read a file under scripts/ and execute it as a Luau chunk.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "path relative to scripts/"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 120000},
            },
            "required": ["path"],
        },
    },
    {
        "name": "blox_console",
        "description": ("Tail of the payload ring buffer (512 lines) with print/warn output "
                        "captured across all exec calls."),
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 512,
                                     "description": "lines to return, default 200"}},
        },
    },
    {
        "name": "blox_wait_console",
        "description": ("Poll the console ring buffer until the line text matches a "
                        "regex, then return matched, match, lines and elapsed_ms. On "
                        "timeout ok=false with reason=timeout; lines keep what arrived. "
                        "since_index starts from that line of the current window (0 = "
                        "whole window, so an old line can match immediately)."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Python regex on line text"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 120000,
                               "description": "wait budget, default 15000"},
                "since_index": {"type": "integer", "minimum": 0,
                                "description": "first line of the window to scan"},
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "blox_tail_console",
        "description": ("Only the lines added since the previous tail/wait/run call for "
                        "this session (cursor based, no duplicates). Returns count and "
                        "lines with t/level/text."),
        "inputSchema": {
            "type": "object",
            "properties": {"n": {"type": "integer", "minimum": 1, "maximum": 512,
                                 "description": "max lines to return, default 50"}},
        },
    },
    {
        "name": "blox_run",
        "description": ("Execute Luau from script or a scripts/ path and wait for a "
                        "console line in one call. With pattern: waits for the regex. "
                        "Without pattern: returns lines produced by the exec immediately "
                        "and ok=false if an error line was produced. An exec error "
                        "(executor_not_ready/busy/timeout) returns at once with "
                        "reason=exec_error. Returns ok, lines, matched, match, elapsed_ms, "
                        "reason, error, code and exec{output,result,duration_ms}."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "script": {"type": "string", "description": "Luau source"},
                "path": {"type": "string", "description": "path relative to scripts/"},
                "pattern": {"type": "string",
                            "description": "regex to wait for in the console"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 120000,
                               "description": "exec and wait budget, default 30000"},
            },
        },
    },
    {
        "name": "blox_diagnose",
        "description": ("Re-run executor pattern scanning and return per-pattern hit counts, "
                        "resolved addresses, missing names and the offsets file path. Use it "
                        "to understand why the executor is not ready."),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "blox_list_scripts",
        "description": "List .lua/.luau/.txt files under scripts/ with sizes.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "blox_read_script",
        "description": "Read a script from scripts/. Paths are relative to scripts/.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "blox_write_script",
        "description": ("Create or overwrite a script under scripts/ (UTF-8, max 4 MiB). "
                        "Absolute paths and .. traversal are rejected."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "path relative to scripts/"},
                "content": {"type": "string", "description": "full Luau source"},
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "blox_run_script",
        "description": "Read a script under scripts/ and run it, like blox_exec_file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 120000},
            },
            "required": ["path"],
        },
    },
    {
        "name": "blox_players",
        "description": ("Run the built-in players snippet: names, display names, user ids, "
                        "teams and distance to the local player."),
        "inputSchema": {
            "type": "object",
            "properties": {"timeout_ms": {"type": "integer", "minimum": 1, "maximum": 120000}},
        },
    },
]

TOOL_HANDLERS: Dict[str, Callable[[Runtime, Dict[str, Any]], str]] = {
    "blox_attach": tool_attach,
    "blox_detach": tool_detach,
    "blox_status": tool_status,
    "blox_state": tool_status,
    "blox_exec": tool_exec,
    "blox_exec_file": tool_exec_file,
    "blox_console": tool_console,
    "blox_wait_console": tool_wait_console,
    "blox_tail_console": tool_tail_console,
    "blox_run": tool_run,
    "blox_diagnose": tool_diagnose,
    "blox_list_scripts": tool_list_scripts,
    "blox_read_script": tool_read_script,
    "blox_write_script": tool_write_script,
    "blox_run_script": tool_run_script,
    "blox_players": tool_players,
}


class _RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


class Server:
    """Построчный JSON-RPC 2.0 поверх stdin/stdout."""

    def __init__(self, runtime: Runtime, stdin=None, stdout=None) -> None:
        self.runtime = runtime
        self.stdin = stdin if stdin is not None else sys.stdin
        self.stdout = stdout if stdout is not None else sys.stdout
        self.stopping = False

    # --- транспорт ---

    def _send(self, payload: Dict[str, Any]) -> None:
        self.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        self.stdout.flush()

    def _safe_send(self, payload: Dict[str, Any]) -> bool:
        """Пишет ответ; False — клиент закрыл stdout, работу пора прекращать."""
        try:
            self._send(payload)
            return True
        except (BrokenPipeError, OSError):
            self.stopping = True
            return False

    def _error(self, msg_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

    def _result(self, msg_id: Any, result: Any) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    # --- обработка ---

    def serve(self) -> int:
        while not self.stopping:
            try:
                line = self.stdin.readline()
            except KeyboardInterrupt:
                break
            except UnicodeDecodeError:
                # Строка не в UTF-8: клиент должен получить ошибку, а не тишину.
                if not self._safe_send(self._error(
                        None, -32700, "Parse error: строка входа не UTF-8")):
                    break
                continue
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                if not self._safe_send(self._error(None, -32700, "Parse error: %s" % exc)):
                    break
                continue
            if isinstance(message, list):
                replies = [reply for reply in (self._handle(item) for item in message) if reply]
                if replies and not self._safe_send(replies):
                    break
                continue
            reply = self._handle(message)
            if reply is not None and not self._safe_send(reply):
                break
        return 0

    def _handle(self, message: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(message, dict):
            return self._error(None, -32600, "Invalid Request")
        method = message.get("method")
        msg_id = message.get("id")
        notification = "id" not in message
        if not isinstance(method, str) or not method:
            return None if notification else self._error(msg_id, -32600, "Invalid Request: нет method")
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return None if notification else self._error(msg_id, -32602, "params должен быть объектом")
        try:
            result = self._dispatch(method, params)
        except _RpcError as exc:
            return None if notification else self._error(msg_id, exc.code, exc.message)
        except Exception as exc:  # сервер не должен падать от одного запроса
            traceback.print_exc(file=sys.stderr)
            return None if notification else self._error(msg_id, -32603,
                                                         "Internal error: %s: %s"
                                                         % (type(exc).__name__, exc))
        if notification or result is None:
            return None
        return self._result(msg_id, result)

    def _dispatch(self, method: str, params: Dict[str, Any]) -> Any:
        if method == "initialize":
            return {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": INSTRUCTIONS,
            }
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            return self._call_tool(params)
        if method == "shutdown":
            self.stopping = True
            self.runtime.close()
            return {}
        raise _RpcError(-32601, "Method not found: %s" % method)

    def _call_tool(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise _RpcError(-32602, "tools/call: name обязателен")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise _RpcError(-32602, "tools/call: arguments должен быть объектом")
        handler = TOOL_HANDLERS.get(name)
        if handler is None:
            return self._tool_error("unknown_tool: %r; есть: %s"
                                    % (name, ", ".join(sorted(TOOL_HANDLERS))))
        try:
            text = handler(self.runtime, arguments)
        except (BloxError, ProtocolError, InjectorError) as exc:
            return self._tool_error(str(exc))
        except (ValueError, OSError) as exc:
            return self._tool_error("%s: %s" % (type(exc).__name__, exc))
        except Exception as exc:
            traceback.print_exc(file=sys.stderr)
            return self._tool_error("internal: %s: %s" % (type(exc).__name__, exc))
        return {"content": [{"type": "text", "text": text}], "isError": False}

    @staticmethod
    def _tool_error(text: str) -> Dict[str, Any]:
        return {"content": [{"type": "text", "text": "error: " + text}], "isError": True}


def _parse_address(value: Optional[str]) -> Optional[Tuple[str, int]]:
    if not value:
        return None
    host, _, port = value.rpartition(":")
    if not host or not port.isdigit():
        raise SystemExit("error: --address ждёт host:port")
    return (host, int(port))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bloxagent-mcp",
        description="MCP-сервер BloxAgent (stdio JSON-RPC 2.0)",
    )
    parser.add_argument("--project", default=None, help="корень BloxAgent (тут ищется scripts\\)")
    parser.add_argument("--scripts", default=None, help="каталог скриптов")
    parser.add_argument("--pid", type=int, default=None, help="PID цели по умолчанию")
    parser.add_argument("--pipe", default=None, help="явный путь пайпа")
    parser.add_argument("--address", default=None, help="host:port TCP-мока вместо пайпа")
    parser.add_argument("--connect-timeout", type=float, default=5.0)
    parser.add_argument("--process", default=DEFAULT_PROCESS,
                        help="имя процесса игры по умолчанию (для blox_attach и авто-pid)")
    args = parser.parse_args(argv)

    # MCP stdio — это UTF-8 по спеке. На русской Windows locale даёт cp1251, из-за
    # чего кириллица в script/content приезжала бы мусором. Переключаем явно.
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    runtime = Runtime(project=args.project, scripts=args.scripts, pid=args.pid,
                      pipe=args.pipe, address=_parse_address(args.address),
                      connect_timeout=args.connect_timeout, process=args.process)
    print("bloxagent mcp %s: scripts=%s pid=%s pipe=%s process=%s"
          % (__version__, runtime.scripts_dir, runtime.pid, runtime.pipe or "-",
             runtime.process),
          file=sys.stderr)
    server = Server(runtime)
    try:
        return server.serve()
    finally:
        runtime.close()


if __name__ == "__main__":
    raise SystemExit(main())