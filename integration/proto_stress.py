#!/usr/bin/env python3
"""proto_stress.py - стресс-тест пайпа BloxAgent против настоящего payload'а.

Сценарий целиком на своём notepad.exe (Roblox и чужие процессы не трогаются):
  * attach manual -> 200 подряд ping, 50 подряд state;
  * console --limit на пустом (после clear) и забитом (520 подключений) логе;
  * мусорные кадры: длина 0, >16 МиБ, битый JSON, неизвестный cmd, id не число,
    100 КБ вложенности, ровно 16 МиБ;
  * полукадр с обрывом хендла и повторный вход в accept;
  * busy второго клиента;
  * shutdown: пайп исчезает, процесс жив. Повторный attach в тот же процесс
    НЕ делается: несколько инжектов в один процесс роняют его (известное
    ограничение, здесь это осознанно не проверяется).

Каждый злой кадр заканчивается проверкой, что агент отвечает на ping.

Запуск:
  python integration/proto_stress.py --report reports/PROTO_STRESS.md
  python integration/proto_stress.py --pid 1234        # уже запущенный notepad
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import struct
import subprocess
import sys
import time
from ctypes import wintypes as wt
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.path.join(ROOT, "build", "bin")
DEFAULT_INJECTOR = os.path.join(BIN, "blox-inject.exe")
DEFAULT_DLL = os.path.join(BIN, "bloxagent.dll")

PIPE_PREFIX = "\\\\.\\pipe\\BloxAgent."
PIPE_DIR = "\\\\.\\pipe\\"
FRAME_MAX = 16 * 1024 * 1024

CONNECT_TIMEOUT = 5.0
REQ_TIMEOUT = 10.0
EVIL_TIMEOUT = 2.0

PING_N = 200
STATE_N = 50
LOG_FILL = 520

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001 - старый python без reconfigure
    pass


# ----------------------------------------------------------------- Win32
k32 = ctypes.WinDLL("kernel32", use_last_error=True)

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
TH32CS_SNAPPROCESS = 0x2
INVALID_HANDLE = ctypes.c_void_p(-1).value

ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_BROKEN_PIPE = 109
ERROR_PIPE_BUSY = 231
ERROR_NO_DATA = 232
ERROR_PIPE_NOT_CONNECTED = 233
ERROR_MORE_DATA = 234
ERROR_IO_PENDING = 997
ERROR_OPERATION_ABORTED = 995
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wt.DWORD),
        ("OffsetHigh", wt.DWORD),
        ("hEvent", wt.HANDLE),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                            wt.DWORD, wt.DWORD, wt.HANDLE]
k32.ReadFile.restype = wt.BOOL
k32.ReadFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD,
                         ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED)]
k32.WriteFile.restype = wt.BOOL
k32.WriteFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD,
                          ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED)]
k32.GetOverlappedResult.restype = wt.BOOL
k32.GetOverlappedResult.argtypes = [wt.HANDLE, ctypes.POINTER(OVERLAPPED),
                                    ctypes.POINTER(wt.DWORD), wt.BOOL]
k32.WaitForSingleObject.restype = wt.DWORD
k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
k32.CancelIoEx.restype = wt.BOOL
k32.CancelIoEx.argtypes = [wt.HANDLE, ctypes.POINTER(OVERLAPPED)]
k32.CreateEventW.restype = wt.HANDLE
k32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
k32.ResetEvent.restype = wt.BOOL
k32.ResetEvent.argtypes = [wt.HANDLE]
k32.CloseHandle.restype = wt.BOOL
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.WaitNamedPipeW.restype = wt.BOOL
k32.WaitNamedPipeW.argtypes = [wt.LPCWSTR, wt.DWORD]
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Process32FirstW.restype = wt.BOOL
k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.Process32NextW.restype = wt.BOOL
k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]


# ----------------------------------------------------------------- пайп
class PipeClosed(Exception):
    """Пир закрыл пайп или Win32 вернул ошибку вместо байтов."""

    def __init__(self, code: int, where: str) -> None:
        self.code = int(code)
        super().__init__("закрыто на %s, winerror=%d" % (where, self.code))


class PipeTimeout(Exception):
    """Ответ не пришёл за отведённое время: для протокола это зависание."""

    def __init__(self, where: str, want: int) -> None:
        super().__init__("таймаут %s (%d байт)" % (where, want))


class ConnectFailed(Exception):
    pass


class Pipe:
    """Клиент пайпа на overlapped I/O: точные таймауты и обрыв в нужный момент."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.h: Optional[int] = None
        self.ev: Optional[int] = None
        self._orphans: List[Any] = []

    def connect(self, timeout: float = CONNECT_TIMEOUT) -> "Pipe":
        deadline = time.monotonic() + timeout
        last = 0
        while True:
            h = k32.CreateFileW(self.path, GENERIC_READ | GENERIC_WRITE, 0, None,
                                OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None)
            if h != INVALID_HANDLE:
                self.h = h
                self.ev = k32.CreateEventW(None, True, False, None)
                return self
            last = ctypes.get_last_error()
            left = deadline - time.monotonic()
            if left <= 0:
                raise ConnectFailed("CreateFile %s: winerror=%d" % (self.path, last))
            if last == ERROR_PIPE_BUSY:
                wait_ms = int(min(0.2, left) * 1000)
                k32.WaitNamedPipeW(self.path, wait_ms if wait_ms > 0 else 1)
            else:
                time.sleep(0.005)

    def close(self) -> None:
        if self.h is not None:
            k32.CancelIoEx(self.h, None)
            k32.CloseHandle(self.h)
            self.h = None
        if self.ev is not None:
            k32.CloseHandle(self.ev)
            self.ev = None

    def __enter__(self) -> "Pipe":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def _read_chunk(self, buf: Any, off: int, n: int, timeout_ms: int) -> int:
        k32.ResetEvent(self.ev)
        ov = OVERLAPPED()
        ov.hEvent = self.ev
        got = wt.DWORD(0)
        ok = k32.ReadFile(self.h, ctypes.byref(buf, off), n, ctypes.byref(got),
                          ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err == ERROR_MORE_DATA:
                return int(got.value)
            if err != ERROR_IO_PENDING:
                raise PipeClosed(err, "read")
            r = k32.WaitForSingleObject(self.ev, timeout_ms)
            if r == WAIT_TIMEOUT:
                k32.CancelIoEx(self.h, ctypes.byref(ov))
                k32.WaitForSingleObject(self.ev, 2000)
                self._orphans.append(ov)
                raise PipeTimeout("read", n)
            if r != WAIT_OBJECT_0:
                raise PipeClosed(r, "wait")
            if not k32.GetOverlappedResult(self.h, ctypes.byref(ov),
                                           ctypes.byref(got), False):
                err = ctypes.get_last_error()
                if err == ERROR_OPERATION_ABORTED:
                    raise PipeTimeout("read", n)
                raise PipeClosed(err, "read")
        return int(got.value)

    def read_exact(self, n: int, timeout: float = EVIL_TIMEOUT) -> bytes:
        buf = ctypes.create_string_buffer(n)
        total = 0
        deadline = time.monotonic() + timeout
        while total < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise PipeTimeout("read", n)
            got = self._read_chunk(buf, total, n - total, max(1, int(left * 1000)))
            if got == 0:
                raise PipeClosed(ERROR_BROKEN_PIPE, "eof")
            total += got
        return buf.raw[:n]

    def write_all(self, data: bytes, timeout: float = CONNECT_TIMEOUT) -> None:
        if not data:
            return
        view = (ctypes.c_char * len(data)).from_buffer_copy(data)
        off = 0
        deadline = time.monotonic() + timeout
        while off < len(data):
            left = deadline - time.monotonic()
            if left <= 0:
                raise PipeTimeout("write", len(data))
            k32.ResetEvent(self.ev)
            ov = OVERLAPPED()
            ov.hEvent = self.ev
            got = wt.DWORD(0)
            ok = k32.WriteFile(self.h, ctypes.byref(view, off), len(data) - off,
                               ctypes.byref(got), ctypes.byref(ov))
            if not ok:
                err = ctypes.get_last_error()
                if err != ERROR_IO_PENDING:
                    raise PipeClosed(err, "write")
                r = k32.WaitForSingleObject(self.ev, max(1, int(left * 1000)))
                if r == WAIT_TIMEOUT:
                    k32.CancelIoEx(self.h, ctypes.byref(ov))
                    k32.WaitForSingleObject(self.ev, 2000)
                    self._orphans.append(ov)
                    raise PipeTimeout("write", len(data))
                if r != WAIT_OBJECT_0:
                    raise PipeClosed(r, "wait")
                if not k32.GetOverlappedResult(self.h, ctypes.byref(ov),
                                               ctypes.byref(got), False):
                    err = ctypes.get_last_error()
                    if err == ERROR_OPERATION_ABORTED:
                        raise PipeTimeout("write", len(data))
                    raise PipeClosed(err, "write")
            if int(got.value) == 0:
                raise PipeClosed(ERROR_NO_DATA, "write0")
            off += int(got.value)


# ----------------------------------------------------------------- протокол
class ProtocolViolation(Exception):
    pass


_next_id = [0]


def new_id() -> int:
    _next_id[0] += 1
    return _next_id[0]


def pipe_path(pid: int) -> str:
    return "%s%d" % (PIPE_PREFIX, pid)


def frame_bytes(obj: Dict[str, Any]) -> bytes:
    body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(body) > FRAME_MAX:
        raise ValueError("тело %d байт больше лимита" % len(body))
    return struct.pack("<I", len(body)) + body


def frame_raw(body: bytes) -> bytes:
    return struct.pack("<I", len(body)) + body


def read_frame(pipe: Pipe, timeout: float = REQ_TIMEOUT) -> Dict[str, Any]:
    """Читает один ответ. Кинет PipeClosed/PipeTimeout, если соединение умерло."""
    hdr = pipe.read_exact(4, timeout)
    length = struct.unpack("<I", hdr)[0]
    if length == 0:
        return {"kind": "zero", "obj": None, "length": 0, "raw": b"",
                "error": "кадр нулевой длины"}
    if length > FRAME_MAX:
        return {"kind": "oversized", "obj": None, "length": length, "raw": b"",
                "error": "заявлено %d байт при лимите %d" % (length, FRAME_MAX)}
    body = pipe.read_exact(length, timeout)
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"kind": "garbage", "obj": None, "length": length, "raw": body,
                "error": str(exc)[:200]}
    if not isinstance(obj, dict):
        return {"kind": "garbage", "obj": obj, "length": length, "raw": body,
                "error": "ответ не объект: %s" % type(obj).__name__}
    return {"kind": "frame", "obj": obj, "length": length, "raw": body, "error": ""}


def request(pipe: Pipe, cmd: str, timeout: float = REQ_TIMEOUT,
            **fields: Any) -> Tuple[Dict[str, Any], float, int]:
    """Один запрос-ответ. Возвращает (ответ, мс, размер кадра)."""
    rid = new_id()
    req: Dict[str, Any] = {"id": rid, "cmd": cmd}
    req.update(fields)
    t0 = time.perf_counter()
    pipe.write_all(frame_bytes(req), timeout=timeout)
    res = read_frame(pipe, timeout)
    ms = (time.perf_counter() - t0) * 1000.0
    if res["kind"] != "frame":
        raise ProtocolViolation("ответ на %s не кадр: %s" % (cmd, describe(res)))
    resp = res["obj"]
    if resp.get("id") != rid:
        raise ProtocolViolation("id не совпал: ждали %r, пришло %r" % (rid, resp.get("id")))
    if not isinstance(resp.get("ok"), bool):
        raise ProtocolViolation("в ответе нет булева ok: %r" % (resp,))
    return resp, ms, res["length"]


def describe(res: Dict[str, Any]) -> str:
    kind = res["kind"]
    if kind == "frame":
        obj = res["obj"]
        if obj.get("ok") is True:
            keys = ",".join(sorted(str(k) for k in obj.keys()))
            return "ok=true id=%r, ключи: %s" % (obj.get("id"), keys)
        return "ok=false id=%r error=%r stage=%r" % (obj.get("id"), obj.get("error"),
                                                     obj.get("stage"))
    if kind == "zero":
        return "кадр нулевой длины"
    if kind == "oversized":
        return "кадр %d байт > 16 МиБ" % res["length"]
    if kind == "garbage":
        return "не JSON (%s): %r" % (res["error"], bytes(res["raw"][:80]))
    return kind


def expect_ok(resp: Dict[str, Any], what: str) -> None:
    if resp.get("ok") is not True:
        raise ProtocolViolation("%s: ok=false (%r)" % (what, resp.get("error")))


def percentile(values: List[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    k = int(round((q / 100.0) * (len(ordered) - 1)))
    return ordered[max(0, min(len(ordered) - 1, k))]


def stats(values: List[float]) -> Dict[str, float]:
    if not values:
        return {"n": 0, "min": 0.0, "avg": 0.0, "p50": 0.0, "p99": 0.0, "max": 0.0}
    return {"n": len(values), "min": min(values), "avg": sum(values) / len(values),
            "p50": percentile(values, 50), "p99": percentile(values, 99),
            "max": max(values)}

# ----------------------------------------------------------------- мишень
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000

k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.TerminateProcess.restype = wt.BOOL
k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]


def process_table() -> Dict[int, str]:
    """pid -> имя exe. Через Toolhelp, без открытия чужих процессов."""
    table: Dict[int, str] = {}
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE:
        return table
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            table[int(pe.th32ProcessID)] = str(pe.szExeFile)
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return table


def notepad_pids() -> List[int]:
    return sorted(pid for pid, name in process_table().items() if name.lower() == "notepad.exe")


def pid_alive(pid: int) -> bool:
    return pid in process_table()


def kill_pid(pid: int) -> bool:
    """Убивает ровно один pid. Вызывается только для своего notepad."""
    h = k32.OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, False, pid)
    if not h or h == INVALID_HANDLE:
        return False
    try:
        return bool(k32.TerminateProcess(h, 1))
    finally:
        k32.CloseHandle(h)


def pipe_names() -> List[str]:
    try:
        return os.listdir(PIPE_DIR)
    except OSError:
        return []


def pipe_exists(pid: int) -> bool:
    want = "BloxAgent.%d" % pid
    return any(name == want for name in pipe_names())


def wait_pipe_gone(pid: int, timeout: float) -> Optional[float]:
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout:
        if not pipe_exists(pid):
            return (time.perf_counter() - t0) * 1000.0
        time.sleep(0.02)
    return None


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def spawn_notepad(st: "Stress") -> Tuple[Optional[subprocess.Popen], int]:
    """Свой notepad. Если Win11 отдал окно чужому процессу - берём новый pid."""
    baseline = set(notepad_pids())
    proc = subprocess.Popen(["notepad.exe"])
    time.sleep(1.2)
    if proc.poll() is None:
        return proc, proc.pid
    # одноэкземплярный блокнот: наша копия отдала вкладку уже живому процессу
    deadline = time.time() + 6.0
    while time.time() < deadline:
        fresh = sorted(set(notepad_pids()) - baseline)
        if fresh:
            st.extra.append("notepad.exe отдал окно существующему процессу; взяли свежий pid=%d" % fresh[0])
            return proc, fresh[0]
        time.sleep(0.2)
    return proc, 0


def run_injector(injector: str, args: List[str], timeout: float = 90.0) -> Dict[str, Any]:
    proc = subprocess.run([injector] + args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)
    lines = (proc.stdout or "").strip().splitlines()
    if not lines:
        raise RuntimeError("инжектор молчит (rc=%d): %s"
                           % (proc.returncode, (proc.stderr or "")[-800:]))
    try:
        out = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise RuntimeError("инжектор вернул не JSON: %r (%s)" % (lines[-1][:300], exc))
    if not isinstance(out, dict):
        raise RuntimeError("инжектор вернул не объект: %r" % (out,))
    out["_rc"] = proc.returncode
    return out


# ----------------------------------------------------------------- прогон
@dataclass
class EvilCase:
    name: str
    sent: str
    expect: str
    send: Callable[[Pipe], None]


class Stress:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []
        self.cases: List[Dict[str, Any]] = []
        self.findings: List[Dict[str, str]] = []
        self.lat: Dict[str, List[float]] = {"ping": [], "state": [], "console": [], "recover": []}
        self.meta: Dict[str, Any] = {}
        self.state_info: Dict[str, Any] = {}
        self.console_info: Dict[str, Any] = {}
        self.extra: List[str] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": detail})
        print(("  OK   " if ok else "  FAIL ") + name + ((" - " + detail) if detail else ""))
        return ok

    def finding(self, title: str, expect: str, actual: str, where: str = "") -> None:
        if any(item["title"] == title for item in self.findings):
            return
        self.findings.append({"title": title, "expect": expect, "actual": actual, "where": where})
        print("  !!! " + title + ": " + actual)


def phase_ping(st: Stress, pid: int) -> None:
    print()
    print("[1] %d x ping" % PING_N)
    lost = 0
    first_fail = ""
    first: Dict[str, Any] = {}
    with Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT) as p:
        for i in range(PING_N):
            try:
                resp, ms, _ = request(p, "ping", 5.0)
            except (PipeClosed, PipeTimeout, ProtocolViolation) as exc:
                lost += 1
                first_fail = "разрыв на #%d: %s" % (i + 1, exc)
                break
            if resp.get("ok") is not True or resp.get("pong") is not True:
                lost += 1
                first_fail = "#%d: %r" % (i + 1, resp)
                break
            if i == 0:
                first = resp
            st.lat["ping"].append(ms)
    if first:
        st.check("ping: pong=true, pid и version на месте",
                 first.get("pong") is True and first.get("pid") == pid
                 and isinstance(first.get("version"), str),
                 "pid=%r version=%r" % (first.get("pid"), first.get("version")))
    st.check("%d ping в одном соединении без разрыва" % PING_N,
             lost == 0 and len(st.lat["ping"]) == PING_N,
             first_fail or "n=%d" % len(st.lat["ping"]))


def phase_pipeline(st: Stress, pid: int) -> None:
    print()
    print("[2] пакет из 10 кадров одним write")
    ids: List[int] = []
    chunks: List[bytes] = []
    for _ in range(10):
        rid = new_id()
        ids.append(rid)
        chunks.append(frame_bytes({"id": rid, "cmd": "ping"}))
    with Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT) as p:
        t0 = time.perf_counter()
        p.write_all(b"".join(chunks), 5.0)
        got: List[Any] = []
        for _ in range(10):
            res = read_frame(p, 5.0)
            if res["kind"] != "frame":
                raise ProtocolViolation("ответ на пайплайн не кадр: %s" % describe(res))
            got.append(res["obj"].get("id"))
        ms = (time.perf_counter() - t0) * 1000.0
    st.check("10 кадров одним write: 10 ответов в том же порядке", got == ids,
             "id: %s, %.2f мс" % (got, ms))


def phase_sync(st: Stress, pid: int) -> None:
    print()
    print("[3] битый и валидный кадр одним write")
    good_id = new_id()
    payload = frame_raw(b'{"id":7,"cmd":') + frame_bytes({"id": good_id, "cmd": "ping"})
    with Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT) as p:
        p.write_all(payload, 5.0)
        first = read_frame(p, 5.0)
        second = read_frame(p, 5.0)
    ok_first = (first["kind"] == "frame" and first["obj"].get("ok") is False
                and str(first["obj"].get("error", "")).startswith("bad_request"))
    ok_second = (second["kind"] == "frame" and second["obj"].get("ok") is True
                 and second["obj"].get("id") == good_id)
    st.check("после bad_request сервер не сбился с границы кадра",
             ok_first and ok_second, "%s -> %s" % (describe(first), describe(second)))


def phase_busy(st: Stress, pid: int) -> None:
    print()
    print("[4] busy: второй клиент при занятом пайпе")
    with Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT) as first:
        other = Pipe(pipe_path(pid))
        t0 = time.perf_counter()
        ok = False
        detail = ""
        try:
            other.connect(0.8)
            detail = "второй клиент подключился за %.0f мс (ждали busy)" % ((time.perf_counter() - t0) * 1000.0)
        except ConnectFailed as exc:
            detail = "%s за %.0f мс" % (exc, (time.perf_counter() - t0) * 1000.0)
            ok = "winerror=231" in str(exc)
        finally:
            other.close()
        st.check("второй клиент получает busy, а не висит", ok, detail)
        resp, ms, _ = request(first, "ping", 3.0)
        st.check("первый клиент жив после busy", resp.get("ok") is True, "%.2f мс" % ms)


def phase_state(st: Stress, pid: int) -> None:
    print()
    print("[5] %d x state" % STATE_N)
    counts: List[int] = []
    sizes: List[int] = []
    times: List[float] = []
    first: Dict[str, Any] = {}
    with Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT) as p:
        for i in range(STATE_N):
            resp, ms, flen = request(p, "state", 30.0)
            expect_ok(resp, "state")
            if i == 0:
                first = resp
            modules = resp.get("modules")
            counts.append(len(modules) if isinstance(modules, list) else -1)
            sizes.append(flen)
            times.append(ms)
    st.lat["state"] = times
    executor = first.get("executor") if isinstance(first.get("executor"), dict) else {}
    st.state_info = {"modules": counts[0] if counts else 0,
                     "frame_min": min(sizes) if sizes else 0,
                     "frame_max": max(sizes) if sizes else 0,
                     "variants": len(set(counts)),
                     "size_variants": len(set(sizes)),
                     "executor_ready": executor.get("ready"),
                     "executor_reason": executor.get("reason"),
                     "module_found": first.get("module_found"),
                     "version": first.get("version")}
    st.check("state: модулей столько же во всех %d ответах" % STATE_N,
             len(set(counts)) == 1 and (counts[0] if counts else 0) > 0,
             "модулей=%d, вариантов=%d" % (counts[0] if counts else -1, len(set(counts))))
    st.check("state: размер кадра не скачет", (max(sizes) - min(sizes)) <= 4,
             "%d..%d байт (разница только из-за разрядности uptime_ms)"
             % (min(sizes), max(sizes)))
    st.check("state: executor.ready=false на notepad", executor.get("ready") is False,
             "reason=%r" % executor.get("reason"))
    st.check("state: module_found=false на notepad", first.get("module_found") is False,
             "game=%r" % (first.get("game"),))


def phase_console_empty(st: Stress, pid: int) -> None:
    print()
    print("[6] console на пустом логе")
    with Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT) as p:
        resp, _, _ = request(p, "clear", 5.0)
        expect_ok(resp, "clear")
        resp, ms, flen = request(p, "console", 5.0, limit=200)
        lines = resp.get("lines")
        st.check("console(limit=200) после clear = 0 строк",
                 isinstance(lines, list) and len(lines) == 0,
                 "строк=%r, кадр=%d байт, %.2f мс"
                 % (len(lines) if isinstance(lines, list) else None, flen, ms))
        st.lat["console"].append(ms)
        resp, ms, _ = request(p, "console", 5.0, limit=1)
        st.check("console(limit=1) на пустом = 0 строк", resp.get("lines") == [],
                 "%r" % (resp.get("lines"),))
        for lim in (0, 513):
            resp, _, _ = request(p, "console", 5.0, limit=lim)
            st.check("console(limit=%d) отвергнут кодом bad_request" % lim,
                     resp.get("ok") is False
                     and str(resp.get("error", "")).startswith("bad_request"),
                     "error=%r" % resp.get("error"))
        resp, ms, _ = request(p, "console", 5.0)
        st.check("console без limit = 200 по умолчанию", resp.get("lines") == [],
                 "%r" % (resp.get("lines"),))


def phase_console_filled(st: Stress, pid: int) -> None:
    print()
    print("[7] console на забитом логе (%d подключений)" % LOG_FILL)
    ok = 0
    t0 = time.perf_counter()
    for i in range(LOG_FILL):
        try:
            with Pipe(pipe_path(pid)).connect(3.0) as p:
                resp, _, _ = request(p, "ping", 3.0)
                if resp.get("ok") is True:
                    ok += 1
        except (ConnectFailed, PipeClosed, PipeTimeout, ProtocolViolation) as exc:
            print("  обрыв на подключении #%d: %s" % (i + 1, exc))
            break
    fill_s = time.perf_counter() - t0
    st.check("лог забит: %d/%d подключений прошли" % (ok, LOG_FILL), ok == LOG_FILL,
             "%.1f c" % fill_s)
    with Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT) as p:
        resp, ms, flen = request(p, "console", 10.0, limit=512)
        lines = resp.get("lines")
        n = len(lines) if isinstance(lines, list) else -1
        fresh = isinstance(lines, list) and all(
            isinstance(line, dict) and line.get("text") == "client connected"
            and isinstance(line.get("t"), int) and isinstance(line.get("level"), str)
            for line in lines)
        st.check("console(limit=512) на забитом = 512 строк", n == 512,
                 "строк=%d, кадр=%d байт, %.2f мс" % (n, flen, ms))
        st.check("кольцо отдаёт свежие записи, а не мусор", fresh,
                 "все text=client connected, t и level на месте")
        st.console_info = {"filled_lines": n, "frame": flen, "ms": ms}
        st.lat["console"].append(ms)
        resp, ms, _ = request(p, "console", 5.0, limit=1)
        st.check("console(limit=1) на забитом = 1 строка",
                 len(resp.get("lines") or []) == 1, "%d строк" % len(resp.get("lines") or []))
        resp, ms, _ = request(p, "console", 5.0, limit=200)
        st.check("console(limit=200) на забитом = 200 строк",
                 len(resp.get("lines") or []) == 200, "%d строк" % len(resp.get("lines") or []))
        resp, ms, _ = request(p, "console", 5.0)
        st.check("console без limit на забитом = 200 строк",
                 len(resp.get("lines") or []) == 200, "%d строк" % len(resp.get("lines") or []))

def nested_doc(depth: int, pad: int) -> bytes:
    """Вложенные объекты: depth уровней, внутри строка на pad байт (~100 КБ)."""
    body = '{"p":"' + ("A" * pad) + '"}'
    for _ in range(depth - 1):
        body = '{"n":' + body + '}'
    return ('{"id":1,"cmd":"ping","x":' + body + '}').encode("utf-8")


def boundary_doc() -> bytes:
    """Ровно 16 МиБ валидного JSON: граница контракта (PROTOCOL.md §2)."""
    head = b'{"id":9,"cmd":"ping","pad":"'
    tail = b'"}'
    pad = FRAME_MAX - len(head) - len(tail)
    return head + (b"A" * pad) + tail


def build_evil_cases() -> List[EvilCase]:
    cases: List[EvilCase] = []
    cases.append(EvilCase(
        "длина 0",
        "04: 00 00 00 00",
        "bad_request, соединение живо",
        lambda p: p.write_all(struct.pack("<I", 0))))
    cases.append(EvilCase(
        "длина 17 МиБ (> 16 МиБ)",
        "04: 00 00 01 01 (17825792)",
        "bad_request и закрытие, без зависания",
        lambda p: p.write_all(struct.pack("<I", 17 * 1024 * 1024))))
    cases.append(EvilCase(
        "невалидный JSON",
        '{"id":1,"cmd":',
        "bad_request",
        lambda p: p.write_all(frame_raw(b'{"id":1,"cmd":'))))
    cases.append(EvilCase(
        "неизвестный cmd",
        '{"id":5,"cmd":"nope"}',
        "unknown_cmd, id=5",
        lambda p: p.write_all(frame_bytes({"id": 5, "cmd": "nope"}))))
    cases.append(EvilCase(
        "id строкой",
        '{"id":"abc","cmd":"ping"}',
        "id копируется из запроса (PROTOCOL.md §2)",
        lambda p: p.write_all(frame_bytes({"id": "abc", "cmd": "ping"}))))
    cases.append(EvilCase(
        "id null",
        '{"id":null,"cmd":"ping"}',
        "id копируется из запроса (PROTOCOL.md §2)",
        lambda p: p.write_all(frame_bytes({"id": None, "cmd": "ping"}))))
    cases.append(EvilCase(
        "cmd 40 байт кириллицей",
        '{"id":3,"cmd":"п" x 20} (40 байт UTF-8)',
        "unknown_cmd, ответ остаётся валидным UTF-8 JSON",
        lambda p: p.write_all(frame_bytes({"id": 3, "cmd": "п" * 20}))))
    cases.append(EvilCase(
        "100 КБ вложенности, глубина 20",
        '{"id":1,"cmd":"ping","x":{"n":...}} (100 КБ, 20 уровней)',
        "ok: валидный JSON, глубина ниже лимита",
        lambda p: p.write_all(frame_raw(nested_doc(20, 100000)))))
    cases.append(EvilCase(
        "100 КБ вложенности, глубина 60",
        '{"id":1,"cmd":"ping","x":{"n":...}} (60 уровней)',
        "bad_request по лимиту глубины, без падения",
        lambda p: p.write_all(frame_raw(nested_doc(60, 100000)))))
    cases.append(EvilCase(
        "ровно 16 МиБ",
        '{"id":9,"cmd":"ping","pad":"A" x 16 МиБ}',
        "ok: кадр на верхней границе контракта",
        lambda p: p.write_all(frame_raw(boundary_doc()))))
    return cases


def phase_evil(st: Stress, pid: int) -> None:
    print()
    print("[8] злые кадры")
    for case in build_evil_cases():
        row: Dict[str, Any] = {"name": case.name, "sent": case.sent, "expect": case.expect,
                               "got": "", "conn": "", "recover": "", "ms": 0.0, "ok": False}
        st.cases.append(row)
        hung = False
        pipe = None
        try:
            pipe = Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT)
            case.send(pipe)
            try:
                res = read_frame(pipe, EVIL_TIMEOUT)
                row["got"] = describe(res)
                if res["kind"] == "frame":
                    if case.name == "неизвестный cmd":
                        st.check("unknown_cmd вернул id=5", res["obj"].get("id") == 5,
                                 "id=%r" % res["obj"].get("id"))
                    if case.name.startswith("id ") and res["obj"].get("id") == 0:
                        st.finding(
                            "id не число: ответ приходит с id=0",
                            "поле id копируется из запроса (PROTOCOL.md §2, §3)",
                            "ответ пришёл с id=0: payload подставляет дефолт json_int, клиент, сверяющий id, его не примет",
                            "payload/pipe.cpp:184 (HandleFrame -> json_int(json_get(root, \"id\"), 0))")
                    try:
                        resp, ms, _ = request(pipe, "ping", 2.0)
                        row["conn"] = "соединение живо"
                        row["recover"] = "pong в том же соединении, %.2f мс" % ms
                        row["ms"] = ms
                        row["ok"] = resp.get("ok") is True
                        st.lat["recover"].append(ms)
                    except (PipeClosed, PipeTimeout, ProtocolViolation) as exc:
                        row["conn"] = "ответ есть, дальше обрыв: %s" % exc
                else:
                    row["conn"] = "ответ не кадр"
                    if "utf-8" in str(res["error"]).lower():
                        st.check("ответ на обрезанный cmd остаётся UTF-8 JSON", False,
                                 "тело ответа не декодируется: %s" % res["error"])
                        st.finding(
                            "обрезанный по байтам cmd ломает UTF-8 в ответе",
                            "кадр ответа - UTF-8 JSON (PROTOCOL.md §2)",
                            "payload режет имя команды до 31 байта без учёта UTF-8 (pipe.cpp:193) и пишет байты в JSON как есть (util.cpp:273-274): в ответе битая последовательность, строгий клиент его не разберёт",
                            "payload/pipe.cpp:193 (nc = min(clen, sizeof(name)-1))")
            except PipeTimeout:
                row["got"] = "сервер молчит %g c" % EVIL_TIMEOUT
                row["conn"] = "зависание"
                hung = True
            except PipeClosed as exc:
                row["got"] = "соединение закрыто без ответа (winerror=%d)" % exc.code
                row["conn"] = "закрыто сервером"
        except ConnectFailed as exc:
            row["got"] = "не подключиться: %s" % exc
        finally:
            if pipe is not None:
                pipe.close()
        if not hung and not row["ok"]:
            try:
                with Pipe(pipe_path(pid)).connect(3.0) as p2:
                    resp, ms, _ = request(p2, "ping", 3.0)
                    row["recover"] = row["recover"] or "pong после переподключения, %.2f мс" % ms
                    row["ms"] = row["ms"] or ms
                    row["ok"] = resp.get("ok") is True
                    st.lat["recover"].append(ms)
            except (ConnectFailed, PipeClosed, PipeTimeout, ProtocolViolation) as exc:
                row["recover"] = "не поднялся: %s" % exc
                row["ok"] = False
        st.check("злой кадр \"%s\": агент отвечает" % case.name, row["ok"],
                 (row["got"] + "; " + row["recover"]).strip("; "))


def phase_break(st: Stress, pid: int) -> None:
    print()
    print("[9] полукадр и обрыв хендла")
    pipe = Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT)
    pipe.write_all(struct.pack("<I", 64) + b"x" * 20, 2.0)
    pipe.close()
    t0 = time.perf_counter()
    ok = False
    detail = ""
    try:
        with Pipe(pipe_path(pid)).connect(3.0) as p2:
            resp, ms, _ = request(p2, "ping", 3.0)
            ok = resp.get("ok") is True
            detail = "сервер вернулся в accept за %.0f мс, pong %.2f мс" % (
                (time.perf_counter() - t0) * 1000.0, ms)
    except (ConnectFailed, PipeClosed, PipeTimeout, ProtocolViolation) as exc:
        detail = "сервер не вернулся в accept: %s" % exc
    st.check("полукадр (заголовок 64 + 20 байт) и обрыв: снова принимает", ok, detail)
    bad = 0
    for _ in range(5):
        try:
            Pipe(pipe_path(pid)).connect(2.0).close()
        except ConnectFailed:
            bad += 1
    alive = False
    ms = 0.0
    try:
        with Pipe(pipe_path(pid)).connect(3.0) as p3:
            resp, ms, _ = request(p3, "ping", 3.0)
            alive = resp.get("ok") is True
    except (ConnectFailed, PipeClosed, PipeTimeout, ProtocolViolation):
        alive = False
    st.check("5 x connect+close: агент жив", alive and bad == 0,
             "сбоев подключения=%d, pong %.2f мс" % (bad, ms))


def phase_shutdown(st: Stress, pid: int) -> None:
    print()
    print("[10] shutdown")
    print("  повторный attach в этот процесс не делается: второй инжект его уронит")
    pipe = Pipe(pipe_path(pid)).connect(CONNECT_TIMEOUT)
    resp, ms, _ = request(pipe, "shutdown", 5.0)
    st.check("shutdown: ok=true", resp.get("ok") is True, "%.2f мс" % ms)
    try:
        res = read_frame(pipe, 1.0)
        st.check("shutdown: соединение закрыто после ответа", False,
                 "пришёл ещё кадр: %s" % describe(res))
    except PipeClosed:
        st.check("shutdown: соединение закрыто после ответа", True, "winerror=109")
    except PipeTimeout:
        st.check("shutdown: соединение закрыто после ответа", False,
                 "сервер держит соединение больше 1 c")
    pipe.close()
    gone = wait_pipe_gone(pid, 3.0)
    st.check("пайп исчез после shutdown", gone is not None,
             ("за %.0f мс" % gone) if gone is not None else "пайп на месте")
    time.sleep(1.0)
    st.check("пайп не воскрес через 1 c", not pipe_exists(pid), "BloxAgent.%d" % pid)
    probe = Pipe(pipe_path(pid))
    connected = False
    connect_err = ""
    try:
        probe.connect(0.8)
        connected = True
    except ConnectFailed as exc:
        connect_err = str(exc)
    finally:
        probe.close()
    st.check("подключиться к исчезнувшему пайпу нельзя",
             (not connected) and "winerror=2" in connect_err,
             connect_err or "CreateFile прошёл")
    st.check("процесс жив после shutdown", pid_alive(pid), "pid=%d" % pid)


# ----------------------------------------------------------------- отчёт
MANUAL_MARK = "<!-- MANUAL: разбор -->"


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace(chr(10), " ")


def build_report(st: Stress, attach: Dict[str, Any], elapsed: float) -> str:
    out: List[str] = []
    out.append("# PROTO_STRESS - стресс-тест пайпа BloxAgent")
    out.append("")
    out.append("Сгенерировано `integration/proto_stress.py`. Цель - свой `notepad.exe`, метод `%s`,"
               " Roblox не использовался." % st.meta.get("method"))
    out.append("")
    out.append("## 1. Окружение")
    out.append("")
    out.append("| что | значение |")
    out.append("| --- | --- |")
    rows = [
        ("время", st.meta.get("when")),
        ("pid цели", st.meta.get("target_pid")),
        ("DLL", st.meta.get("dll")),
        ("sha256 DLL", st.meta.get("dll_sha256")),
        ("инжектор", st.meta.get("injector")),
        ("sha256 инжектора", st.meta.get("injector_sha256")),
        ("метод", st.meta.get("method")),
        ("attach, мс", attach.get("elapsed_ms")),
        ("база образа", attach.get("base")),
        ("python", st.meta.get("python")),
        ("время прогона, с", "%.1f" % elapsed),
    ]
    for label, value in rows:
        if value is None or value == "":
            continue
        out.append("| %s | `%s` |" % (label, value))
    out.append("")
    passed = sum(1 for c in st.checks if c["ok"])
    failed = len(st.checks) - passed
    out.append("## 2. Чек-лист")
    out.append("")
    out.append("Проверок: %d, прошло: %d, провалилось: %d." % (len(st.checks), passed, failed))
    out.append("")
    out.append("| проверка | результат | детали |")
    out.append("| --- | --- | --- |")
    for check in st.checks:
        out.append("| %s | %s | %s |" % (_cell(check["name"]),
                                         "OK" if check["ok"] else "**FAIL**",
                                         _cell(check["detail"])))
    out.append("")
    out.append("## 3. Латентности")
    out.append("")
    out.append("| операция | n | min | avg | p50 | p99 | max |")
    out.append("| --- | --- | --- | --- | --- | --- | --- |")
    labels = {"ping": "%d x ping" % PING_N, "state": "%d x state" % STATE_N,
              "console": "console", "recover": "ping после злого кадра"}
    for key in ("ping", "state", "console", "recover"):
        s = stats(st.lat[key])
        out.append("| %s | %d | %.2f | %.2f | %.2f | %.2f | %.2f |" % (
            labels[key], s["n"], s["min"], s["avg"], s["p50"], s["p99"], s["max"]))
    out.append("")
    out.append("Всё в миллисекундах, замер от записи кадра до разбора ответа.")
    out.append("")
    info = st.state_info
    out.append("## 4. state")
    out.append("")
    if info:
        out.append("- модулей в ответе: %d, вариантов по %d вызовам: %d;" % (
            info["modules"], STATE_N, info["variants"]))
        out.append("- размер кадра: %d..%d байт, вариантов: %d;" % (
            info["frame_min"], info["frame_max"], info["size_variants"]))
        out.append("- `executor.ready`=%r, reason=%r, version=%r." % (
            info["executor_ready"], info["executor_reason"], info["version"]))
    else:
        out.append("фаза не дошла до данных.")
    out.append("")
    out.append("## 5. console")
    out.append("")
    if st.console_info:
        out.append("Забитый лог: %d строк в ответе на `limit=512`, кадр %d байт, %.2f мс." % (
            st.console_info["filled_lines"], st.console_info["frame"], st.console_info["ms"]))
    else:
        out.append("фаза не дошла до данных.")
    out.append("")
    out.append("## 6. Злые кадры")
    out.append("")
    out.append("| кейс | отправлено | ждали | что пришло | соединение | ping после |")
    out.append("| --- | --- | --- | --- | --- | --- |")
    for row in st.cases:
        out.append("| %s | %s | %s | %s | %s | %s |" % (
            _cell(row["name"]), _cell(row["sent"]), _cell(row["expect"]),
            _cell(row["got"]), _cell(row["conn"]), _cell(row["recover"])))
    out.append("")
    out.append("## 7. Наблюдения")
    out.append("")
    if st.findings:
        for finding in st.findings:
            out.append("- **%s** - %s" % (finding["title"], finding["actual"]))
            out.append("  ждали: %s; место: `%s`" % (finding["expect"], finding["where"]))
    else:
        out.append("расхождений с контрактом не поймано.")
    for line in st.extra:
        out.append("- " + line)
    out.append("")
    out.append("## 8. Итог")
    out.append("")
    verdict = "PASS" if failed == 0 else "FAIL"
    out.append("**%s**: %d/%d проверок." % (verdict, passed, len(st.checks)))
    out.append("")
    if failed:
        out.append("Провалены:")
        for check in st.checks:
            if not check["ok"]:
                out.append("- %s (%s)" % (check["name"], check["detail"]))
        out.append("")
    return "\n".join(out) + "\n"


def write_report(path: str, text: str) -> None:
    tail = ""
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                old = fh.read()
        except OSError:
            old = ""
        mark = old.find(MANUAL_MARK)
        if mark >= 0:
            tail = old[mark:]
    data = text + (chr(10) + tail if tail else "")
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline=chr(10)) as fh:
        fh.write(data)


# ----------------------------------------------------------------- main
def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="стресс-тест пайпа BloxAgent на notepad.exe")
    ap.add_argument("--pid", type=int, default=0, help="готовый notepad.exe; по умолчанию запускается свой")
    ap.add_argument("--method", default="manual", help="метод инжекта (по умолчанию manual)")
    ap.add_argument("--dll", default=DEFAULT_DLL)
    ap.add_argument("--injector", default=DEFAULT_INJECTOR)
    ap.add_argument("--report", default="", help="куда записать markdown-отчёт")
    ap.add_argument("--keep", action="store_true", help="не убивать свой notepad в конце")
    args = ap.parse_args(argv)

    st = Stress()
    t_start = time.time()
    target_pid = args.pid
    spawned: Optional[subprocess.Popen] = None

    for path in (args.injector, args.dll):
        if not os.path.exists(path):
            print("нет артефакта: %s (сборка не моя, не пересобираю)" % path)
            return 2

    if target_pid:
        name = process_table().get(target_pid, "")
        if not name:
            print("нет процесса с pid=%d" % target_pid)
            return 2
        if name.lower() != "notepad.exe":
            print("цель %r - не notepad.exe; отказываюсь (Roblox и чужие процессы не трогаем)" % name)
            return 2
        if pipe_exists(target_pid):
            print("в процессе уже сидит агент (пайп %s): второй инжект его уронит, отказываюсь"
                  % pipe_path(target_pid))
            return 2
    else:
        spawned, target_pid = spawn_notepad(st)
        if not target_pid:
            print("отдельный notepad.exe не запустился (одноэкземплярный блокнот?): укажи --pid")
            return 2
        if pipe_exists(target_pid):
            print("в свежем процессе уже есть пайп - не инжекчу")
            return 2

    st.meta = {
        "when": time.strftime("%Y-%m-%d %H:%M:%S"),
        "target_pid": target_pid,
        "dll": args.dll,
        "dll_sha256": sha256(args.dll),
        "injector": args.injector,
        "injector_sha256": sha256(args.injector),
        "method": args.method,
        "python": sys.version.split()[0],
    }
    print("цель: notepad.exe pid=%d, метод=%s" % (target_pid, args.method))
    attach: Dict[str, Any] = {}
    rc = 1
    try:
        try:
            attach = run_injector(args.injector, [
                "attach", "--pid", str(target_pid), "--dll", args.dll,
                "--method", args.method, "--json"])
        except RuntimeError as exc:
            st.check("инжектор отработал", False, str(exc))
            return 1
        print("attach: %r" % attach)
        if attach.get("ok") is not True:
            st.check("attach прошёл", False, "error=%r" % attach.get("error"))
            return 1
        st.check("attach: ok, pid совпал", attach.get("pid") == target_pid,
                 "base=%r, %.0f мс" % (attach.get("base"), attach.get("elapsed_ms") or 0))
        deadline = time.time() + 8.0
        while time.time() < deadline and not pipe_exists(target_pid):
            time.sleep(0.05)
        st.check("пайп поднялся после attach", pipe_exists(target_pid), pipe_path(target_pid))
        phases = [
            ("ping", phase_ping),
            ("pipeline", phase_pipeline),
            ("sync", phase_sync),
            ("busy", phase_busy),
            ("state", phase_state),
            ("console_empty", phase_console_empty),
            ("console_filled", phase_console_filled),
            ("evil", phase_evil),
            ("break", phase_break),
            ("shutdown", phase_shutdown),
        ]
        for title, fn in phases:
            try:
                fn(st, target_pid)
            except (ProtocolViolation, PipeClosed, PipeTimeout, ConnectFailed, OSError) as exc:
                st.check("фаза %s дошла до конца" % title, False, str(exc))
    finally:
        if spawned is not None and not args.keep and target_pid:
            if pid_alive(target_pid):
                st.extra.append("свой notepad pid=%d убит после прогона" % target_pid)
                kill_pid(target_pid)
        elapsed = time.time() - t_start
        report = build_report(st, attach, elapsed)
        if args.report:
            write_report(args.report, report)
            print()
            print("отчёт: %s" % args.report)
        failed = sum(1 for c in st.checks if not c["ok"])
        print()
        print("итог: %d/%d проверок, FAIL=%d, находок=%d, время %.1f c" % (
            len(st.checks) - failed, len(st.checks), failed, len(st.findings), elapsed))
        for check in st.checks:
            if not check["ok"]:
                print("  FAIL: %s (%s)" % (check["name"], check["detail"]))
        rc = 0 if failed == 0 else 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
