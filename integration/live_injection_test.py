#!/usr/bin/env python3
"""Живой тест map-inline на RobloxPlayerBeta.exe.

Что делает:
  1. Находит уже запущенный RobloxPlayerBeta.exe или запускает самый свежий
     %LOCALAPPDATA%\\Roblox\\Versions\\version-*\\RobloxPlayerBeta.exe.
  2. Ждёт видимое окно клиента (не инжектит в невидимый/фоновый процесс).
  3. Запускает `blox-inject.exe attach --pid <pid> --method map-inline`.
  4. Ждёт пайп через WaitNamedPipeW, открывает его и шлёт сырые кадры
     <uint32 LE length><UTF-8 JSON>: ping, затем state.
  5. Печатает результат. Клиент НЕ убивает и НЕ делает shutdown.

Коды возврата:
  0 — ping и state прошли;
  1 — не смогли дойти до attach (нет клиента, нет окна, ошибка запуска,
      пайп уже был до attach, injector/attach вернул ошибку);
  2 — attach вернул ok, но ping не пришёл (пайп не появился, не открылся,
      таймаут или сервер закрыл пайп). Это известное состояние Hyperion,
      а не успех. Печатается DIAG.

Если клиент уже запущен — используется он. Клиент не убиваем.
"""

import argparse
import ctypes
from ctypes import wintypes
import json
import msvcrt
import os
import struct
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_INJECTOR = os.path.join(ROOT, "build", "bin", "blox-inject.exe")
PROCESS_NAME = "RobloxPlayerBeta.exe"
PIPE_PREFIX = r"\\.\pipe\BloxAgent."
MARKER = os.path.join(os.environ.get("TEMP") or os.environ.get("TMP") or "/tmp", "inline_marker.txt")
MAX_FRAME = 16 * 1024 * 1024

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_FILE_NOT_FOUND = 2
ERROR_PIPE_BUSY = 231
ERROR_BROKEN_PIPE = 109

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG),
                ("right", wintypes.LONG), ("bottom", wintypes.LONG)]


WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                                wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetExitCodeProcess.restype = wintypes.BOOL
kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
kernel32.WaitNamedPipeW.restype = wintypes.BOOL
kernel32.PeekNamedPipe.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                                   wintypes.LPDWORD, wintypes.LPDWORD, wintypes.LPDWORD]
kernel32.PeekNamedPipe.restype = wintypes.BOOL

user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
user32.EnumWindows.restype = wintypes.BOOL
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.IsWindowVisible.restype = wintypes.BOOL
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD
user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
user32.GetWindowTextLengthW.restype = ctypes.c_int
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetClassNameW.restype = ctypes.c_int
user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
user32.GetWindowRect.restype = wintypes.BOOL


class FrameTimeout(Exception):
    pass


class PipeClosed(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class ProtocolError(Exception):
    pass


def last_error():
    return ctypes.get_last_error()


def process_snapshot():
    """[(pid, exe_name)] по Toolhelp32Snapshot."""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise OSError("CreateToolhelp32Snapshot: %d" % last_error())
    out = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            out.append((int(entry.th32ProcessID), entry.szExeFile))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return out


def image_path(pid):
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return None
    try:
        size = wintypes.DWORD(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return None
        return buf.value
    finally:
        kernel32.CloseHandle(h)


def process_alive(pid):
    h = kernel32.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return False
    try:
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(h)


def find_roblox():
    """Все RobloxPlayerBeta.exe: [{"pid", "name", "path"}]."""
    out = []
    for pid, name in process_snapshot():
        if os.path.basename(str(name)).lower() != PROCESS_NAME.lower():
            continue
        out.append({"pid": int(pid), "name": str(name), "path": image_path(pid)})
    return out


def enumerate_windows():
    """Видимые top-level окна: [{"hwnd","pid","title","class","area"}]."""
    out = []

    @WNDENUMPROC
    def callback(hwnd, _lparam):
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if not pid.value:
                return True
            n = user32.GetWindowTextLengthW(hwnd)
            title_buf = ctypes.create_unicode_buffer(max(2, n + 1))
            user32.GetWindowTextW(hwnd, title_buf, len(title_buf))
            class_buf = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, class_buf, len(class_buf))
            rect = RECT()
            area = 0
            if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                area = max(0, rect.right - rect.left) * max(0, rect.bottom - rect.top)
            out.append({"hwnd": int(hwnd), "pid": int(pid.value),
                        "title": title_buf.value, "class": class_buf.value,
                        "area": area})
        except Exception:
            pass
        return True

    user32.EnumWindows(callback, 0)
    return out


def windows_for_pids(pids):
    wanted = set(int(p) for p in pids)
    wins = [w for w in enumerate_windows() if w["pid"] in wanted]
    wins.sort(key=lambda w: (w["area"], 1 if w["title"] else 0), reverse=True)
    return wins


def wait_for_window(pid, timeout):
    deadline = time.monotonic() + max(0.0, timeout)
    while time.monotonic() < deadline:
        wins = windows_for_pids([pid])
        if wins:
            return wins[0]
        if not process_alive(pid):
            return None
        time.sleep(0.5)
    return None


def latest_roblox_exe():
    """Самый свежий version-*/RobloxPlayerBeta.exe по mtime."""
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise RuntimeError("%LOCALAPPDATA% не задан")
    root = os.path.join(local, "Roblox", "Versions")
    if not os.path.isdir(root):
        raise RuntimeError("нет каталога: " + root)
    candidates = []
    for name in os.listdir(root):
        if not name.lower().startswith("version-"):
            continue
        exe = os.path.join(root, name, PROCESS_NAME)
        if not os.path.isfile(exe):
            continue
        try:
            candidates.append((os.path.getmtime(exe), name, exe))
        except OSError:
            continue
    if not candidates:
        raise RuntimeError("в " + root + " нет " + PROCESS_NAME)
    candidates.sort(reverse=True)
    return candidates[0][1], candidates[0][2]


def wait_named_pipe(path, timeout_ms):
    ctypes.set_last_error(0)
    ok = bool(kernel32.WaitNamedPipeW(path, int(timeout_ms)))
    return ok, last_error()


def open_pipe_until(path, timeout):
    """Пытается открыть пайп до deadline; возвращает (file, last_error)."""
    deadline = time.monotonic() + max(0.0, timeout)
    last = None
    while time.monotonic() < deadline:
        wait_named_pipe(path, 100)
        try:
            return open(path, "r+b", buffering=0), last
        except OSError as exc:
            last = exc
            time.sleep(0.1)
    return None, last


def pipe_handle(pipe):
    fd = pipe.fileno()
    handle = msvcrt.get_osfhandle(fd)
    if handle == -1:
        raise PipeClosed(0, "get_osfhandle failed")
    return fd, wintypes.HANDLE(handle)


def pipe_available(handle):
    avail = wintypes.DWORD(0)
    if not kernel32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(avail), None):
        raise PipeClosed(last_error(), "PeekNamedPipe: %d" % last_error())
    return int(avail.value)


def read_exact(pipe, count, deadline):
    fd, handle = pipe_handle(pipe)
    out = bytearray()
    while len(out) < count:
        if time.monotonic() > deadline:
            raise FrameTimeout("не дождались %d байт" % count)
        avail = pipe_available(handle)
        if avail <= 0:
            time.sleep(0.02)
            continue
        try:
            chunk = os.read(fd, min(count - len(out), avail))
        except OSError as exc:
            raise PipeClosed(getattr(exc, "winerror", 0) or getattr(exc, "errno", 0),
                             "os.read: %s" % exc) from exc
        if not chunk:
            raise PipeClosed(ERROR_BROKEN_PIPE, "pipe closed while reading")
        out += chunk
    return bytes(out)


def read_frame(pipe, timeout):
    deadline = time.monotonic() + max(0.0, timeout)
    header = read_exact(pipe, 4, deadline)
    size = struct.unpack("<I", header)[0]
    if size <= 0 or size > MAX_FRAME:
        raise ProtocolError("плохой размер кадра: %d" % size)
    body = read_exact(pipe, size, deadline)
    try:
        obj = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise ProtocolError("кадр не JSON: %s" % exc) from exc
    if not isinstance(obj, dict):
        raise ProtocolError("кадр не объект: %r" % (obj,))
    return obj


def send_frame(pipe, obj):
    body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if not body or len(body) > MAX_FRAME:
        raise ProtocolError("плохой размер запроса: %d" % len(body))
    data = struct.pack("<I", len(body)) + body
    fd, _handle = pipe_handle(pipe)
    view = memoryview(data)
    while view:
        try:
            n = os.write(fd, view)
        except OSError as exc:
            raise PipeClosed(getattr(exc, "winerror", 0) or getattr(exc, "errno", 0),
                             "os.write: %s" % exc) from exc
        if n <= 0:
            raise PipeClosed(ERROR_BROKEN_PIPE, "os.write вернул 0")
        view = view[n:]


def ask(pipe, req_id, cmd, timeout, **kwargs):
    req = {"id": int(req_id), "cmd": cmd}
    req.update(kwargs)
    send_frame(pipe, req)
    while True:
        resp = read_frame(pipe, timeout)
        if resp.get("id") == req_id:
            return resp
        raise ProtocolError("ответ на чужой id: %r (ждали %r)" % (resp.get("id"), req_id))


def list_blox_pipes():
    try:
        names = os.listdir("\\\\.\\pipe\\")
        return sorted(n for n in names if n.startswith("BloxAgent."))
    except OSError as exc:
        return ["<не удалось перечислить: %s>" % exc]


def read_marker():
    try:
        with open(MARKER, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        return lines[-12:] if lines else ["<пусто>"]
    except OSError:
        return ["<нет файла>"]


def diag_lines(diag):
    out = ["=== DIAG ==="]
    for key in ("target", "launched", "window", "pipe_path", "pipe_preexisting",
                "attach_rc", "attach_ok", "attach_base", "attach_elapsed_ms",
                "preexisting_allowed", "pipe_appeared", "pipe_opened", "ping", "state",
                "process_alive"):
        if key in diag:
            value = diag[key]
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False, default=str)
            out.append("%s: %s" % (key, value))
    out.append("blox pipes: " + ", ".join(list_blox_pipes()))
    out.append("inline marker:")
    for line in read_marker():
        out.append("  " + line)
    if diag.get("attach_stderr"):
        out.append("attach stderr:")
        for line in str(diag["attach_stderr"]).splitlines()[-30:]:
            out.append("  " + line)
    if diag.get("error"):
        out.append("error: " + str(diag["error"]))
    out.append("hint: attach ok = существует пайп, а не рабочий сервер. Если ping нет — это "
               "известное состояние Hyperion; не считай тест успешным.")
    return out


def print_diag(diag):
    for line in diag_lines(diag):
        print(line)


def parse_attach(stdout):
    for line in reversed((stdout or "").splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
    return None


def run_attach(args, pid, diag):
    cmd = [args.injector, "attach", "--pid", str(pid), "--method", "map-inline", "--json"]
    if args.dll:
        cmd += ["--dll", args.dll]
    print("attach:", " ".join(cmd))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=args.attach_timeout)
    except subprocess.TimeoutExpired:
        diag["error"] = "attach timeout %.0f c" % args.attach_timeout
        return None
    except OSError as exc:
        diag["error"] = "attach не запустился: %s" % exc
        return None
    data = parse_attach(proc.stdout)
    diag["attach_rc"] = proc.returncode
    diag["attach_ok"] = bool(data and data.get("ok"))
    diag["attach_stderr"] = (proc.stderr or "")[-4000:]
    if data:
        diag["attach_base"] = data.get("base")
        diag["attach_elapsed_ms"] = data.get("elapsed_ms")
    if proc.returncode != 0 or not data or not data.get("ok"):
        diag["error"] = "attach rc=%s, ok=%r" % (proc.returncode, data and data.get("ok"))
        return None
    return data


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="Живой тест map-inline на Roblox")
    ap.add_argument("--pid", type=int, help="конкретный RobloxPlayerBeta.exe; иначе найти/запустить")
    ap.add_argument("--injector", default=DEFAULT_INJECTOR, help="путь к blox-inject.exe")
    ap.add_argument("--dll", help="путь к bloxagent.dll; по умолчанию инжектор ищет сам")
    ap.add_argument("--no-launch", action="store_true", help="не запускать клиент, только уже работающий")
    ap.add_argument("--allow-preexisting", action="store_true",
                    help="не отказываться, если пайп уже был до attach (результат будет мутным)")
    ap.add_argument("--dry-run", action="store_true", help="показать план и выйти, ничего не делать")
    ap.add_argument("--window-timeout", type=float, default=120.0, help="ждать окно, секунд")
    ap.add_argument("--settle", type=float, default=3.0, help="пауза после появления окна, секунд")
    ap.add_argument("--attach-timeout", type=float, default=60.0, help="таймаут blox-inject attach")
    ap.add_argument("--pipe-timeout", type=float, default=10.0, help="ждать пайп после attach")
    ap.add_argument("--ping-timeout", type=float, default=5.0, help="ждать ответ ping")
    ap.add_argument("--state-timeout", type=float, default=20.0, help="ждать ответ state")
    args = ap.parse_args()

    diag = {}
    pid = None
    launched = False
    pipe = None

    if not os.path.isfile(args.injector):
        print("ERROR: нет инжектора: " + args.injector)
        return 1
    if args.dll and not os.path.isfile(args.dll):
        print("ERROR: нет DLL: " + args.dll)
        return 1

    if args.pid:
        pid = int(args.pid)
        path = image_path(pid)
        if not path:
            print("ERROR: не открыть pid %d (нет процесса или доступа)" % pid)
            return 1
        if os.path.basename(path).lower() != PROCESS_NAME.lower():
            print("ERROR: pid %d — это %s, а не %s" % (pid, path, PROCESS_NAME))
            return 1
        print("target: уже запущен pid=%d exe=%s" % (pid, path))
        diag["target"] = {"pid": pid, "exe": path, "mode": "existing"}
    else:
        procs = find_roblox()
        if procs:
            wins = windows_for_pids([p["pid"] for p in procs])
            if not wins:
                print("клиент запущен, окна пока нет; ждём %.0f c" % args.window_timeout)
                deadline = time.monotonic() + args.window_timeout
                while time.monotonic() < deadline:
                    wins = windows_for_pids([p["pid"] for p in procs])
                    if wins:
                        break
                    if not any(process_alive(p["pid"]) for p in procs):
                        break
                    time.sleep(0.5)
            if not wins:
                print("ERROR: ни у одного RobloxPlayerBeta.exe нет видимого окна")
                diag["error"] = "no visible window"
                diag["processes"] = procs
                print_diag(diag)
                return 1
            win = wins[0]
            pid = win["pid"]
            print("target: уже запущен pid=%d, окно %r (%s)" % (pid, win["title"], win["class"]))
            diag["target"] = {"pid": pid, "exe": image_path(pid), "mode": "existing"}
            diag["window"] = win
        else:
            try:
                version, exe = latest_roblox_exe()
            except Exception as exc:
                print("ERROR: не нашёл RobloxPlayerBeta.exe: %s" % exc)
                return 1
            print("target: клиент не запущен; свежий %s: %s" % (version, exe))
            if args.no_launch:
                print("ERROR: --no-launch, а клиент не запущен")
                return 1
            if args.dry_run:
                print("dry-run: запустил бы %s и attach --method map-inline" % exe)
                return 0
            try:
                child = subprocess.Popen([exe], cwd=os.path.dirname(exe), close_fds=True)
            except OSError as exc:
                print("ERROR: не запустил клиент: %s" % exc)
                return 1
            launched = True
            pid = int(child.pid)
            diag["launched"] = {"pid": pid, "exe": exe, "version": version}
            print("запущен pid=%d; ждём окно до %.0f c" % (pid, args.window_timeout))

    if not pid:
        print("ERROR: не выбрал pid")
        return 1

    if args.dry_run:
        print("dry-run: attach --pid %d --method map-inline" % pid)
        return 0

    if not process_alive(pid):
        print("ERROR: pid %d уже мёртв" % pid)
        return 1

    if not diag.get("window"):
        print("ждём видимое окно pid=%d до %.0f c" % (pid, args.window_timeout))
        win = wait_for_window(pid, args.window_timeout)
        if not win:
            if process_alive(pid):
                print("ERROR: окно не появилось за %.0f c" % args.window_timeout)
            else:
                print("ERROR: клиент умер до появления окна")
            diag["error"] = "no window"
            diag["process_alive"] = process_alive(pid)
            print_diag(diag)
            return 1
        diag["window"] = win
        print("окно: %r (%s), area=%d" % (win["title"], win["class"], win["area"]))

    if args.settle > 0:
        print("пауза %.1f c, чтобы клиент дожил до инжекта" % args.settle)
        time.sleep(args.settle)
    if not process_alive(pid):
        print("ERROR: клиент умер после окна, до attach")
        diag["process_alive"] = False
        print_diag(diag)
        return 1

    pipe_path = PIPE_PREFIX + str(pid)
    diag["pipe_path"] = pipe_path
    preexisting, pre_error = wait_named_pipe(pipe_path, 0)
    diag["pipe_preexisting"] = {"exists": preexisting, "error": pre_error}
    if preexisting:
        print("WARN: пайп %s уже существовал до attach (старый агент?)" % pipe_path)
        if not args.allow_preexisting:
            diag["error"] = ("пайп уже существовал до attach; новый инжект нельзя "
                             "отличить от старого агента")
            diag["process_alive"] = process_alive(pid)
            print("ERROR: пайп уже был до attach; отказываюсь, чтобы не получить ложный PASS")
            print("       перезапусти клиент или добавь --allow-preexisting, если тебе всё равно")
            print_diag(diag)
            return 1
        diag["preexisting_allowed"] = True

    attach = run_attach(args, pid, diag)
    if not attach:
        diag["process_alive"] = process_alive(pid)
        print_diag(diag)
        return 1
    pipe_path = attach.get("pipe") or pipe_path
    diag["pipe_path"] = pipe_path
    print("attach: base=%s elapsed_ms=%s pipe=%s" % (attach.get("base"),
          attach.get("elapsed_ms"), pipe_path))

    pipe, last = open_pipe_until(pipe_path, args.pipe_timeout)
    diag["pipe_appeared"] = pipe is not None
    diag["pipe_opened"] = pipe is not None
    if pipe is None:
        diag["error"] = "пайп не открылся за %.1f c" % args.pipe_timeout
        diag["pipe_error"] = str(last)
        diag["process_alive"] = process_alive(pid)
        print("ERROR: attach ok, но пайп не открылся; ping нет")
        print_diag(diag)
        return 2
    print("пайп открыт: " + pipe_path)

    try:
        try:
            ping = ask(pipe, 1, "ping", args.ping_timeout)
        except FrameTimeout:
            diag["ping"] = "timeout"
            diag["error"] = "ping timeout %.1f c" % args.ping_timeout
            print("ERROR: ping не пришёл за %.1f c" % args.ping_timeout)
            print_diag(diag)
            return 2
        except PipeClosed as exc:
            diag["ping"] = "closed"
            diag["error"] = "pipe closed: %s (code=%s)" % (exc, exc.code)
            print("ERROR: пайп закрылся до ping")
            print_diag(diag)
            return 2
        except (OSError, ProtocolError) as exc:
            diag["ping"] = "error"
            diag["error"] = "ping: %s" % exc
            print("ERROR: ping сломался: %s" % exc)
            print_diag(diag)
            return 2

        diag["ping"] = ping
        print("ping: " + json.dumps(ping, ensure_ascii=False))
        if not ping.get("ok") or not ping.get("pong") or int(ping.get("pid", -1)) != pid:
            diag["error"] = "пинг не наш: ok=%r pong=%r pid=%r" % (
                ping.get("ok"), ping.get("pong"), ping.get("pid"))
            print("ERROR: ping ответил, но это не наш payload")
            print_diag(diag)
            return 2

        try:
            state = ask(pipe, 2, "state", args.state_timeout)
        except FrameTimeout:
            diag["state"] = "timeout"
            diag["error"] = "state timeout %.1f c" % args.state_timeout
            print("ERROR: ping прошёл, state не пришёл")
            print_diag(diag)
            return 1
        except (PipeClosed, OSError, ProtocolError) as exc:
            diag["state"] = "error"
            diag["error"] = "state: %s" % exc
            print("ERROR: ping прошёл, state сломался: %s" % exc)
            print_diag(diag)
            return 1

        diag["state"] = {"ok": state.get("ok"), "modules": len(state.get("modules") or []),
                         "game": state.get("game"), "executor": state.get("executor")}
        if not state.get("ok"):
            diag["error"] = "state ok=false: %r" % state.get("error")
            print("ERROR: state вернул ошибку")
            print_diag(diag)
            return 1
        modules = state.get("modules")
        if not isinstance(modules, list):
            diag["error"] = "state без modules"
            print("ERROR: state без modules")
            print_diag(diag)
            return 1
        ex = state.get("executor") or {}
        game = state.get("game") or {}
        print("state: modules=%d game=%s executor.ready=%r reason=%r" % (
            len(modules), game.get("name"), ex.get("ready"), ex.get("reason")))
        diag["process_alive"] = process_alive(pid)
        print("RESULT: PASS pid=%d; клиент оставлен работать" % pid)
        return 0
    finally:
        try:
            if pipe is not None:
                pipe.close()
        except OSError:
            pass
        if pid:
            print("client alive: %s (не убиваем)" % ("yes" if process_alive(pid) else "no"))


if __name__ == "__main__":
    sys.exit(main())
