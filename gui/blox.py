"""Backend дашборда BloxAgent: named pipe, инжектор, скрипты. Только stdlib.

Соединение с payload'ом — Windows named pipe через ctypes: нужен явный
таймаут на чтение (payload может зависнуть) и внятная ошибка «пайп занят».
"""

import ctypes
import ctypes.wintypes as wt
import json
import msvcrt
import os
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "bin")
INJECTOR = os.path.join(BIN, "blox-inject.exe")
DLL = os.path.join(BIN, "bloxagent.dll")
SCRIPTS = os.path.abspath(os.environ.get("BLOX_SCRIPTS_DIR") or os.path.join(ROOT, "scripts"))
MAX_FRAME = 16 * 1024 * 1024
MAX_SCRIPT = 4 * 1024 * 1024
PIPE_PREFIX = "\\\\.\\pipe\\BloxAgent.%d"
METHODS = ("map-inline", "map-hijack", "manual", "crt", "apc", "hijack")

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_BROKEN_PIPE = 109
ERROR_PIPE_BUSY = 231
ERROR_NO_DATA = 232
ERROR_PIPE_NOT_CONNECTED = 233

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.restype = wt.HANDLE
_k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                             wt.DWORD, wt.DWORD, wt.HANDLE]
_k32.PeekNamedPipe.restype = wt.BOOL
_k32.PeekNamedPipe.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD,
                               ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD),
                               ctypes.POINTER(wt.DWORD)]
_k32.GetLastError.restype = wt.DWORD


def _win_error(code):
    try:
        return ctypes.FormatError(int(code)).strip() or ("код %d" % int(code))
    except Exception:  # noqa: BLE001 — FormatError не должен ронять обработчик
        return "код %d" % int(code)


class BloxError(Exception):
    """Ошибка с машинным кодом, текстом и стадией.

    transport=True — ошибка канала (пайп/инжектор), а не ответ payload'а:
    по ней App сбрасывает мёртвое подключение.
    """

    def __init__(self, code, message, stage=None, transport=False):
        super().__init__("%s: %s" % (code, message))
        self.code = code
        self.message = message
        self.stage = stage
        self.transport = bool(transport)

    def as_dict(self):
        data = {"ok": False, "error": "%s: %s" % (self.code, self.message)}
        if self.stage:
            data["stage"] = self.stage
        return data


# --- пайп -----------------------------------------------------------------

class PipeClient:
    """Клиент протокола BloxAgent: 4-байтная LE-длина + UTF-8 JSON.

    Чтение идёт через PeekNamedPipe: ReadFile вызывается только когда в пайпе
    уже есть байты, поэтому дедлайн работает и не оставляет поток в вечном
    ожидании. Один экземпляр — одно соединение, запросы сериализованы.
    """

    def __init__(self, pid, timeout=5.0):
        self.pid = int(pid)
        self.timeout = float(timeout)
        self._file = None
        self._handle = None
        self._lock = threading.Lock()
        self._id = 0

    @property
    def pipe_path(self):
        return PIPE_PREFIX % self.pid

    @property
    def connected(self):
        return self._file is not None

    def _open_once(self):
        handle = _k32.CreateFileW(self.pipe_path, GENERIC_READ | GENERIC_WRITE, 0,
                                  None, OPEN_EXISTING, 0, None)
        if not handle or handle == INVALID_HANDLE_VALUE:
            code = int(_k32.GetLastError())
            return code
        try:
            fd = msvcrt.open_osfhandle(int(handle), os.O_RDWR | os.O_BINARY)
        except OSError:
            _k32.CloseHandle(handle)
            raise
        self._file = os.fdopen(fd, "r+b", buffering=0)
        self._handle = int(handle)
        return 0

    def connect(self, timeout=None, handshake=True):
        """Открывает пайп с ретраем до timeout секунд и проверяет ping."""
        if self.connected:
            return self
        budget = self.timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + max(0.0, budget)
        last = 0
        while True:
            last = self._open_once()
            if last == 0:
                break
            if last == ERROR_PIPE_BUSY:
                raise BloxError("busy", "пайп %s занят другим клиентом (GUI или MCP): "
                                         "закрой его и повтори" % self.pipe_path,
                                stage="connect", transport=True)
            if last == ERROR_ACCESS_DENIED:
                raise BloxError("access_denied", "нет прав на пайп %s: другой пользователь "
                                                  "или уровень целостности" % self.pipe_path,
                                stage="connect", transport=True)
            if time.monotonic() >= deadline:
                raise BloxError("not_found", "пайп %s не открылся за %.1f c: %s"
                                             % (self.pipe_path, budget, _win_error(last)),
                                stage="connect", transport=True)
            time.sleep(0.1)
        if handshake:
            try:
                info = self.request("ping", timeout=min(3.0, max(1.0, budget)))
                version = str(info.get("version") or "")
                if version and not version.startswith("1."):
                    raise BloxError("unsupported_version",
                                    "payload %s, дашборд ждёт 1.x" % version,
                                    stage="ping", transport=True)
            except Exception:
                self.close()
                raise
        return self

    def close(self):
        file_obj, self._file, self._handle = self._file, None, None
        if file_obj is not None:
            try:
                file_obj.close()
            except OSError:
                pass

    def _available(self):
        if self._file is None:
            raise BloxError("not_found", "нет соединения с payload", transport=True)
        avail = wt.DWORD(0)
        ok = _k32.PeekNamedPipe(self._handle, None, 0, None, ctypes.byref(avail), None)
        if not ok:
            code = int(_k32.GetLastError())
            if code in (ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED):
                raise BloxError("not_found", "пайп закрыт payload'ом", transport=True)
            raise BloxError("internal", "PeekNamedPipe: %s" % _win_error(code),
                            transport=True)
        return int(avail.value)

    def _read_exact(self, size, deadline):
        out = bytearray()
        while len(out) < size:
            avail = self._available()
            if avail == 0:
                if time.monotonic() >= deadline:
                    raise BloxError("timeout", "ответ не пришёл за отведённое время",
                                    stage="io", transport=True)
                time.sleep(0.005)
                continue
            chunk = self._file.read(min(size - len(out), avail))
            if not chunk:
                raise BloxError("not_found", "пайп закрыт во время чтения кадра",
                                transport=True)
            out.extend(chunk)
        return bytes(out)

    def _write_all(self, frame):
        sent = 0
        while sent < len(frame):
            try:
                written = self._file.write(frame[sent:])
            except OSError as exc:
                raise BloxError("not_found", "запись в пайп не удалась: %s" % exc,
                                stage="io", transport=True)
            if not written:
                raise BloxError("not_found", "пайп закрыт на записи", transport=True)
            sent += written

    def request(self, cmd, timeout=30.0, **params):
        if self._file is None:
            raise BloxError("not_found", "нет соединения с payload", transport=True)
        with self._lock:
            self._id += 1
            req = {"id": self._id, "cmd": cmd}
            req.update(params)
            body = json.dumps(req, ensure_ascii=False).encode("utf-8")
            if len(body) > MAX_FRAME:
                raise BloxError("bad_request", "запрос больше 16 МиБ", stage="io")
            frame = struct.pack("<I", len(body)) + body
            deadline = time.monotonic() + max(0.1, float(timeout))
            try:
                self._write_all(frame)
                hdr = self._read_exact(4, deadline)
                size = struct.unpack("<I", hdr)[0]
                if size > MAX_FRAME:
                    raise BloxError("internal", "кадр больше 16 МиБ: %d" % size,
                                    stage="io", transport=True)
                raw = self._read_exact(size, deadline) if size else b"{}"
            except BloxError:
                self.close()
                raise
            try:
                resp = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                self.close()
                raise BloxError("internal", "ответ не JSON: %s" % exc,
                                stage="io", transport=True)
            if resp.get("id") != req["id"]:
                self.close()
                raise BloxError("internal", "id не совпал: %r != %r"
                                % (resp.get("id"), req["id"]), stage="io", transport=True)
            return resp

    @staticmethod
    def _raise_if_error(resp):
        if resp.get("ok") is True:
            return resp
        text = resp.get("error") or "internal: payload ответил ok=false"
        code, _, message = str(text).partition(":")
        raise BloxError(code.strip() or "internal", message.strip() or str(text),
                        resp.get("stage"))

    def ping(self, timeout=5.0):
        return self._raise_if_error(self.request("ping", timeout=timeout))

    def state(self, timeout=5.0):
        return self._raise_if_error(self.request("state", timeout=timeout))

    def exec(self, script, timeout_ms=15000):
        resp = self.request("exec", timeout=timeout_ms / 1000.0 + 5.0,
                            script=script, timeout_ms=int(timeout_ms))
        return self._raise_if_error(resp)

    def console(self, limit=200, timeout=5.0):
        return self._raise_if_error(self.request("console", timeout=timeout, limit=int(limit)))

    def clear(self, timeout=5.0):
        return self._raise_if_error(self.request("clear", timeout=timeout))

    def diagnose(self, timeout=20.0):
        return self._raise_if_error(self.request("diagnose", timeout=timeout))

    def shutdown(self, timeout=3.0):
        try:
            return self._raise_if_error(self.request("shutdown", timeout=timeout))
        finally:
            self.close()


def connect_existing(pid, timeout=1.5):
    """Подключается к уже запущенному payload'у.

    None — пайпа нет (агент не загружен). busy/access_denied — пайп есть,
    но занят: инжектить второй раз нельзя, ошибку надо показать как есть.
    """
    client = PipeClient(pid, timeout=timeout)
    try:
        client.connect()
    except BloxError as exc:
        if exc.code == "not_found":
            return None
        raise
    return client


# --- процессы -------------------------------------------------------------

TH32CS_SNAPPROCESS = 0x00000002
MAX_PATH = 260
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wt.DWORD),
        ("szExeFile", ctypes.c_wchar * MAX_PATH),
    ]


def list_processes():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    invalid = ctypes.c_void_p(-1).value
    out = []
    if snap == invalid or not snap:
        return out
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            out.append({"pid": int(entry.th32ProcessID), "name": entry.szExeFile})
            ok = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return out


def pid_alive(pid):
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wt.HANDLE
        k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            code = wt.DWORD(0)
            k32.GetExitCodeProcess(handle, ctypes.byref(code))
            return code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(handle)
    except Exception:  # noqa: BLE001 — проверка не должна ронять запрос
        return False


def process_name(pid):
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wt.HANDLE
        k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wt.DWORD(len(buf))
            if not k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return None
            return os.path.basename(buf.value)
        finally:
            k32.CloseHandle(handle)
    except Exception:  # noqa: BLE001
        return None


def roblox_processes():
    wanted = ("robloxplayerbeta.exe", "robloxstudio.exe", "robloxstudiobeta.exe")
    procs = [p for p in list_processes() if str(p["name"]).lower() in wanted]
    procs.sort(key=lambda p: p["pid"])
    return procs


def run_injector(args, timeout=60):
    if not os.path.exists(INJECTOR):
        raise BloxError("not_found", "нет %s (собери проект build.ps1)" % INJECTOR,
                        stage="inject")
    creationflags = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(
            [INJECTOR] + args + ["--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=creationflags,
        )
    except subprocess.TimeoutExpired:
        raise BloxError("timeout", "инжектор не ответил за %d c" % timeout,
                        stage="inject", transport=True)
    except OSError as exc:
        raise BloxError("internal", "инжектор не запустился: %s" % exc, stage="inject")
    lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if not lines:
        raise BloxError("internal", "инжектор молчит; stderr=%s" % (proc.stderr or "")[-500:],
                        stage="inject")
    try:
        out = json.loads(lines[-1])
    except ValueError:
        raise BloxError("internal", "инжектор вернул не JSON: %r" % lines[-1][:300],
                        stage="inject")
    if not isinstance(out, dict):
        raise BloxError("internal", "инжектор вернул не объект: %r" % lines[-1][:300],
                        stage="inject")
    if not out.get("ok"):
        raw = str(out.get("error") or "internal: attach failed")
        code, _, message = raw.partition(":")
        raise BloxError(code.strip() or "internal", message.strip() or raw,
                        out.get("stage") or "inject")
    return out


def attach(pid, method="map-inline", dll=None, connect_timeout=8.0, reuse=True):
    """Инжектит DLL и подключается к пайпу.

    Если агент уже работает (пайп живой), повторный инжект не делается:
    возвращается тот же клиент с reused=True. Это делает повторный attach
    после перезапуска дашборда безопасным.
    """
    pid = int(pid)
    if reuse:
        existing = connect_existing(pid, timeout=1.5)
        if existing is not None:
            info = {"ok": True, "pid": pid, "method": "existing", "reused": True,
                    "pipe": existing.pipe_path}
            return existing, info
    dll = dll or DLL
    if not os.path.exists(dll):
        raise BloxError("not_found", "нет %s (собери build.ps1)" % dll, stage="inject")
    info = run_injector(["attach", "--pid", str(pid), "--dll", dll, "--method", method])
    client = PipeClient(pid, timeout=connect_timeout)
    try:
        client.connect(handshake=True)
    except BloxError as exc:
        raise BloxError(exc.code,
                        "DLL загружена, но пайп не поднялся: %s. "
                        "Если агент уже был в процессе и был остановлен detach, "
                        "перезапусти целевой процесс." % exc.message,
                        stage="connect", transport=True)
    info["reused"] = False
    info["pipe"] = client.pipe_path
    return client, info


def detach(pid):
    """Гасит агент через пайп, не трогая сам процесс."""
    try:
        client = connect_existing(pid, timeout=1.5)
    except BloxError as exc:
        if exc.code == "busy":
            raise
        return False
    if client is None:
        return False
    try:
        client.shutdown()
    except BloxError as exc:
        if exc.code in ("timeout", "not_found"):
            return False
        raise
    return True


# --- скрипты ---------------------------------------------------------------

_EXTENSIONS = (".luau", ".lua", ".txt")
_BAD_CHARS = set('<>:"/\\|?*')


def _safe_name(name):
    raw = str(name or "").strip()
    base = os.path.basename(raw)
    if not base or base.startswith(".") or base != raw:
        raise BloxError("bad_request", "плохое имя скрипта: %r" % name)
    if any(ch in _BAD_CHARS or ord(ch) < 32 for ch in base):
        raise BloxError("bad_request", "недопустимые символы в имени: %r" % name)
    if len(base) > 120:
        raise BloxError("bad_request", "имя скрипта длиннее 120 символов")
    if not base.lower().endswith(_EXTENSIONS):
        raise BloxError("bad_request", "скрипт должен быть .luau/.lua/.txt")
    return base


def list_scripts():
    os.makedirs(SCRIPTS, exist_ok=True)
    names = []
    for entry in os.listdir(SCRIPTS):
        if entry.lower().endswith(_EXTENSIONS) and os.path.isfile(os.path.join(SCRIPTS, entry)):
            names.append(entry)
    return sorted(names, key=str.lower)


def script_exists(name):
    return os.path.isfile(os.path.join(SCRIPTS, _safe_name(name)))


def read_script(name):
    path = os.path.join(SCRIPTS, _safe_name(name))
    if not os.path.isfile(path):
        raise BloxError("not_found", "скрипта нет: %s" % name)
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def write_script(name, source):
    name = _safe_name(name)
    source = str(source)
    if len(source.encode("utf-8")) > MAX_SCRIPT:
        raise BloxError("bad_request", "скрипт больше 4 МиБ")
    os.makedirs(SCRIPTS, exist_ok=True)
    path = os.path.join(SCRIPTS, name)
    # Уникальный tmp: два параллельных Save не должны затирать файл друг друга.
    fd, tmp = tempfile.mkstemp(prefix=".blox-", suffix=".tmp", dir=SCRIPTS)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(source)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return path


def rename_script(name, target):
    old = _safe_name(name)
    new = _safe_name(target)
    src = os.path.join(SCRIPTS, old)
    dst = os.path.join(SCRIPTS, new)
    if not os.path.isfile(src):
        raise BloxError("not_found", "скрипта нет: %s" % name)
    if os.path.exists(dst):
        raise BloxError("bad_request", "файл уже существует: %s" % new)
    os.replace(src, dst)
    return dst


def delete_script(name):
    path = os.path.join(SCRIPTS, _safe_name(name))
    if os.path.isfile(path):
        os.remove(path)
        return True
    raise BloxError("not_found", "скрипта нет: %s" % name)