"""Инжектор BloxAgent: запуск blox-inject.exe с --json и ожидание пайпа.

Контракт CLI инжектора — docs/PROTOCOL.md §5: ровно одна JSON-строка в stdout,
диагностика в stderr, код возврата 0/1. Модуль не собирает и не грузит DLL сам —
только вызывает готовый blox-inject.exe и разбирает его ответ.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .client import Client

INJECTOR_EXE = "blox-inject.exe"
DLL_NAME = "bloxagent.dll"
DEFAULT_PROCESS = "RobloxPlayerBeta.exe"
DEFAULT_METHOD = "manual"
METHODS = (
    "manual",        # классический manual map + поток на entry
    "map-hijack",    # manual map + перехват потока на entry
    "map-inline",    # manual map + BloxAgentRun на перехваченном потоке (Roblox)
    "map-inline-thread",  # то же, но поток возвращается хосту, агент уходит на свой
    "image-inline",  # SEC_IMAGE: регион MEM_IMAGE с файла, как обычная DLL (Roblox)
    "crt",
    "apc",
    "hijack",
    "diag-hijack",
    "diag-write",
    "diag-call",
    "diag-inline",
)
ROBLOX_PROCESS = "RobloxPlayerBeta.exe"
DEFAULT_TIMEOUT = 60.0
PIPE_TIMEOUT = 5.0


class InjectorError(Exception):
    """Ошибка инжектора: машинный код, текст, стадия и сырой JSON, если был."""

    def __init__(self, code: str, message: str = "", stage: str | None = None,
                 data: dict | None = None) -> None:
        self.code = str(code)
        self.message = str(message)
        self.stage = stage
        self.data = data
        text = self.code if not self.message else "%s: %s" % (self.code, self.message)
        if stage:
            text = "%s (stage=%s)" % (text, stage)
        super().__init__(text)


def project_root() -> Path:
    """Корень проекта BloxAgent (agent/bloxagent/injector.py -> три уровня вверх)."""
    return Path(__file__).resolve().parents[2]


def _candidates(name: str) -> List[Path]:
    root = project_root()
    here = Path(__file__).resolve().parent
    return [
        root / "build" / "bin" / name,
        root / "build" / name,
        root / name,
        here / name,
        here.parent / name,
    ]


def _locate(name: str, env_var: str, explicit: str | None, kind: str) -> Path:
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.is_file():
            return candidate.resolve()
        raise InjectorError("injector_not_found", "%s не найден: %s" % (kind, candidate),
                            stage="locate")
    env_value = os.environ.get(env_var)
    if env_value:
        candidate = Path(env_value).expanduser()
        if candidate.is_file():
            return candidate.resolve()
    searched = _candidates(name)
    for candidate in searched:
        if candidate.is_file():
            return candidate.resolve()
    which = shutil.which(name)
    if which:
        return Path(which).resolve()
    raise InjectorError(
        "injector_not_found",
        "%s не найден. Собери C++ часть (build\\bin) или задай %s / --injector. Искал: %s"
        % (kind, env_var, ", ".join(str(p) for p in searched)),
        stage="locate",
    )


def find_injector(path: str | None = None) -> Path:
    """Ищет blox-inject.exe: явный путь, BLOXAGENT_INJECTOR, build\bin, PATH."""
    return _locate(INJECTOR_EXE, "BLOXAGENT_INJECTOR", path, "blox-inject.exe")


def find_dll(path: str | None = None) -> Path:
    """Ищет bloxagent.dll: явный путь, BLOXAGENT_DLL, build\bin."""
    return _locate(DLL_NAME, "BLOXAGENT_DLL", path, "bloxagent.dll")


def run_injector(args: Sequence[str], injector: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Запускает blox-inject.exe <args> --json и возвращает разобранный stdout.

    Ничего не решает про ok=false: это делает _unwrap(). Ошибки запуска/парсинга
    приходят как InjectorError("injector_failed").
    """
    exe = find_injector(injector)
    argv = [str(exe)] + [str(part) for part in args] + ["--json"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise InjectorError("injector_failed", "таймаут %.0f c: %s" % (timeout, exe),
                            stage="run") from None
    except OSError as exc:
        raise InjectorError("injector_failed", "запуск %s: %s" % (exe, exc), stage="run") from exc
    lines = [line for line in (proc.stdout or "").splitlines() if line.strip()]
    stderr = (proc.stderr or "").strip()
    if not lines:
        raise InjectorError(
            "injector_failed",
            "пустой stdout, rc=%d, stderr=%s" % (proc.returncode, stderr[-800:] or "<пусто>"),
            stage="run",
        )
    try:
        data = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise InjectorError("injector_failed", "stdout не JSON (%s): %r" % (exc, lines[-1][:300]),
                            stage="run") from exc
    if not isinstance(data, dict):
        raise InjectorError("injector_failed", "ожидался JSON-объект, пришло %r" % type(data),
                            stage="run")
    data.setdefault("rc", proc.returncode)
    if stderr:
        data.setdefault("stderr", stderr[-2000:])
    return data


def _unwrap(data: Dict[str, Any], stage: str) -> Dict[str, Any]:
    if data.get("ok") is True:
        return data
    raw = data.get("error")
    if not isinstance(raw, str) or not raw.strip():
        raw = "internal: инжектор вернул ok=false без поля error"
    code, _, message = raw.partition(":")
    raise InjectorError(code.strip() or "injector_failed", message.strip(),
                        data.get("stage") or stage, data)


def find(process: str = DEFAULT_PROCESS, injector: str | None = None,
         timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Ищет процессы игры: {"ok","pids","main_pid","path"}."""
    return _unwrap(run_injector(["find", "--process", process], injector, timeout), "find")


def list_processes(injector: str | None = None,
                   timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Список процессов, которые видит инжектор (для detach/diagnose)."""
    return _unwrap(run_injector(["list"], injector, timeout), "list")


def pick_method(process: str | None = None, pid: int | None = None,
                injector: str | None = None) -> str:
    """Какой метод инжекта брать, если вызывающий не указал явно.

    Roblox защищён Hyperion: LoadLibrary, APC и CreateRemoteThread там не работают,
    а перехват уже работающего потока с inline-раннером — работает. Поэтому для
    Roblox по умолчанию map-inline, для всего остального — manual.
    """
    name = (process or "").lower()
    if pid is not None and not name:
        try:
            for item in list_processes(injector).get("processes", []):
                if item.get("pid") == pid:
                    name = str(item.get("name", "")).lower()
                    break
        except InjectorError:
            name = ""
    if "roblox" in name:
        return "map-inline"
    return DEFAULT_METHOD


def attach(pid: int | None = None, process: str = DEFAULT_PROCESS,
           dll: str | None = None, method: str | None = None,
           injector: str | None = None, timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Инжектит DLL: blox-inject.exe attach (--pid | --process) --dll ... --method ...

    Возвращает JSON инжектора: pid, method, dll, base, pipe, elapsed_ms.
    """
    if method is None:
        method = pick_method(process=process, pid=pid, injector=injector)
    if method not in METHODS:
        raise InjectorError("bad_request", "method должен быть одним из: %s" % ", ".join(METHODS),
                            stage="attach")
    args: List[str] = ["attach"]
    if pid is not None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise InjectorError("bad_request", "pid должен быть положительным целым, пришло %r"
                                % (pid,), stage="attach")
        args += ["--pid", str(pid)]
    elif process:
        args += ["--process", process]
    else:
        raise InjectorError("bad_request", "нужен --pid или --process", stage="attach")
    dll_path = find_dll(dll)
    args += ["--dll", str(dll_path), "--method", method]
    return _unwrap(run_injector(args, injector, timeout), "attach")


def wait_for_pipe(pid: int, timeout: float = PIPE_TIMEOUT,
                  pipe: str | None = None) -> Client:
    """Ждёт пайп payload'а до timeout секунд и отдаёт подключённый Client.

    Ретрай и ping живут в Client.connect (PROTOCOL.md §2, 5000 мс).
    """
    return Client(pid=pid, pipe=pipe, connect_timeout=timeout).connect()


def process_image_name(pid: int) -> str:
    """Имя exe по pid (нижний регистр) или пустая строка."""
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(1024)
            if not k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return ""
            return Path(buf.value).name.lower()
        finally:
            k32.CloseHandle(h)
    except Exception:
        return ""


def oneshot_ready(pid: int | None = None, dll: str | None = None,
                  injector: str | None = None) -> bool:
    """Есть ли всё для one-shot режима: pid игры, blox-inject.exe и bloxagent.dll.

    Только для Roblox: во всех остальных процессах резидентный агент живёт нормально,
    и переинжект на каждый запрос там был бы лишней работой.
    """
    if not pid:
        return False
    if process_image_name(int(pid)) != ROBLOX_PROCESS.lower():
        return False
    exe = injector or os.environ.get("BLOXAGENT_INJECTOR")
    lib = dll or os.environ.get("BLOXAGENT_DLL")
    if not exe:
        found = shutil.which(INJECTOR_EXE)
        if not found:
            here = Path(__file__).resolve().parent
            for cand in (here.parent.parent / "build" / "bin" / INJECTOR_EXE,
                         here.parent / "bin" / INJECTOR_EXE):
                if cand.is_file():
                    found = str(cand)
                    break
        exe = found
    if not lib:
        here = Path(__file__).resolve().parent
        for cand in (here.parent.parent / "build" / "bin" / DLL_NAME,
                     here.parent / "bin" / DLL_NAME):
            if cand.is_file():
                lib = str(cand)
                break
    return bool(exe and lib and os.path.isfile(exe) and os.path.isfile(lib))


def attach_and_connect(pid: int | None = None, process: str = DEFAULT_PROCESS,
                       dll: str | None = None, method: str | None = None,
                       injector: str | None = None, timeout: float = DEFAULT_TIMEOUT,
                       connect_timeout: float = PIPE_TIMEOUT) -> Tuple[Dict[str, Any], Client]:
    """Инжект + ожидание пайпа одним вызовом. Возвращает (json_инжектора, client).

    В one-shot режиме инжект не делается заранее: каждый запрос сам поднимает payload
    и получает ровно один ответ. Это единственная схема, которая не теряет клиент.
    """
    target = pid or (find(process=process, injector=injector, timeout=timeout).get("main_pid"))
    explicit = bool(dll) or (method is not None and method not in ("", "map-inline"))
    if target and not explicit and oneshot_ready(int(target), dll=dll, injector=injector):
        client = Client(pid=int(target), oneshot=True, injector=injector, dll=dll,
                        connect_timeout=connect_timeout)
        info = client.ping()
        return ({"ok": True, "pid": int(target), "method": "oneshot", "pipe_ready": True,
                 "ping": info,
                 "note": "one request = one inject call; no resident thread is held"}, client)
    data = attach(pid=pid, process=process, dll=dll, method=method, injector=injector,
                  timeout=timeout)
    target = data.get("pid")
    if not isinstance(target, int) or target <= 0:
        target = pid
    if not target:
        raise InjectorError("injector_failed", "инжектор не вернул pid цели", stage="attach",
                            data=data)
    client = wait_for_pipe(int(target), timeout=connect_timeout, pipe=data.get("pipe"))
    data["pipe_ready"] = True
    data["ping"] = client.payload_info
    return data, client


def detach(pid: int | None = None, injector: str | None = None,
           client: Client | None = None, process: str = DEFAULT_PROCESS,
           timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Best-effort отключение: shutdown через живой пайп либо blox-inject.exe detach."""
    if client is not None:
        note = "shutdown через открытый пайп"
        try:
            client.shutdown()
        except Exception as exc:  # пайп мог уже закрыться — это не повод падать
            note = "shutdown не прошёл (%s), пайп закрыт" % exc
        return {"ok": True, "pid": pid if pid is not None else client.pid, "note": note}
    target = pid
    if target is None:
        info = find(process=process, injector=injector, timeout=timeout)
        pids = info.get("pids") or []
        target = info.get("main_pid") or (pids[0] if pids else None)
        if not target:
            raise InjectorError("not_found", "процесс %s не найден" % process, stage="detach")
    return _unwrap(run_injector(["detach", "--pid", str(int(target))], injector, timeout),
                   "detach")