#!/usr/bin/env python3
"""offsets_doctor - проверка готовности Luau-оффсетов BloxAgent.

Читает build\\offsets.json и docs\\PROTOCOL.md, сверяет набор символов и
globals.lua_state_rva, говорит, чего не хватает, и предсказывает причину, с которой
payload ответит executor.ready=false. Знает, какой из трёх путей offsets-файла
payload возьмёт первым (см. docs\\EXECUTOR.md, раздел 2).

  --wait   опрос раз в 5 секунд до 30 минут, со статусом:
           клиент найден / логин / в игре / оффсеты собраны.

Коды возврата: 0 - оффсеты готовы; 1 - не готовы (в том числе таймаут --wait);
2 - не читаются входные файлы (PROTOCOL.md, сигнатуры).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Символы, которые payload реально проверяет перед exec (payload\\executor.cpp).
RUNTIME_FUNCS = (
    "luau_load",
    "lua_newthread",
    "lua_pcall",
    "lua_tolstring",
    "lua_pushcclosure",
    "lua_setglobal",
    "lua_gettop",
    "lua_settop",
)

# Проба "клиент в игре" берёт первые паттерны этих сигнатур.
PROBE_NAMES = ("lua_gettop", "luau_load")

MAX_PATTERNS = 16      # BLOX_MAX_PATTERNS
MAX_PATTERN_BYTES = 512   # BLOX_PATTERN_MAX
MAX_NAME = 64          # BLOX_NAME_MAX


# ------------------------------------------------------------------ утилиты

def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def load_protocol(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    for block in re.findall(r"```json\s*\n(.*?)```", text, re.S):
        try:
            data = json.loads(block)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and isinstance(data.get("patterns"), list) and data["patterns"]:
            return data
    raise ValueError("в PROTOCOL.md не найден JSON-пример offsets-файла (```json ... ```)")


def parse_hex(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            return None
    return None


def pattern_size(text) -> int | None:
    """Длина паттерна в байтах по правилам offsetlab/payload, None - мусор."""
    if not isinstance(text, str) or not text.strip():
        return None
    total = 0
    for token in text.split():
        if token in ("??", "?"):
            total += 1
        elif re.fullmatch(r"[0-9a-fA-F]{2}", token):
            total += 1
        elif re.fullmatch(r"[0-9a-fA-F?]{2}", token):
            total += 1  # "4?" - вайлдкард-байт, оба компилятора считают его одним байтом
        else:
            return None
    return total


def fmt_mib(value: float) -> str:
    return "%.1f МиБ" % (value / (1024.0 * 1024.0))


# ------------------------------------------------------------------ процессы

def list_processes():
    if sys.platform != "win32":
        raise RuntimeError("offsets_doctor рассчитан на Windows")
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    invalid = wintypes.HANDLE(-1).value
    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if snap is None or snap == invalid:
        raise OSError("CreateToolhelp32Snapshot: %d" % ctypes.get_last_error())
    result = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not k32.Process32FirstW(snap, ctypes.byref(entry)):
            return result
        while True:
            result.append((int(entry.th32ProcessID), entry.szExeFile))
            if not k32.Process32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        k32.CloseHandle(snap)
    return result


def find_pids(image_name: str):
    want = image_name.lower()
    try:
        return [pid for pid, name in list_processes() if name.lower() == want]
    except (OSError, RuntimeError):
        return []


# ------------------------------------------------------------------ контекст

@dataclass
class Context:
    protocol: dict
    probe_patterns: list = field(default_factory=list)
    module_name: str = "RobloxPlayerBeta.exe"


def load_context(protocol_path: Path, signatures_path: Path) -> Context:
    protocol = load_protocol(protocol_path)
    ctx = Context(protocol=protocol)
    if signatures_path.exists():
        try:
            data = read_json(signatures_path)
            ctx.module_name = str(data.get("game_module") or ctx.module_name)
            by_name = {str(s.get("name")): s for s in data.get("signatures", []) if isinstance(s, dict)}
            for name in PROBE_NAMES:
                sig = by_name.get(name)
                if not sig:
                    continue
                pats = sig.get("patterns") or ([sig["pattern"]] if sig.get("pattern") else [])
                if pats:
                    ctx.probe_patterns.append((name, str(pats[0])))
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    return ctx


# ------------------------------------------------------------------ отчёт

@dataclass
class Row:
    name: str
    required: bool
    present: bool
    entry: dict | None = None
    problem: str | None = None


@dataclass
class Report:
    protocol_path: Path
    offsets_path: Path
    offsets_exists: bool = False
    offsets_error: str | None = None
    module: str = ""
    rows: list = field(default_factory=list)
    lua_rva: int | None = None
    identity: int | None = None
    userdata: int | None = None
    notes: list = field(default_factory=list)
    reason: str = "offsets_not_found"
    ready: bool = False

    @property
    def missing_required(self):
        return [r.name for r in self.rows if r.required and not r.present]

    @property
    def present(self):
        return [r.name for r in self.rows if r.present]

    @property
    def runtime_missing(self):
        return [name for name in RUNTIME_FUNCS if name not in self.present]

    @property
    def required_total(self):
        return sum(1 for r in self.rows if r.required)


def build_report(protocol_path: Path, offsets_path: Path) -> Report:
    protocol = load_protocol(protocol_path)
    rep = Report(protocol_path=protocol_path, offsets_path=offsets_path)
    rep.offsets_exists = offsets_path.exists()
    data = None
    if rep.offsets_exists:
        try:
            data = read_json(offsets_path)
            if not isinstance(data, dict):
                raise ValueError("корень JSON - не объект")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            rep.offsets_error = str(exc)
            data = None

    entries = {}
    if data:
        raw_patterns = data.get("patterns") or []
        if not isinstance(raw_patterns, list):
            rep.offsets_error = "patterns - не массив"
            raw_patterns = []
        for entry in raw_patterns:
            if isinstance(entry, dict) and entry.get("name"):
                entries.setdefault(str(entry["name"]), entry)
        if len(raw_patterns) > MAX_PATTERNS:
            rep.notes.append("паттернов %d, payload читает не больше %d" % (len(raw_patterns), MAX_PATTERNS))
        rep.module = str(data.get("game_module") or "")
        globals_ = data.get("globals") or {}
        if isinstance(globals_, dict):
            rep.lua_rva = parse_hex(globals_.get("lua_state_rva"))
            rep.identity = parse_hex(globals_.get("identity_offset"))
            rep.userdata = parse_hex(globals_.get("userdata_offset"))

    for proto_entry in protocol.get("patterns", []):
        if not isinstance(proto_entry, dict) or not proto_entry.get("name"):
            continue
        name = str(proto_entry["name"])
        required = proto_entry.get("required", True) is not False
        entry = entries.get(name)
        row = Row(name=name, required=bool(required), present=entry is not None, entry=entry)
        if entry is not None:
            size = pattern_size(entry.get("pattern"))
            if size is None:
                row.problem = "pattern не hex"
            elif size == 0:
                row.problem = "pattern пустой"
            elif size > MAX_PATTERN_BYTES:
                row.problem = "pattern длиннее %d байт" % MAX_PATTERN_BYTES
            if len(name) >= MAX_NAME:
                row.problem = "имя длиннее %d байт" % MAX_NAME
        rep.rows.append(row)

    extra = [name for name in entries if name not in {r.name for r in rep.rows}]
    if extra:
        rep.notes.append("лишние символы в offsets.json (payload их игнорирует): " + ", ".join(sorted(extra)))

    if not rep.offsets_exists:
        rep.reason = "offsets_not_found"
    elif rep.offsets_error:
        rep.reason = "offsets_unparsable"
    elif rep.missing_required:
        rep.reason = "patterns_not_found"
    elif rep.lua_rva is None:
        rep.reason = "lua_state_rva_bad"
    elif rep.lua_rva == 0:
        rep.reason = "lua_state_not_configured"
    else:
        rep.reason = "ok"
    rep.ready = rep.reason == "ok" and not rep.runtime_missing
    return rep


def payload_offsets_choice(dll_dir: Path):
    """Пути, по которым payload ищет offsets.json, в порядке приоритета."""
    candidates = []
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "BloxAgent" / "offsets.json")
    candidates.append(dll_dir / "bloxagent.offsets.json")
    candidates.append(dll_dir / "offsets.json")
    existing = [p for p in candidates if p.exists()]
    return candidates, (existing[0] if existing else None)


def next_steps(rep: Report):
    steps = []
    if not rep.offsets_exists:
        steps.append("войди в игру и запусти scripts\\capture_offsets.ps1 - он делает dump -> scan -> emit одной командой")
        steps.append("пока клиент на логине, Luau не расшифрован: скрипт сам скажет это и выйдет с кодом 2")
    elif rep.offsets_error:
        steps.append("offsets.json битый (%s): перезапиши его через scripts\\capture_offsets.ps1" % rep.offsets_error)
    if rep.offsets_exists and not rep.offsets_error and rep.missing_required:
        steps.append("обязательные сигнатуры не найдены: разбор в docs\\OFFSETS_CAPTURE.md, раздел про нулевые находки")
        steps.append("поправил scripts\\luau_signatures.json - перегони без дампа: capture_offsets.ps1 -FromImage <образ>")
    if rep.offsets_exists and not rep.offsets_error:
        if rep.lua_rva is None:
            steps.append("globals.lua_state_rva в offsets.json не число: поправь руками или передай emit --lua-state-rva")
        elif rep.lua_rva == 0:
            steps.append("lua_state_rva не найден: ищи ячейку со ссылкой на lua_State (ScriptContext) и передай emit --lua-state-rva 0x...")
    if rep.runtime_missing:
        steps.append("exec потребует 8 функций, нет: " + ", ".join(rep.runtime_missing))
    if rep.ready:
        steps.append("скопируй offsets.json туда, откуда его берёт payload (обычно %LOCALAPPDATA%\\BloxAgent\\offsets.json), и вызови diagnose")
    return steps


def print_client(pid, game):
    if pid is None:
        print("клиент:  не запущен")
        return
    line = "клиент:  найден, pid %s" % pid
    if game:
        line += " · " + game
    print(line)


def print_report(rep: Report, ctx: Context, dll_dir: Path, pid=None, game=None):
    print("offsets: %s" % rep.offsets_path)
    if rep.offsets_exists and not rep.offsets_error:
        size = rep.offsets_path.stat().st_size
        print("         файл есть, %d байт, модуль %s" % (size, rep.module or "(не указан)"))
    elif rep.offsets_exists:
        print("         файл есть, но не читается: %s" % rep.offsets_error)
    else:
        print("         файла нет")
    print("протокол: %s (%d символов, обязательных %d)" % (
        rep.protocol_path, len(rep.rows), rep.required_total))
    print_client(pid, game)

    if rep.rows:
        print()
        print("  %-18s %-9s %-8s %-5s %s" % ("символ", "протокол", "в файле", "байт", "итог"))
        for row in rep.rows:
            size = pattern_size(row.entry.get("pattern")) if row.entry else None
            verdict = "нет"
            if row.present:
                verdict = "ok" if not row.problem else row.problem
            elif row.required:
                verdict = "НЕТ (обязательный)"
            print("  %-18s %-9s %-8s %-5s %s" % (
                row.name,
                "required" if row.required else "-",
                "да" if row.present else "нет",
                ("%d" % size) if size is not None else "-",
                verdict))

    print()
    if rep.offsets_exists and not rep.offsets_error:
        rva = rep.lua_rva
        rva_text = "0x%x" % rva if isinstance(rva, int) else "нет/не число"
        flag = "" if isinstance(rva, int) and rva else "   <-- без него executor не станет ready"
        print("  lua_state_rva    %s%s" % (rva_text, flag))
        for name, value in (("identity_offset", rep.identity), ("userdata_offset", rep.userdata)):
            text = "0x%x" % value if isinstance(value, int) else "нет"
            print("  %-16s %s   (payload не читает)" % (name, text))
    print()

    if rep.reason == "ok":
        print("вердикт: обязательные сигнатуры на месте, lua_state_rva задан - executor.ready должен быть true")
    else:
        print("вердикт: executor.ready = false, reason = %s" % rep.reason)
    if rep.runtime_missing:
        print("        exec упрётся в executor_not_ready: required Luau functions are not resolved")
        print("        нет: " + ", ".join(rep.runtime_missing))
    for note in rep.notes:
        print("        " + note)

    candidates, active = payload_offsets_choice(dll_dir)
    active_text = str(active) if active else "(payload сейчас не найдёт ни одного)"
    print("payload возьмёт: %s" % active_text)
    if active and active.resolve() != rep.offsets_path.resolve():
        print("        это не %s - payload читает не тот файл" % rep.offsets_path)

    steps = next_steps(rep)
    if steps:
        print()
        print("что дальше:")
        for index, step in enumerate(steps, 1):
            print("  %d) %s" % (index, step))


def report_json(rep: Report, pid, game):
    return {
        "ready": rep.ready,
        "reason": rep.reason,
        "offsets": str(rep.offsets_path),
        "offsets_exists": rep.offsets_exists,
        "offsets_error": rep.offsets_error,
        "game_module": rep.module,
        "present": rep.present,
        "missing_required": rep.missing_required,
        "runtime_missing": rep.runtime_missing,
        "globals": {
            "lua_state_rva": rep.lua_rva,
            "identity_offset": rep.identity,
            "userdata_offset": rep.userdata,
        },
        "client": {"pid": pid, "state": game},
    }


# ------------------------------------------------------------------ проба

def probe_game(ctx: Context, offsetlab: Path, pid: int) -> str:
    """Один-два прохода чтения образа: ищет сигнатуры Luau в живой памяти."""
    if not offsetlab.exists():
        return "статус игры: неизвестен (нет offsetlab.exe)"
    if not ctx.probe_patterns:
        return "статус игры: неизвестен (нет сигнатур для пробы)"
    for name, pattern in ctx.probe_patterns:
        started = time.monotonic()
        try:
            proc = subprocess.run(
                [str(offsetlab), "scan", "--pid", str(pid), "--module", ctx.module_name,
                 "--pattern", pattern],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        except (OSError, subprocess.SubprocessError) as exc:
            return "статус игры: неизвестен (%s)" % exc
        out = (proc.stdout or "") + (proc.stderr or "")
        match = re.search(r"hits=(\d+)\s+accepted=(\d+)", out)
        if not match:
            return "статус игры: неизвестен (offsetlab scan, код %d)" % proc.returncode
        if int(match.group(1)) > 0:
            return "в игре (проба %s: hits=%s, %.0f с)" % (name, match.group(1), time.monotonic() - started)
    return "логин (ни одна проба не нашлась; паттерн-кандидат может врать - тогда -Force в capture)"


# ------------------------------------------------------------------ --wait

def offsets_status(rep: Report) -> str:
    if rep.ready:
        return "оффсеты собраны"
    if not rep.offsets_exists:
        return "offsets.json нет"
    if rep.offsets_error:
        return "offsets.json не читается"
    return "оффсеты: %d/%d символов, не хватает %d" % (
        len(rep.present), len(rep.rows), len(rep.missing_required))


def run_wait(args, ctx: Context, dll_dir: Path) -> int:
    started = time.monotonic()
    deadline = started + args.timeout
    last_probe = -1e9
    game = None
    game_locked = False
    print("offsets_doctor --wait: опрос каждые %.0f с, лимит %.0f с" % (args.interval, args.timeout))
    try:
        while True:
            now = time.monotonic()
            rep = build_report(Path(args.protocol), Path(args.offsets))
            pids = find_pids(args.process)
            pid = pids[-1] if pids else None
            if pid is None:
                game, game_locked = None, False
            elif not game_locked and now - last_probe >= args.probe_interval:
                last_probe = now
                game = probe_game(ctx, Path(args.offsetlab), pid)
                if game.startswith("в игре"):
                    game_locked = True
            if pid is None:
                client = "клиент не запущен"
            else:
                client = "клиент найден (pid %s) · %s" % (pid, game or "статус игры: проверяю")
            print("[%s +%3d с] %s · %s" % (
                time.strftime("%H:%M:%S"), int(now - started), client, offsets_status(rep)), flush=True)
            if rep.ready:
                print()
                print("оффсеты собраны.")
                print_report(rep, ctx, dll_dir, pid, game)
                return 0
            if now >= deadline:
                print()
                print("за %.0f с готовых оффсетов не появилось." % args.timeout)
                print_report(rep, ctx, dll_dir, pid, game)
                return 1
            time.sleep(max(0.2, min(args.interval, deadline - now)))
    except KeyboardInterrupt:
        print()
        print("остановлено вручную.")
        return 1


# ------------------------------------------------------------------ main

def build_args(argv):
    parser = argparse.ArgumentParser(
        description="Проверка готовности Luau-оффсетов BloxAgent: чего не хватает и что делать.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--offsets", default=str(ROOT / "build" / "offsets.json"),
                        help="offsets.json, который собирает capture_offsets.ps1")
    parser.add_argument("--protocol", default=str(ROOT / "docs" / "PROTOCOL.md"),
                        help="протокол с эталонным набором символов")
    parser.add_argument("--signatures", default=str(ROOT / "scripts" / "luau_signatures.json"),
                        help="файл сигнатур (для пробы логин/игра)")
    parser.add_argument("--offsetlab", default=str(ROOT / "offsetlab" / "bin" / "offsetlab.exe"),
                        help="offsetlab.exe")
    parser.add_argument("--dll-dir", default=str(ROOT / "build" / "bin"),
                        help="каталог, где лежит bloxagent.dll (payload ищет offsets рядом с ним)")
    parser.add_argument("--process", default="RobloxPlayerBeta.exe", help="имя процесса клиента")
    parser.add_argument("--wait", action="store_true", help="опрос до появления готовых оффсетов")
    parser.add_argument("--interval", type=float, default=5.0, help="интервал опроса, с")
    parser.add_argument("--timeout", type=float, default=1800.0, help="лимит --wait, с")
    parser.add_argument("--probe-interval", type=float, default=30.0,
                        help="как часто в --wait проверять логин/игру (один проход чтения образа - десятки секунд)")
    parser.add_argument("--probe", action="store_true", help="однократно определить логин/игру")
    parser.add_argument("--json", action="store_true", help="машинный вывод")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    # Кириллица должна доезжать до консоли одинаково при любом чокпаге.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_args(argv)
    protocol_path = Path(args.protocol)
    if not protocol_path.exists():
        print("нет %s" % protocol_path, file=sys.stderr)
        return 2
    try:
        ctx = load_context(protocol_path, Path(args.signatures))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("протокол не читается: %s" % exc, file=sys.stderr)
        return 2

    dll_dir = Path(args.dll_dir)
    if args.wait:
        return run_wait(args, ctx, dll_dir)

    rep = build_report(protocol_path, Path(args.offsets))
    pid = None
    pids = find_pids(args.process)
    if pids:
        pid = pids[-1]
    game = None
    if args.probe and pid is not None:
        game = probe_game(ctx, Path(args.offsetlab), pid)
    if args.json:
        print(json.dumps(report_json(rep, pid, game), ensure_ascii=False, indent=2))
        return 0 if rep.ready else 1
    print_report(rep, ctx, dll_dir, pid, game)
    return 0 if rep.ready else 1


if __name__ == "__main__":
    sys.exit(main())
