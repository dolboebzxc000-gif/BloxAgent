"""Проверка всех методов инжекта на обычном процессе (notepad.exe).

Для каждого метода: свежий notepad.exe, attach, ожидание пайпа, ping, state,
shutdown, проверка что процесс жив. map-inline на не-Roblox может уйти в
фолбэк manual (все потоки в ntdll) — это валидный исход; отдельный кейс
проверяет, что note в таком случае говорит именно про manual.
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.path.join(ROOT, "build", "bin")
INJ = os.path.join(BIN, "blox-inject.exe")
DLL = os.path.join(BIN, "bloxagent.dll")
METHODS = ["manual", "map-hijack", "map-inline", "crt", "apc", "hijack"]
FALLBACK_NOTE = "effective_method=manual"

sys.path.insert(0, os.path.join(ROOT, "gui"))
import blox  # noqa: E402


def start_notepad():
    proc = subprocess.Popen(["notepad.exe"])
    time.sleep(1.5)
    return proc


def stop_own(proc):
    """Убивает только процесс, который запустил этот тест."""
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=5)


def one(method):
    proc = start_notepad()
    try:
        pipe, res = blox.attach(proc.pid, method=method, dll=DLL)
        try:
            pong = pipe.request("ping")
            state = pipe.request("state")
            shut = pipe.request("shutdown")
        finally:
            pipe.close()
        time.sleep(0.4)
        alive = proc.poll() is None
        modules = len(state.get("modules") or [])
        note = res.get("note") or ""
        ok = (pong.get("pong") is True and modules > 0
              and shut.get("ok") is True and alive)
        print("%-11s base=%s pong=%s modules=%d shutdown=%s alive=%s%s" % (
            method, res.get("base"), pong.get("pong"), modules,
            shut.get("ok"), alive, (" note=%r" % note) if note else ""))
        return ok
    except Exception as exc:  # noqa: BLE001
        print("%-11s FAIL %s" % (method, exc))
        return False
    finally:
        stop_own(proc)


def fallback():
    """map-inline на notepad: ok без note (inline) или ok с note про manual.

    Падение — только ok:false (attach бросил InjectorError/BloxError).
    """
    proc = start_notepad()
    pipe = None
    try:
        pipe, res = blox.attach(proc.pid, method="map-inline", dll=DLL)
    except Exception as exc:  # noqa: BLE001 — ok:false и есть единственный FAIL
        print("fallback    FAIL ok:false %s" % exc)
        stop_own(proc)
        return False
    try:
        note = res.get("note") or ""
        pong = pipe.request("ping")
        state = pipe.request("state")
        shut = pipe.request("shutdown")
        modules = len(state.get("modules") or [])
        time.sleep(0.4)
        alive = proc.poll() is None
        if note:
            note_ok = FALLBACK_NOTE in note and "map-inline" in note
            detail = "note=%r" % note
        else:
            note_ok = True
            detail = "без note (inline сработал)"
        ok = (note_ok and pong.get("pong") is True and modules > 0
              and shut.get("ok") is True and alive)
        print("fallback    %s pong=%s modules=%d shutdown=%s alive=%s %s" % (
            "OK" if ok else "FAIL", pong.get("pong"), modules,
            shut.get("ok"), alive, detail))
        return ok
    except Exception as exc:  # noqa: BLE001
        print("fallback    FAIL после ok %s" % exc)
        return False
    finally:
        if pipe is not None:
            pipe.close()
        stop_own(proc)


def main():
    if not os.path.exists(INJ) or not os.path.exists(DLL):
        print("SKIP: нет build/bin/blox-inject.exe или bloxagent.dll")
        return 2
    results = {m: one(m) for m in METHODS}
    results["fallback"] = fallback()
    print()
    for m, ok in results.items():
        print("%-11s %s" % (m, "OK" if ok else "FAIL"))
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())