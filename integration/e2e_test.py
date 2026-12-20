#!/usr/bin/env python3
"""E2E: инжект bloxagent.dll в notepad.exe и проверка пайпа по контракту PROTOCOL.md."""
import json, os, struct, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "bin")
INJECTOR = os.path.join(BIN, "blox-inject.exe")
DLL = os.path.join(BIN, "bloxagent.dll")

def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)

def read_frame(pipe):
    hdr = pipe.read(4)
    if len(hdr) != 4:
        raise RuntimeError("short frame header")
    n = struct.unpack("<I", hdr)[0]
    body = b""
    while len(body) < n:
        chunk = pipe.read(n - len(body))
        if not chunk:
            raise RuntimeError("short frame body")
        body += chunk
    return json.loads(body.decode("utf-8"))

def send_frame(pipe, obj):
    body = json.dumps(obj).encode("utf-8")
    pipe.write(struct.pack("<I", len(body)) + body)
    pipe.flush()

def ask(pipe, cmd, **kw):
    req = {"id": int(time.time() * 1000) & 0x7fffffff, "cmd": cmd}
    req.update(kw)
    send_frame(pipe, req)
    resp = read_frame(pipe)
    assert resp.get("id") == req["id"], (resp, req)
    return resp

def run_injector(args):
    p = subprocess.run([INJECTOR] + args, capture_output=True, text=True, timeout=30)
    line = (p.stdout or "").strip().splitlines()
    if not line:
        fail("injector: empty stdout; stderr=" + (p.stderr or "")[-2000:])
    try:
        out = json.loads(line[-1])
    except Exception as e:
        fail("injector: bad json %r (%s); stderr=%s" % (line[-1][:500], e, (p.stderr or "")[-1000:]))
    return p.returncode, out

def main():
    for path in (INJECTOR, DLL):
        if not os.path.exists(path):
            fail("missing build artifact: " + path)
    proc = subprocess.Popen(["notepad.exe"])
    time.sleep(1.5)
    pid = proc.pid
    print("target pid:", pid)
    try:
        rc, out = run_injector(["attach", "--pid", str(pid), "--dll", DLL, "--method", "manual", "--json"])
        print("attach:", rc, out)
        if not out.get("ok"):
            fail("attach failed")
        assert out["pid"] == pid

        pipe_path = r"\\.\pipe\BloxAgent.%d" % pid
        deadline = time.time() + 8
        pipe = None
        while time.time() < deadline:
            try:
                pipe = open(pipe_path, "r+b", buffering=0)
                break
            except OSError:
                time.sleep(0.15)
        if pipe is None:
            fail("pipe not available: " + pipe_path)

        ping = ask(pipe, "ping")
        print("ping:", ping)
        assert ping["ok"] and ping["pong"] and ping["pid"] == pid

        st = ask(pipe, "state")
        print("state:", json.dumps(st)[:600])
        assert st["ok"] and isinstance(st.get("modules"), list)
        assert st["executor"]["ready"] is False

        ex = ask(pipe, "exec", script="print('hi')", timeout_ms=3000)
        print("exec:", ex)
        assert ex["ok"] is False and ex["error"].startswith("executor_not_ready")

        con = ask(pipe, "console", limit=10)
        assert con["ok"] and isinstance(con["lines"], list)

        diag = ask(pipe, "diagnose")
        assert diag["ok"] and "executor" in diag

        sd = ask(pipe, "shutdown")
        assert sd["ok"]

        time.sleep(0.5)
        if proc.poll() is not None:
            fail("target process died after injection")
        print("target alive: ok")
    finally:
        try:
            proc.kill()
        except Exception:
            pass
    print("E2E PASS")

if __name__ == "__main__":
    main()
