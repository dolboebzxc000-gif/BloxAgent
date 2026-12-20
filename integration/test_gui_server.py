#!/usr/bin/env python3
"""Автотесты GUI-сервера BloxAgent (stdlib: unittest + http.client).

Запуск:
    python integration/test_gui_server.py -v
    python -m unittest integration.test_gui_server -v

Мок-тесты поднимают gui/server.py --mock --no-browser на свободном порту.
Живой тест инжектит bloxagent.dll в notepad.exe (Roblox не трогается) и
проверяет attach/detach, занятый пайп и потерю клиента.
"""

import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SERVER = os.path.join(ROOT, "gui", "server.py")
START_PS1 = os.path.join(ROOT, "start.ps1")
BIN = os.path.join(ROOT, "build", "bin")
INJECTOR = os.path.join(BIN, "blox-inject.exe")
DLL = os.path.join(BIN, "bloxagent.dll")

sys.path.insert(0, os.path.join(ROOT, "gui"))
import blox  # noqa: E402

TMP_ROOT = tempfile.gettempdir()

CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def request(port, method, path, body=None, raw=None, timeout=30):
    """Возвращает (status, headers, payload). payload — dict или bytes."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    data = None
    headers = {}
    if raw is not None:
        data = raw
        headers["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
        ctype = resp.getheader("Content-Type") or ""
        if "application/json" in ctype:
            try:
                payload = json.loads(payload.decode("utf-8"))
            except ValueError:
                pass
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, payload
    finally:
        conn.close()


class ServerProcess:
    def __init__(self, mock=True, scripts_dir=None, env_extra=None):
        self.port = free_port()
        self.scripts_dir = scripts_dir
        cmd = [sys.executable, "-u", SERVER, "--port", str(self.port), "--no-browser"]
        if mock:
            cmd.append("--mock")
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        if scripts_dir:
            env["BLOX_SCRIPTS_DIR"] = scripts_dir
        if env_extra:
            env.update(env_extra)
        self.proc = subprocess.Popen(
            cmd, cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        self.stdout = ""
        self.stderr = ""
        self._wait_ready()

    def _drain(self, timeout=5):
        try:
            out, err = self.proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            out, err = self.proc.communicate(timeout=timeout)
        self.stdout += out or ""
        self.stderr += err or ""

    def _wait_ready(self, timeout=20):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self._drain()
                raise RuntimeError("server.py упал: %s\n%s" % (self.stdout, self.stderr))
            try:
                status, _, data = request(self.port, "GET", "/api/state", timeout=2)
                if status == 200 and isinstance(data, dict) and data.get("ok"):
                    return
            except OSError:
                pass
            time.sleep(0.1)
        self.stop()
        raise RuntimeError("server.py не поднялся за %d c\n%s" % (timeout, self.stderr))

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self._drain(timeout=5)


class TempScriptsMixin(unittest.TestCase):
    def make_scripts_dir(self):
        path = tempfile.mkdtemp(prefix="blox_gui_", dir=TMP_ROOT)
        self.addCleanup(shutil.rmtree, path, True)
        return path


class MockApiTest(TempScriptsMixin):
    def setUp(self):
        self.scripts = self.make_scripts_dir()
        self.server = ServerProcess(mock=True, scripts_dir=self.scripts)
        self.addCleanup(self.server.stop)
        self.port = self.server.port

    def call(self, method, path, body=None, raw=None, timeout=30):
        return request(self.port, method, path, body=body, raw=raw, timeout=timeout)

    # --- статика и состояние -------------------------------------------
    def test_state_schema_and_static(self):
        status, _, data = self.call("GET", "/api/state")
        self.assertEqual(status, 200)
        for key in ("ok", "attached", "pid", "method", "method_note", "injector", "dll",
                    "injector_path", "dll_path", "scripts_dir", "processes",
                    "scripts", "mock", "server_version", "protocol_version",
                    "server_uptime_ms", "last_error"):
            self.assertIn(key, data)
        self.assertTrue(data["ok"])
        self.assertFalse(data["attached"])
        self.assertIsNone(data["method_note"])
        self.assertTrue(data["mock"])
        self.assertEqual(os.path.abspath(data["scripts_dir"]), os.path.abspath(self.scripts))
        self.assertIsInstance(data["processes"], list)
        self.assertTrue(data["processes"])
        for proc in data["processes"]:
            self.assertIsInstance(proc["pid"], int)
            self.assertIsInstance(proc["name"], str)

        status, headers, body = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        self.assertIn(b"BLOX", body)
        status, headers, body = self.call("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers["content-type"])
        self.assertIn(b"offlineBanner", body)
        status, headers, body = self.call("GET", "/style.css")
        self.assertEqual(status, 200)
        self.assertIn("text/css", headers["content-type"])
        status, _, _ = self.call("GET", "/api/version")
        self.assertEqual(status, 200)

    def test_static_traversal_blocked(self):
        status, _, _ = self.call("GET", "/../server.py")
        self.assertEqual(status, 404)
        status, _, _ = self.call("GET", "/%2e%2e/server.py")
        self.assertEqual(status, 404)

    def test_unknown_api_and_methods(self):
        status, _, data = self.call("GET", "/api/nope")
        self.assertEqual(status, 404)
        self.assertFalse(data["ok"])
        for method, path in (("GET", "/api/attach"), ("POST", "/api/state"),
                             ("PUT", "/api/state"), ("DELETE", "/api/version"),
                             ("PATCH", "/api/exec")):
            status, _, data = self.call(method, path)
            self.assertEqual(status, 405, (method, path, data))
            self.assertIn("method_not_allowed", data["error"])

    def test_bad_request_bodies(self):
        status, _, data = self.call("POST", "/api/attach", raw=b"{")
        self.assertEqual(status, 400)
        self.assertIn("bad_request", data["error"])
        status, _, data = self.call("POST", "/api/attach", raw=b"[]")
        self.assertEqual(status, 400)
        for bad_pid in ("abc", 1.5, True):
            status, _, data = self.call("POST", "/api/attach", body={"pid": bad_pid})
            self.assertEqual(status, 400, bad_pid)
        status, _, data = self.call("POST", "/api/attach", body={"method": "nope"})
        self.assertEqual(status, 400)
        status, _, data = self.call("GET", "/api/console?limit=0")
        self.assertEqual(status, 400)
        status, _, data = self.call("GET", "/api/console?limit=abc")
        self.assertEqual(status, 400)

    # --- attach/exec/detach --------------------------------------------
    def test_mock_attach_cycle(self):
        status, _, data = self.call("POST", "/api/attach", body={"pid": 4242, "method": "manual"})
        self.assertEqual(status, 200, data)
        self.assertTrue(data["ok"])
        self.assertEqual(data["pid"], 4242)
        self.assertTrue(data["mock"])

        status, _, state = self.call("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertTrue(state["attached"])
        self.assertEqual(state["pid"], 4242)
        self.assertEqual(state["method"], "manual")
        self.assertIn("executor", state)
        self.assertFalse(state["executor"]["ready"])
        self.assertTrue(any(p["pid"] == 4242 for p in state["processes"]))

        status, _, pong = self.call("GET", "/api/ping")
        self.assertEqual(status, 200)
        self.assertTrue(pong["pong"])
        self.assertEqual(pong["pid"], 4242)

        status, _, console = self.call("GET", "/api/console?limit=10")
        self.assertEqual(status, 200)
        self.assertIsInstance(console["lines"], list)
        for line in console["lines"]:
            self.assertIn("t", line)
            self.assertIn("level", line)
            self.assertIn("text", line)

        status, _, diag = self.call("GET", "/api/diagnose")
        self.assertEqual(status, 200)
        self.assertIn("executor", diag)
        self.assertIn("missing", diag["executor"])

        status, _, err = self.call("POST", "/api/exec", body={"script": "print('x')"})
        self.assertEqual(status, 400)
        self.assertIn("executor_not_ready", err["error"])
        self.assertEqual(err.get("stage"), "exec")

        status, _, err = self.call("POST", "/api/exec", body={"script": "   "})
        self.assertEqual(status, 400)
        status, _, err = self.call("POST", "/api/exec",
                                   body={"script": "print(1)", "timeout_ms": 0})
        self.assertEqual(status, 400)
        status, _, err = self.call("POST", "/api/exec", body={"script": 5})
        self.assertEqual(status, 400)

        status, _, busy = self.call("POST", "/api/attach", body={"pid": 4242})
        self.assertEqual(status, 400)
        self.assertIn("busy", busy["error"])

        status, _, cleared = self.call("POST", "/api/clear")
        self.assertEqual(status, 200)
        self.assertTrue(cleared["ok"])
        status, _, console = self.call("GET", "/api/console?limit=10")
        self.assertEqual(console["lines"], [])

        status, _, detached = self.call("POST", "/api/detach")
        self.assertEqual(status, 200)
        self.assertTrue(detached["ok"])
        status, _, state = self.call("GET", "/api/state")
        self.assertFalse(state["attached"])
        self.assertIsNone(state["pid"])
        status, _, detached2 = self.call("POST", "/api/detach")
        self.assertEqual(status, 200)

        # map-hijack — реальный метод инжектора, сервер обязан его принимать.
        status, _, mapped = self.call("POST", "/api/attach",
                                      body={"pid": 4242, "method": "map-hijack"})
        self.assertEqual(status, 200, mapped)
        self.assertEqual(mapped["method"], "map-hijack")
        status, _, state = self.call("GET", "/api/state")
        self.assertEqual(state["method"], "map-hijack")
        self.assertEqual(self.call("POST", "/api/detach")[0], 200)

        for path in ("/api/ping", "/api/console", "/api/diagnose"):
            status, _, data = self.call("GET", path)
            self.assertEqual(status, 400, path)
            self.assertIn("not_found", data["error"])

    def test_attach_without_method_uses_map_inline(self):
        # Контракт GUI: POST без method не навязывает manual — сервер уходит
        # в map-inline, как и blox.attach(). Регрессия ловится здесь.
        status, _, data = self.call("POST", "/api/attach", body={"pid": 4242})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["method"], "map-inline", data)
        status, _, state = self.call("GET", "/api/state")
        self.assertEqual(state["method"], "map-inline", state)

    def test_attach_explicit_map_inline_is_accepted(self):
        status, _, data = self.call("POST", "/api/attach",
                                    body={"pid": 4242, "method": "map-inline"})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["method"], "map-inline")
        status, _, state = self.call("GET", "/api/state")
        self.assertEqual(state["method"], "map-inline")
        self.assertEqual(self.call("POST", "/api/detach")[0], 200)

    def test_gui_default_method_is_map_inline(self):
        _, _, html = self.call("GET", "/")
        text = html.decode("utf-8")
        self.assertIn('<option value="map-inline" selected>', text)
        _, _, js = self.call("GET", "/app.js")
        self.assertIn('|| "map-inline"', js.decode("utf-8"))

    def test_open_scripts_mock_does_not_launch_explorer(self):
        status, _, data = self.call("POST", "/api/open-scripts")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertFalse(data["opened"])
        self.assertEqual(os.path.abspath(data["path"]), os.path.abspath(self.scripts))

    # --- скрипты --------------------------------------------------------
    def test_scripts_crud(self):
        name = "gui_тест_1.luau"
        name2 = "gui_тест_2.lua"
        source = "-- привет\nprint(\"тест\")\n"
        status, _, data = self.call("POST", "/api/scripts", body={"name": name, "source": source})
        self.assertEqual(status, 200, data)
        self.assertTrue(data["ok"])
        self.assertEqual(data["name"], name)

        status, _, listing = self.call("GET", "/api/scripts")
        self.assertIn(name, listing["scripts"])

        quoted = urllib.parse.quote(name)
        status, _, read = self.call("GET", "/api/scripts/" + quoted)
        self.assertEqual(status, 200)
        self.assertEqual(read["source"], source)

        changed = source + "warn(\"ещё\")\n"
        status, _, saved = self.call("POST", "/api/scripts/" + quoted, body={"source": changed})
        self.assertEqual(status, 200)
        status, _, read = self.call("GET", "/api/scripts/" + quoted)
        self.assertEqual(read["source"], changed)

        status, _, renamed = self.call("POST", "/api/scripts/" + quoted + "/rename",
                                       body={"to": name2})
        self.assertEqual(status, 200, renamed)
        self.assertEqual(renamed["name"], name2)
        status, _, _ = self.call("GET", "/api/scripts/" + quoted)
        self.assertEqual(status, 400)
        status, _, read = self.call("GET", "/api/scripts/" + urllib.parse.quote(name2))
        self.assertEqual(status, 200)
        self.assertEqual(read["source"], changed)

        status, _, again = self.call("POST", "/api/scripts", body={"name": name, "source": "conflict"})
        self.assertEqual(status, 200)
        status, _, renamed = self.call("POST", "/api/scripts/" + urllib.parse.quote(name2) + "/rename",
                                       body={"to": name})
        self.assertEqual(status, 400, renamed)
        self.assertIn("уже существует", renamed["error"])

        status, _, deleted = self.call("DELETE", "/api/scripts/" + urllib.parse.quote(name2))
        self.assertEqual(status, 200)
        self.assertTrue(deleted["ok"])
        status, _, _ = self.call("DELETE", "/api/scripts/" + urllib.parse.quote(name2))
        self.assertEqual(status, 400)
        status, _, _ = self.call("DELETE", "/api/scripts/" + quoted)
        self.assertEqual(status, 200)

    def test_script_names_and_traversal(self):
        for bad in ("../evil.luau", "a/b.luau", "x.exe", "", ".hidden.luau",
                    "bad<name>.lua", ".\\win.luau"):
            status, _, data = self.call("POST", "/api/scripts", body={"name": bad, "source": "x"})
            self.assertEqual(status, 400, (bad, data))
        status, _, data = self.call("GET", "/api/scripts/..%2F..%2Fwin.ini")
        self.assertEqual(status, 400, data)
        status, _, data = self.call("GET", "/api/scripts/nope.luau")
        self.assertEqual(status, 400)
        status, _, data = self.call("POST", "/api/scripts", body={"source": "x"})
        self.assertEqual(status, 400)

    def test_ui_asset_contracts(self):
        _, _, html = self.call("GET", "/")
        text = html.decode("utf-8")
        for marker in ("offlineBanner", "execDiag", "levelFilters", "btnRename",
                       "btnDelete", "methodSelect", "clientSelect", "btnScrollBottom"):
            self.assertIn('id="%s"' % marker, text)
        _, _, js = self.call("GET", "/app.js")
        script = js.decode("utf-8")
        for marker in ("offlineBanner", "draftFor", "syncConsole", "renderClients",
                       "Ctrl+Enter"):
            self.assertIn(marker, script)
        _, _, css = self.call("GET", "/style.css")
        styles = css.decode("utf-8")
        for marker in (".offline-banner", ".lvl-filter", ".diag-row", ".entry.info"):
            self.assertIn(marker, styles)


class AttachDefaultMethodTest(unittest.TestCase):
    """gui/blox.py: attach без method обязан донести map-inline до инжектора."""

    def test_backend_default_is_map_inline(self):
        fd, dll = tempfile.mkstemp(prefix="blox_fake_", suffix=".dll", dir=TMP_ROOT)
        os.close(fd)
        self.addCleanup(lambda: os.path.exists(dll) and os.remove(dll))
        calls = []

        class FakeClient:
            def __init__(self, pid, timeout=5.0):
                self.pid = pid
                self.pipe_path = blox.PIPE_PREFIX % pid

            def connect(self, handshake=True):
                return self

        def fake_run(args, timeout=60):
            calls.append(list(args))
            return {"ok": True, "pid": 4242, "method": "map-inline"}

        with mock.patch.object(blox, "connect_existing", return_value=None), \
                mock.patch.object(blox, "run_injector", side_effect=fake_run), \
                mock.patch.object(blox, "PipeClient", FakeClient):
            client, info = blox.attach(4242, dll=dll)
        self.assertEqual(calls, [["attach", "--pid", "4242", "--dll", dll,
                                  "--method", "map-inline"]])
        self.assertEqual(info["method"], "map-inline")
        self.assertFalse(info["reused"])
        self.assertEqual(client.pipe_path, blox.PIPE_PREFIX % 4242)


class ServerLifecycleTest(unittest.TestCase):
    def test_port_busy_exits_nonzero(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            proc = subprocess.Popen(
                [sys.executable, "-u", SERVER, "--port", str(port), "--mock", "--no-browser"],
                cwd=ROOT, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace",
                creationflags=CREATE_NO_WINDOW,
            )
            out, err = proc.communicate(timeout=15)
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("не удалось занять", err)
        finally:
            listener.close()

    def test_ctrl_c_exits_zero(self):
        if os.name != "nt":
            self.skipTest("Windows only")
        port = free_port()
        scripts = tempfile.mkdtemp(prefix="blox_gui_", dir=TMP_ROOT)
        self.addCleanup(shutil.rmtree, scripts, True)
        env = os.environ.copy()
        env["BLOX_SCRIPTS_DIR"] = scripts
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.Popen(
            [sys.executable, "-u", SERVER, "--port", str(port), "--mock", "--no-browser"],
            cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
            creationflags=CREATE_NEW_PROCESS_GROUP,
        )
        try:
            deadline = time.time() + 15
            while time.time() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate()
                    self.fail("server.py упал: %s %s" % (out, err))
                try:
                    status, _, _ = request(port, "GET", "/api/state", timeout=1)
                    if status == 200:
                        break
                except OSError:
                    pass
                time.sleep(0.1)
            else:
                self.fail("server.py не поднялся")
            proc.send_signal(signal.CTRL_C_EVENT)
            code = proc.wait(timeout=15)
            out, err = proc.communicate()
            self.assertEqual(code, 0, "stdout=%s stderr=%s" % (out, err))
            self.assertIn("остановлен", out)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


class RealInjectTest(TempScriptsMixin):
    """Живой инжект в notepad.exe. Roblox не используется."""

    def setUp(self):
        if not (os.path.exists(INJECTOR) and os.path.exists(DLL)):
            self.skipTest("нет build/bin/blox-inject.exe или bloxagent.dll")
        self.scripts = self.make_scripts_dir()
        self.server = ServerProcess(mock=False, scripts_dir=self.scripts)
        self.addCleanup(self.server.stop)
        self.port = self.server.port
        self.targets = []
        self.addCleanup(self._kill_targets)

    def _kill_targets(self):
        for proc in self.targets:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass

    def _notepad(self):
        proc = subprocess.Popen(["notepad.exe"], creationflags=CREATE_NO_WINDOW)
        self.targets.append(proc)
        deadline = time.time() + 5
        while time.time() < deadline and proc.poll() is None:
            time.sleep(0.1)
        if proc.poll() is not None:
            self.skipTest("notepad.exe сразу завершился в этом окружении")
        return proc

    def call(self, method, path, body=None, timeout=120):
        return request(self.port, method, path, body=body, timeout=timeout)

    def test_real_attach_detach_busy_and_loss(self):
        # нет такого процесса
        status, _, data = self.call("POST", "/api/attach", body={"pid": 999999})
        self.assertEqual(status, 400, data)
        self.assertIn("not_found", data["error"])
        status, _, state = self.call("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertFalse(state["attached"])

        target = self._notepad()
        pid = target.pid
        status, _, info = self.call("POST", "/api/attach", body={"pid": pid, "method": "manual"})
        self.assertEqual(status, 200, info)
        self.assertTrue(info["ok"])
        self.assertEqual(info["pid"], pid)

        status, _, state = self.call("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertTrue(state["attached"])
        self.assertEqual(state["pid"], pid)
        self.assertIn("executor", state)
        self.assertIsNotNone(state.get("agent"))
        self.assertTrue(any(p["pid"] == pid for p in state["processes"]))

        # пайп занят дашбордом — второй клиент получает busy, а не висит
        other = blox.PipeClient(pid, timeout=1.0)
        with self.assertRaises(blox.BloxError) as ctx:
            other.connect()
        self.assertEqual(ctx.exception.code, "busy")
        other.close()

        status, _, err = self.call("POST", "/api/exec", body={"script": "print('gui-test')"})
        self.assertEqual(status, 400, err)
        self.assertIn("executor_not_ready", err["error"])

        status, _, console = self.call("GET", "/api/console?limit=20")
        self.assertEqual(status, 200, console)
        self.assertIsInstance(console["lines"], list)

        status, _, diag = self.call("GET", "/api/diagnose", timeout=60)
        self.assertEqual(status, 200, diag)
        self.assertIn("executor", diag)

        status, _, busy = self.call("POST", "/api/attach", body={"pid": pid})
        self.assertEqual(status, 400, busy)
        self.assertIn("busy", busy["error"])

        status, _, detached = self.call("POST", "/api/detach")
        self.assertEqual(status, 200, detached)
        status, _, state = self.call("GET", "/api/state")
        self.assertFalse(state["attached"])
        self.assertIsNone(state["pid"])
        self.assertIsNone(target.poll(), "notepad умер после detach")

        # повторный attach после detach: либо reuse, либо внятная ошибка, не 500
        status, _, again = self.call("POST", "/api/attach", body={"pid": pid})
        self.assertIn(status, (200, 400), again)
        if status == 200:
            status, _, state = self.call("GET", "/api/state")
            self.assertTrue(state["attached"])
            self.call("POST", "/api/detach")
        else:
            self.assertTrue(again.get("error"), again)
            self.assertRegex(again["error"], "not_found|timeout|pipe|пайп|busy")

        # потеря клиента: убиваем процесс, дашборд не должен падать
        second = self._notepad()
        status, _, info = self.call("POST", "/api/attach", body={"pid": second.pid})
        self.assertEqual(status, 200, info)
        second.kill()
        second.wait(timeout=10)
        time.sleep(0.5)
        status, _, state = self.call("GET", "/api/state")
        self.assertEqual(status, 200, state)
        self.assertFalse(state["attached"])
        self.assertTrue(state.get("agent_error") or state.get("last_error"))


def _pwsh():
    return shutil.which("pwsh") or shutil.which("powershell")


@unittest.skipUnless(_pwsh(), "pwsh/powershell не найден")
class StartScriptTest(TempScriptsMixin):
    def test_ctrl_c_stops_start_script(self):
        if os.name != "nt":
            self.skipTest("Windows only")
        port = free_port()
        scripts = self.make_scripts_dir()
        env = os.environ.copy()
        env["BLOX_SCRIPTS_DIR"] = scripts
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.Popen(
            [_pwsh(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", START_PS1,
             "-Mock", "-NoBrowser", "-Port", str(port)],
            cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
            creationflags=CREATE_NEW_PROCESS_GROUP,
        )
        try:
            deadline = time.time() + 25
            while time.time() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate()
                    self.fail("start.ps1 упал: %s %s" % (out, err))
                try:
                    status, _, _ = request(port, "GET", "/api/state", timeout=1)
                    if status == 200:
                        break
                except OSError:
                    pass
                time.sleep(0.15)
            else:
                self.fail("start.ps1 не поднял дашборд")
            proc.send_signal(signal.CTRL_C_EVENT)
            code = proc.wait(timeout=20)
            out, err = proc.communicate()
            self.assertEqual(code, 0, "stdout=%s stderr=%s" % (out, err))
            self.assertIn("дашборд", out)
        finally:
            if proc.poll() is None:
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                               capture_output=True, creationflags=CREATE_NO_WINDOW)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass

    def test_start_script_busy_port_exits_one(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        try:
            proc = subprocess.run(
                [_pwsh(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", START_PS1,
                 "-Mock", "-NoBrowser", "-Port", str(port)],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=30, creationflags=CREATE_NO_WINDOW,
            )
        finally:
            sock.close()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("-Port", proc.stdout + proc.stderr)

    def test_mock_start_script(self):
        port = free_port()
        scripts = self.make_scripts_dir()
        env = os.environ.copy()
        env["BLOX_SCRIPTS_DIR"] = scripts
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.Popen(
            [_pwsh(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", START_PS1,
             "-Mock", "-NoBrowser", "-Port", str(port)],
            cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
            creationflags=CREATE_NEW_PROCESS_GROUP,
        )
        try:
            deadline = time.time() + 25
            state = None
            while time.time() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate()
                    self.fail("start.ps1 упал: %s %s" % (out, err))
                try:
                    status, _, state = request(port, "GET", "/api/state", timeout=1)
                    if status == 200 and state.get("ok"):
                        break
                except OSError:
                    pass
                time.sleep(0.15)
            else:
                self.fail("start.ps1 не поднял дашборд")
            self.assertTrue(state["mock"])
            self.assertEqual(state["server_version"], "1.0.0")
        finally:
            if proc.poll() is None:
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                               capture_output=True, creationflags=CREATE_NO_WINDOW)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)