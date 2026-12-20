"""Тесты выбора метода инжекта и проброса его в команду blox-inject.exe.

Живого инжекта здесь нет: run_injector подменяется моком, поэтому тесты не
зависят от build\bin, notepad.exe и тем более Roblox.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bloxagent import injector, mcp_server


ROBLOX = "RobloxPlayerBeta.exe"
DLL = Path(tempfile.gettempdir()) / "bloxagent.dll"


class PickMethodTest(unittest.TestCase):
    """pick_method: Roblox -> map-inline, всё остальное -> manual."""

    def test_roblox_names_any_case(self):
        for name in ("RobloxPlayerBeta.exe", "robloxplayerbeta.exe",
                     "ROBLOXPLAYERBETA.EXE", "RobloxStudioBeta.exe",
                     "C:\\Program Files\\Roblox\\Versions\\x\\RobloxPlayerBeta.exe",
                     "my_roblox_loader.exe"):
            with self.subTest(name=name):
                self.assertEqual(injector.pick_method(process=name), "map-inline")

    def test_not_roblox_is_manual(self):
        for name in ("notepad.exe", "chrome.exe", "bloxagent.dll", ""):
            with self.subTest(name=name):
                self.assertEqual(injector.pick_method(process=name), "manual")

    def test_none_process_is_manual(self):
        self.assertEqual(injector.pick_method(process=None), "manual")
        self.assertEqual(injector.pick_method(), "manual")

    def test_pid_without_name_resolves_through_list_processes(self):
        listing = {"ok": True, "processes": [
            {"pid": 10, "name": "notepad.exe"},
            {"pid": 20, "name": "RobloxPlayerBeta.exe"},
        ]}
        with mock.patch.object(injector, "list_processes", return_value=listing) as listed:
            self.assertEqual(injector.pick_method(pid=20), "map-inline")
            self.assertEqual(injector.pick_method(pid=10), "manual")
        self.assertEqual(listed.call_count, 2)

    def test_pid_lookup_missing_pid_is_manual(self):
        with mock.patch.object(injector, "list_processes",
                               return_value={"ok": True, "processes": []}):
            self.assertEqual(injector.pick_method(pid=20), "manual")

    def test_pid_lookup_failure_is_manual(self):
        with mock.patch.object(
                injector, "list_processes",
                side_effect=injector.InjectorError("injector_not_found", "нет exe")):
            self.assertEqual(injector.pick_method(pid=20), "manual")

    def test_named_process_does_not_trigger_pid_lookup(self):
        with mock.patch.object(injector, "list_processes",
                               side_effect=AssertionError("list_processes не должен зваться")):
            self.assertEqual(injector.pick_method(process="notepad.exe", pid=20), "manual")


class AttachMethodForwardingTest(unittest.TestCase):
    """attach(method=None) обязан доносить выбранный метод до run_injector."""

    def _attach(self, **kwargs):
        calls = []

        def fake_run(args, injector_path=None, timeout=injector.DEFAULT_TIMEOUT):
            calls.append(list(args))
            method = args[args.index("--method") + 1]
            return {"ok": True, "pid": 1234, "method": method, "dll": str(DLL)}

        with mock.patch.object(injector, "find_dll", return_value=DLL), \
                mock.patch.object(injector, "run_injector", side_effect=fake_run):
            data = injector.attach(**kwargs)
        self.assertTrue(calls, "run_injector не был вызван")
        return data, calls[0]

    def test_auto_method_for_roblox_is_map_inline(self):
        data, args = self._attach(pid=1234, method=None)
        self.assertEqual(data["method"], "map-inline")
        self.assertEqual(args, ["attach", "--pid", "1234", "--dll", str(DLL),
                                "--method", "map-inline"])

    def test_auto_method_for_roblox_by_process_name_is_map_inline(self):
        for process in (ROBLOX, "ROBLOXPLAYERBETA.EXE"):
            with self.subTest(process=process):
                data, args = self._attach(process=process, method=None)
                self.assertEqual(data["method"], "map-inline")
                self.assertEqual(args, ["attach", "--process", process, "--dll", str(DLL),
                                        "--method", "map-inline"])

    def test_auto_method_for_foreign_process_is_manual(self):
        data, args = self._attach(pid=1234, process="notepad.exe", method=None)
        self.assertEqual(data["method"], "manual")
        self.assertEqual(args, ["attach", "--pid", "1234", "--dll", str(DLL),
                                "--method", "manual"])

    def test_explicit_method_is_not_overridden(self):
        for method in ("manual", "map-hijack", "map-inline", "crt"):
            with self.subTest(method=method):
                data, args = self._attach(pid=1234, method=method)
                self.assertEqual(data["method"], method)
                self.assertEqual(args[-2:], ["--method", method])

    def test_explicit_method_skips_pick_method(self):
        def boom(*_args, **_kwargs):
            raise AssertionError("pick_method не должен зваться при явном method")

        with mock.patch.object(injector, "pick_method", side_effect=boom):
            data, args = self._attach(pid=1234, method="crt")
        self.assertEqual(data["method"], "crt")

    def test_unknown_method_is_bad_request_before_run(self):
        with mock.patch.object(injector, "find_dll", return_value=DLL), \
                mock.patch.object(injector, "run_injector",
                                  side_effect=AssertionError("run_injector не должен зваться")):
            with self.assertRaises(injector.InjectorError) as ctx:
                injector.attach(pid=1234, method="nope")
        self.assertEqual(ctx.exception.code, "bad_request")
        self.assertEqual(ctx.exception.stage, "attach")


class ToolAttachMethodTest(unittest.TestCase):
    """mcp_server.tool_attach: без method тоже идёт через pick_method."""

    class FakeClient:
        pipe = "\\\\.\\pipe\\BloxAgent.20"
        payload_info = {"version": "1.0.0", "arch": "x64"}

        def state(self):
            return {"executor": {"ready": False, "reason": "game_module_not_found",
                                 "missing": []}}

    def _call(self, args, runtime_process="notepad.exe"):
        calls = []
        client = self.FakeClient()

        class FakeRuntime:
            process = runtime_process

            def attach(self, pid, process, dll, method):
                calls.append((pid, process, dll, method))
                return {"ok": True, "pid": pid, "method": method, "dll": "x",
                        "base": "0x1", "pipe": "x"}, client

        text = mcp_server.tool_attach(FakeRuntime(), args)
        self.assertEqual(len(calls), 1)
        return calls[0], json.loads(text)

    def test_tool_attach_without_method_for_roblox_is_map_inline(self):
        (pid, process, _dll, method), data = self._call(
            {"pid": 20, "process": "RobloxPlayerBeta.exe"})
        self.assertEqual((pid, process, method),
                         (20, "RobloxPlayerBeta.exe", "map-inline"))
        self.assertEqual(data["method"], "map-inline")

    def test_tool_attach_without_method_for_foreign_process_is_manual(self):
        (_pid, _process, _dll, method), data = self._call(
            {"pid": 10, "process": "notepad.exe"})
        self.assertEqual(method, "manual")
        self.assertEqual(data["method"], "manual")

    def test_tool_attach_explicit_method_wins(self):
        (_pid, _process, _dll, method), data = self._call(
            {"pid": 20, "process": "RobloxPlayerBeta.exe", "method": "crt"})
        self.assertEqual(method, "crt")
        self.assertEqual(data["method"], "crt")

    def test_tool_attach_falls_back_to_runtime_process(self):
        (_pid, process, _dll, method), data = self._call(
            {"pid": 20}, runtime_process="RobloxPlayerBeta.exe")
        self.assertEqual((process, method), ("RobloxPlayerBeta.exe", "map-inline"))
        self.assertEqual(data["method"], "map-inline")


if __name__ == "__main__":
    unittest.main(verbosity=2)