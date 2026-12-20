"""Интеграционные тесты MCP-сервера: живой процесс, stdio JSON-RPC, чистый stdout."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parents[1]

EXPECTED_TOOLS = {
    "blox_attach", "blox_detach", "blox_status", "blox_state", "blox_exec",
    "blox_exec_file", "blox_console", "blox_wait_console", "blox_tail_console",
    "blox_run", "blox_diagnose", "blox_list_scripts", "blox_read_script",
    "blox_write_script", "blox_run_script", "blox_players",
}

# Заведомо несуществующий процесс: тесты не должны зависеть от того, запущен ли
# на машине настоящий Roblox (иначе blox_status уходит в connect_failed).
NO_SUCH_PROCESS = "__blox_no_such_process__.exe"


def run_mcp(messages, scripts=None, timeout=30):
    """Скармливает серверу построчный JSON-RPC, возвращает (код, ответы, stderr)."""
    text = "".join(json.dumps(message) + "\n" for message in messages)
    return run_mcp_raw(text, scripts, timeout)


def run_mcp_raw(text, scripts=None, timeout=30, process=NO_SUCH_PROCESS):
    args = [sys.executable, "-m", "bloxagent.mcp_server", "--process", process]
    if scripts is not None:
        args += ["--scripts", str(scripts)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(AGENT_DIR)
    # locale-переменные не должны прикрывать фикс UTF-8 внутри MCP-сервера
    for key in ("PYTHONIOENCODING", "PYTHONUTF8", "PYTHONLEGACYWINDOWSSTDIO"):
        env.pop(key, None)
    proc = subprocess.run(args, input=text.encode("utf-8"), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, cwd=str(AGENT_DIR), env=env, timeout=timeout)
    raw = proc.stdout.decode("utf-8")
    replies = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        replies.append(json.loads(line))  # не-JSON в stdout = падение теста
    return proc.returncode, replies, proc.stderr.decode("utf-8", errors="replace")


def request(msg_id, method, params=None):
    message = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        message["params"] = params
    return message


def call_tool(msg_id, name, arguments=None):
    params = {"name": name}
    if arguments is not None:
        params["arguments"] = arguments
    return request(msg_id, "tools/call", params)


def tool_text(reply):
    return reply["result"]["content"][0]["text"]


class McpProtocolTest(unittest.TestCase):
    def test_initialize(self):
        code, replies, stderr = run_mcp([request(1, "initialize")])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(len(replies), 1)
        reply = replies[0]
        self.assertEqual(reply["jsonrpc"], "2.0")
        self.assertEqual(reply["id"], 1)
        result = reply["result"]
        self.assertEqual(result["protocolVersion"], "2024-11-05")
        self.assertEqual(result["serverInfo"]["name"], "bloxagent")
        self.assertIn("tools", result["capabilities"])
        self.assertIsInstance(result["instructions"], str)

    def test_notification_gets_no_reply_and_ids_echo(self):
        messages = [
            request(10, "initialize"),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            request(11, "ping"),
        ]
        code, replies, stderr = run_mcp(messages)
        self.assertEqual(code, 0, stderr)
        self.assertEqual([reply["id"] for reply in replies], [10, 11])
        self.assertEqual(replies[1]["result"], {})

    def test_tools_list(self):
        code, replies, stderr = run_mcp([request(1, "initialize"), request(2, "tools/list")])
        self.assertEqual(code, 0, stderr)
        tools = replies[1]["result"]["tools"]
        self.assertEqual({tool["name"] for tool in tools}, EXPECTED_TOOLS)
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertTrue(tool["description"])

    def test_unknown_method(self):
        code, replies, stderr = run_mcp([request(1, "no/such/method")])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(replies[0]["error"]["code"], -32601)
        self.assertIn("no/such/method", replies[0]["error"]["message"])

    def test_parse_error(self):
        code, replies, stderr = run_mcp_raw("{not json}\n")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["error"]["code"], -32700)
        self.assertIsNone(replies[0]["id"])

    def test_batch(self):
        batch = [request(1, "ping"), request(2, "ping")]
        code, replies, stderr = run_mcp_raw(json.dumps(batch) + "\n")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(len(replies), 1)
        self.assertIsInstance(replies[0], list)
        self.assertEqual([reply["id"] for reply in replies[0]], [1, 2])

    def test_stout_is_pure_json_under_broken_input(self):
        text = "\n{oops\n" + json.dumps(request(1, "ping")) + "\n"
        code, replies, _ = run_mcp_raw(text)
        self.assertEqual(code, 0)
        self.assertEqual(replies[0]["error"]["code"], -32700)
        self.assertEqual(replies[1]["id"], 1)


class McpToolsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        (self.scripts / "hello.lua").write_text("print('hello from script')",
                                                encoding="utf-8")
        (self.root / "secret.txt").write_text("TOPSECRET", encoding="utf-8")

    def call(self, name, arguments=None):
        code, replies, stderr = run_mcp([request(1, "initialize"),
                                         call_tool(2, name, arguments)], scripts=self.scripts)
        self.assertEqual(code, 0, stderr)
        return replies[1]

    def test_status_without_connection_is_correct_error(self):
        reply = self.call("blox_status")
        self.assertTrue(reply["result"]["isError"])
        text = tool_text(reply)
        self.assertTrue(text.startswith("error: "), text)
        self.assertIn("not_connected", text)
        self.assertNotIn("Traceback", text)

    def test_state_is_alias_of_status(self):
        status = self.call("blox_status")
        state = self.call("blox_state")
        self.assertTrue(status["result"]["isError"])
        self.assertTrue(state["result"]["isError"])
        self.assertEqual(tool_text(state), tool_text(status))

    def test_utf8_script_roundtrip(self):
        content = "print('привет')"
        message = call_tool(1, "blox_write_script", {"path": "проверка.lua",
                                                     "content": content})
        raw = json.dumps(message, ensure_ascii=False) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            code, replies, stderr = run_mcp_raw(raw, scripts=tmp)
            self.assertEqual(code, 0, stderr)
            self.assertFalse(replies[0]["result"]["isError"], tool_text(replies[0]))
            written = Path(tmp) / "проверка.lua"
            self.assertTrue(written.is_file())
            self.assertEqual(written.read_text(encoding="utf-8"), content)

    def test_unknown_tool(self):
        reply = self.call("blox_nope")
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("unknown_tool", tool_text(reply))

    def test_scripts_crud_without_game(self):
        listing = json.loads(tool_text(self.call("blox_list_scripts")))
        self.assertEqual([item["path"] for item in listing["scripts"]], ["hello.lua"])

        read = json.loads(tool_text(self.call("blox_read_script", {"path": "hello.lua"})))
        self.assertIn("hello from script", read["content"])

        written = json.loads(tool_text(self.call("blox_write_script",
                                                {"path": "sub/new.lua",
                                                 "content": "print('new')"})))
        self.assertTrue(written["ok"])
        written_path = self.scripts / "sub" / "new.lua"
        self.assertEqual(written_path.read_text(encoding="utf-8"), "print('new')")

        missing = self.call("blox_read_script", {"path": "nope.lua"})
        self.assertTrue(missing["result"]["isError"])
        self.assertIn("not_found", tool_text(missing))

        run = self.call("blox_run_script", {"path": "hello.lua"})
        self.assertTrue(run["result"]["isError"])
        self.assertNotIn("Traceback", tool_text(run))

    def test_exec_without_connection(self):
        reply = self.call("blox_exec", {"script": "print(1)"})
        self.assertTrue(reply["result"]["isError"])
        self.assertTrue(tool_text(reply).startswith("error: "))

    def test_exec_argument_validation(self):
        empty = self.call("blox_exec", {})
        self.assertTrue(empty["result"]["isError"])
        self.assertIn("script", tool_text(empty))
        bad_timeout = self.call("blox_exec", {"script": "print(1)", "timeout_ms": 0})
        self.assertTrue(bad_timeout["result"]["isError"])
        self.assertIn("timeout_ms", tool_text(bad_timeout))

    def test_wait_console_requires_pattern(self):
        reply = self.call("blox_wait_console", {})
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("pattern", tool_text(reply))

    def test_new_tools_without_connection_are_plain_errors(self):
        cases = (("blox_wait_console", {"pattern": "x", "timeout_ms": 50}),
                 ("blox_tail_console", {"n": 5}),
                 ("blox_run", {"script": "print(1)"}))
        for name, arguments in cases:
            reply = self.call(name, arguments)
            self.assertTrue(reply["result"]["isError"], name)
            text = tool_text(reply)
            self.assertIn("not_connected", text, name)
            self.assertNotIn("Traceback", text, name)

    def test_run_requires_exactly_one_source(self):
        both = self.call("blox_run", {"script": "print(1)", "path": "hello.lua"})
        self.assertTrue(both["result"]["isError"])
        self.assertIn("ровно один", tool_text(both))
        neither = self.call("blox_run", {})
        self.assertTrue(neither["result"]["isError"])

    def test_traversal_is_rejected(self):
        attempts = ["../secret.txt", "..\\\\secret.txt", "sub/../../secret.txt",
                    str(self.root / "secret.txt").replace("\\", "/"),
                    "C:\\\\Windows\\\\win.ini"]
        for path in attempts:
            reply = self.call("blox_read_script", {"path": path})
            self.assertTrue(reply["result"]["isError"], path)
            self.assertNotIn("TOPSECRET", tool_text(reply), path)
            self.assertIn("error: ", tool_text(reply), path)

    def test_traversal_write_is_rejected(self):
        reply = self.call("blox_write_script", {"path": "../evil.lua",
                                                "content": "print('evil')"})
        self.assertTrue(reply["result"]["isError"])
        self.assertFalse((self.root / "evil.lua").exists())


if __name__ == "__main__":
    unittest.main()
