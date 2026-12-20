"""Тесты клиента против TCP-мока payload'а (реальные сокеты, без Roblox)."""

import socket
import sys
import time
import unittest

from bloxagent.client import Client, parse_version, pipe_path
from bloxagent.mock import MockPayload, TcpMockServer
from bloxagent.protocol import BloxError, ProtocolError


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.payload = MockPayload(pid=4242)
        self.server = TcpMockServer(self.payload).start()
        self.addCleanup(self.server.stop)
        self.client = Client(address=self.server.address, connect_timeout=2.0)
        self.addCleanup(self.client.close)

    def test_pipe_path(self):
        self.assertEqual(pipe_path(777), "\\\\.\\pipe\\BloxAgent.777")

    def test_parse_version(self):
        self.assertEqual(parse_version("1.2.3"), (1, 2, 3))
        self.assertEqual(parse_version("2.0.0-rc1"), (2, 0, 0))
        self.assertEqual(parse_version("1.0"), (1, 0, 0))
        self.assertEqual(parse_version(""), (0, 0, 0))
        self.assertEqual(parse_version(None), (0, 0, 0))

    def test_target_and_connect(self):
        self.assertFalse(self.client.connected)
        self.assertEqual(self.client.target, "tcp://127.0.0.1:%d" % self.server.port)
        self.client.connect()
        self.assertTrue(self.client.connected)
        self.assertEqual(self.client.payload_info.get("pid"), 4242)
        self.assertEqual(self.client.pid, 4242)

    def test_ping(self):
        response = self.client.ping()
        self.assertTrue(response["ok"])
        self.assertTrue(response["pong"])
        self.assertEqual(response["pid"], 4242)
        self.assertEqual(response["arch"], "x64")

    def test_lazy_connect_on_request(self):
        state = self.client.state()
        self.assertTrue(self.client.connected)
        self.assertEqual(state["pid"], 4242)
        self.assertTrue(state["module_found"])
        self.assertFalse(state["executor"]["ready"])

    def test_exec_not_ready(self):
        with self.assertRaises(BloxError) as ctx:
            self.client.exec("print('hi')")
        self.assertEqual(ctx.exception.code, "executor_not_ready")
        self.assertEqual(ctx.exception.stage, "exec")
        self.assertIn("executor_not_ready", str(ctx.exception))

    def test_exec_ok(self):
        self.payload.executor_ready = True
        result = self.client.exec("print('one'); warn('two')")
        self.assertEqual(result["output"], ["one", "two"])
        self.assertEqual(result["result"], "nil")
        self.assertIsInstance(result["duration_ms"], int)

    def test_exec_arguments_validated_locally(self):
        self.payload.executor_ready = True
        handled = self.payload.handled
        for bad in (0, -1, 120001, True, "100"):
            with self.assertRaises(ValueError):
                self.client.exec("print(1)", timeout_ms=bad)
        with self.assertRaises(ValueError):
            self.client.exec(123)
        with self.assertRaises(ValueError):
            self.client.request(123)
        self.assertEqual(self.payload.handled, handled)

    def test_console_and_clear(self):
        self.payload.executor_ready = True
        self.client.exec("print('a'); print('b'); print('c')")
        lines = self.client.console(2)
        self.assertEqual([line["text"] for line in lines], ["b", "c"])
        self.assertEqual(lines[0]["level"], "print")
        with self.assertRaises(ValueError):
            self.client.console(0)
        self.assertTrue(self.client.clear()["ok"])
        self.assertEqual(self.client.console(10), [])

    def test_diagnose(self):
        self.payload.executor_ready = True
        executor = self.client.diagnose()["executor"]
        self.assertTrue(executor["ready"])
        self.assertEqual(len(executor["diagnose"]), 2)
        self.assertEqual(executor["diagnose"][0]["hits"], 1)

    def test_unknown_command(self):
        with self.assertRaises(BloxError) as ctx:
            self.client.request("nope")
        self.assertEqual(ctx.exception.code, "unknown_cmd")

    def test_ids_are_unique_and_echoed(self):
        first = self.client.ping()["id"]
        second = self.client.state()["id"]
        self.assertEqual(second, first + 1)
        self.assertGreaterEqual(first, 2)  # id=1 съел handshake ping
        self.assertEqual(self.client.last_response["id"], second)

    def test_wrong_id_is_protocol_error(self):
        self.payload.wrong_id = True
        with self.assertRaises(ProtocolError):
            self.client.request("ping")
        self.assertFalse(self.client.connected)
        self.payload.wrong_id = False
        self.client.connect()
        self.assertTrue(self.client.ping()["pong"])

    def test_shutdown_closes_connection(self):
        self.client.connect()
        self.assertTrue(self.client.shutdown()["ok"])
        self.assertFalse(self.client.connected)
        self.assertEqual(self.payload.commands[-1], "shutdown")

    def test_context_manager(self):
        with Client(address=self.server.address) as client:
            self.assertTrue(client.ping()["pong"])
        self.assertFalse(client.connected)

    def test_connect_timeout(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        client = Client(address=("127.0.0.1", port), connect_timeout=0.3)
        started = time.monotonic()
        with self.assertRaises(BloxError) as ctx:
            client.connect()
        elapsed = time.monotonic() - started
        self.assertEqual(ctx.exception.code, "connect_failed")
        self.assertGreaterEqual(elapsed, 0.25)
        # верхняя граница с запасом: TCP-коннект на мёртвый порт на Windows может
        # висеть до таймаута сокета (2 c на попытку), ретраи по 100 мс сверху
        self.assertLess(elapsed, 5.0)

    def test_send_failure_closes_connection(self):
        self.client.connect()
        self.client._stream._rw.close()  # ломаем транспорт под клиентом
        with self.assertRaises(BloxError) as ctx:
            self.client.request("ping")
        self.assertEqual(ctx.exception.code, "io_error")
        self.assertFalse(self.client.connected)
        # после закрытия клиент обязан уметь переподключиться, а не долбить мёртвый handle
        self.client.connect()
        self.assertTrue(self.client.ping()["pong"])

    @unittest.skipUnless(sys.platform == "win32", "пайп есть только на Windows")
    def test_connect_failed_explains_missing_pipe(self):
        client = Client(pid=999_999, connect_timeout=0.3)
        with self.assertRaises(BloxError) as ctx:
            client.connect()
        self.assertEqual(ctx.exception.code, "connect_failed")
        self.assertIn("пайп не создан", str(ctx.exception))

    def test_version_mismatch(self):
        payload = MockPayload(pid=7, version="2.0.0")
        server = TcpMockServer(payload).start()
        self.addCleanup(server.stop)
        client = Client(address=server.address, connect_timeout=2.0)
        self.addCleanup(client.close)
        with self.assertRaises(BloxError) as ctx:
            client.connect()
        self.assertEqual(ctx.exception.code, "unsupported_version")
        self.assertFalse(client.connected)


if __name__ == "__main__":
    unittest.main()
