"""Тесты wait_for/tail/exec_and_wait поверх TCP-мока payload'а."""

import threading
import time
import unittest

from bloxagent.client import Client
from bloxagent.mock import MockPayload, TcpMockServer
from bloxagent.protocol import BloxError


class WaitConsoleTest(unittest.TestCase):
    def setUp(self):
        self.payload = MockPayload(pid=4242, executor_ready=True)
        self.server = TcpMockServer(self.payload).start()
        self.addCleanup(self.server.stop)
        self.client = Client(address=self.server.address, connect_timeout=2.0)
        self.addCleanup(self.client.close)
        self.client.connect()

    def texts(self, lines):
        return [line.get("text") for line in lines]

    def test_tail_returns_new_lines_without_duplicates(self):
        self.client.exec("print('a'); print('b')")
        self.assertEqual(self.texts(self.client.tail(10)), ["a", "b"])
        self.assertEqual(self.client.tail(10), [])
        self.client.exec("print('c')")
        self.assertEqual(self.texts(self.client.tail(10)), ["c"])

    def test_tail_keeps_newest_when_limit_is_small(self):
        self.client.exec("print('1'); print('2'); print('3')")
        self.assertEqual(self.texts(self.client.tail(2)), ["2", "3"])
        self.assertEqual(self.client.tail(2), [])

    def test_tail_after_clear_does_not_duplicate(self):
        self.client.exec("print('a')")
        self.assertEqual(self.texts(self.client.tail(10)), ["a"])
        self.client.clear()
        self.client.exec("print('b')")
        self.assertEqual(self.texts(self.client.tail(10)), ["b"])

    def test_wait_for_sees_line_that_appears_later(self):
        address = self.server.address

        def later():
            worker = Client(address=address, connect_timeout=2.0)
            try:
                time.sleep(0.15)
                worker.exec("print('готово')")
            finally:
                worker.close()

        thread = threading.Thread(target=later)
        thread.start()
        try:
            result = self.client.wait_for("готов", timeout_ms=3000, poll_interval_ms=20)
        finally:
            thread.join()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["matched"]["text"], "готово")
        self.assertEqual(result["match"], "готов")
        self.assertIn("готово", self.texts(result["lines"]))

    def test_wait_for_timeout(self):
        started = time.monotonic()
        result = self.client.wait_for("никогда-такого-не-будет", timeout_ms=250,
                                      poll_interval_ms=20)
        elapsed = time.monotonic() - started
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "timeout")
        self.assertIsNone(result["matched"])
        self.assertGreaterEqual(elapsed, 0.2)
        self.assertLess(elapsed, 3.0)

    def test_wait_for_since_index_skips_old_lines(self):
        self.client.exec("print('old'); print('new')")
        skipped = self.client.wait_for("old", timeout_ms=150, since_index=1,
                                       poll_interval_ms=20)
        self.assertFalse(skipped["ok"])
        found = self.client.wait_for("new", timeout_ms=1000, since_index=1,
                                     poll_interval_ms=20)
        self.assertTrue(found["ok"], found)
        self.assertEqual(found["matched"]["text"], "new")

    def test_wait_for_invalid_pattern_is_bad_request(self):
        with self.assertRaises(BloxError) as ctx:
            self.client.wait_for("([", timeout_ms=10)
        self.assertEqual(ctx.exception.code, "bad_request")

    def test_exec_and_wait_matches_own_output(self):
        result = self.client.exec_and_wait("print('hello'); return 7", pattern="hello",
                                           timeout_ms=2000)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["matched"]["text"], "hello")
        self.assertEqual(result["match"], "hello")
        self.assertEqual(self.texts(result["lines"]), ["hello"])
        self.assertEqual(result["exec"]["result"], "nil")
        self.assertIsNone(result["reason"])
        self.assertIsInstance(result["elapsed_ms"], int)

    def test_exec_and_wait_without_pattern_returns_fast(self):
        started = time.monotonic()
        result = self.client.exec_and_wait("print('раз'); print('два')",
                                           timeout_ms=15000)
        elapsed = time.monotonic() - started
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.texts(result["lines"]), ["раз", "два"])
        self.assertIsNone(result["matched"])
        self.assertLess(elapsed, 3.0)

    def test_exec_and_wait_without_pattern_flags_error_line(self):
        result = self.client.exec_and_wait("warn('runtime error: boom')")
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "error")
        self.assertIn("runtime error", result["matched"]["text"])

    def test_exec_and_wait_pattern_timeout_returns_collected_lines(self):
        result = self.client.exec_and_wait("print('short')", pattern="never-there",
                                           timeout_ms=200, poll_interval_ms=20)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "timeout")
        self.assertIsNone(result["matched"])
        self.assertIn("short", self.texts(result["lines"]))


class ExecNotReadyTest(unittest.TestCase):
    def setUp(self):
        self.payload = MockPayload(pid=4242, executor_ready=False)
        self.server = TcpMockServer(self.payload).start()
        self.addCleanup(self.server.stop)
        self.client = Client(address=self.server.address, connect_timeout=2.0)
        self.addCleanup(self.client.close)

    def test_exec_and_wait_does_not_hang_on_executor_not_ready(self):
        started = time.monotonic()
        result = self.client.exec_and_wait("print('x')", pattern="x", timeout_ms=15000)
        elapsed = time.monotonic() - started
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "exec_error")
        self.assertEqual(result["code"], "executor_not_ready")
        self.assertIn("executor_not_ready", result["error"])
        self.assertIsNone(result["matched"])
        self.assertIsNone(result["exec"])
        self.assertLess(elapsed, 3.0)


if __name__ == "__main__":
    unittest.main()

