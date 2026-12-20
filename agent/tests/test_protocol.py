"""Юнит-тесты фрейминга и разбора ошибок (unittest, без сети и Roblox)."""

import json
import socket
import struct
import unittest

from bloxagent.protocol import (
    FRAME_MAX,
    BloxError,
    FrameTooLarge,
    ProtocolError,
    Stream,
    TruncatedFrame,
    decode_frame,
    encode_frame,
    read_exact,
    split_error,
)


class EncodeDecodeTest(unittest.TestCase):
    def test_roundtrip(self):
        message = {"id": 7, "cmd": "exec", "script": "print('привет')", "timeout_ms": 1500}
        frame = encode_frame(message)
        length = struct.unpack("<I", frame[:4])[0]
        self.assertEqual(length, len(frame) - 4)
        self.assertEqual(decode_frame(frame[4:]), message)

    def test_frame_layout_is_little_endian(self):
        frame = encode_frame({"id": 1})
        self.assertEqual(frame[:4], struct.pack("<I", len(frame) - 4))
        self.assertEqual(frame[4:5], b"{")

    def test_encode_rejects_non_object(self):
        with self.assertRaises(ProtocolError):
            encode_frame([1, 2, 3])

    def test_encode_rejects_oversized_body(self):
        with self.assertRaises(FrameTooLarge):
            encode_frame({"id": 1, "blob": "x" * (FRAME_MAX + 1)})

    def test_decode_rejects_empty(self):
        with self.assertRaises(ProtocolError):
            decode_frame(b"")

    def test_decode_rejects_bad_utf8(self):
        with self.assertRaises(ProtocolError) as ctx:
            decode_frame(b"\xff\xfe")
        self.assertIn("UTF-8", str(ctx.exception))

    def test_decode_rejects_bad_json(self):
        with self.assertRaises(ProtocolError):
            decode_frame(b"{not json}")

    def test_decode_rejects_non_object(self):
        with self.assertRaises(ProtocolError):
            decode_frame(b"[1, 2, 3]")


class ReadExactTest(unittest.TestCase):
    def test_reads_all_bytes(self):
        chunks = [b"ab", b"cd", b"ef"]

        def read(size):
            return chunks.pop(0)

        self.assertEqual(read_exact(read, 6), b"abcdef")

    def test_eof_raises_truncated(self):
        with self.assertRaises(TruncatedFrame):
            read_exact(lambda size: b"", 4)

    def test_zero_size(self):
        self.assertEqual(read_exact(lambda size: b"", 0), b"")


class SplitErrorTest(unittest.TestCase):
    def test_code_and_message(self):
        self.assertEqual(split_error("executor_not_ready: game module not found"),
                         ("executor_not_ready", "game module not found"))

    def test_code_only(self):
        self.assertEqual(split_error("busy"), ("busy", ""))

    def test_empty(self):
        self.assertEqual(split_error("   "), ("internal", ""))


class BloxErrorTest(unittest.TestCase):
    def test_from_response_with_stage(self):
        response = {"id": 1, "ok": False,
                    "error": "timeout: script still running", "stage": "exec"}
        error = BloxError.from_response(response)
        self.assertEqual(error.code, "timeout")
        self.assertEqual(error.message, "script still running")
        self.assertEqual(error.stage, "exec")
        self.assertEqual(str(error), "timeout: script still running (stage=exec)")
        self.assertEqual(error.to_dict(),
                         {"code": "timeout", "message": "script still running",
                          "stage": "exec"})
        self.assertIs(error.response, response)

    def test_from_response_without_error_field(self):
        error = BloxError.from_response({"id": 2, "ok": False})
        self.assertEqual(error.code, "internal")
        self.assertIsNone(error.stage)

    def test_str_without_message(self):
        error = BloxError("not_connected")
        self.assertEqual(str(error), "not_connected")
        self.assertEqual(error.to_dict(), {"code": "not_connected", "message": ""})


class StreamTest(unittest.TestCase):
    def _pair(self):
        client, server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        return client, server

    def test_send_writes_one_frame(self):
        client, server = self._pair()
        stream = Stream(client, "pair")
        stream.send({"id": 1, "cmd": "ping", "note": "привет"})
        header = read_exact(server.recv, 4)
        length = struct.unpack("<I", header)[0]
        body = read_exact(server.recv, length)
        self.assertEqual(json.loads(body.decode("utf-8")),
                         {"id": 1, "cmd": "ping", "note": "привет"})

    def test_recv_reads_frames(self):
        client, server = self._pair()
        stream = Stream(client, "pair")
        server.sendall(encode_frame({"id": 3, "ok": True, "pong": True}))
        self.assertEqual(stream.recv(), {"id": 3, "ok": True, "pong": True})

    def test_recv_rejects_oversized_header(self):
        client, server = self._pair()
        stream = Stream(client, "pair")
        server.sendall(struct.pack("<I", FRAME_MAX + 1))
        with self.assertRaises(FrameTooLarge):
            stream.recv()

    def test_recv_rejects_zero_length(self):
        client, server = self._pair()
        stream = Stream(client, "pair")
        server.sendall(struct.pack("<I", 0))
        with self.assertRaises(ProtocolError):
            stream.recv()

    def test_recv_truncated_body(self):
        client, server = self._pair()
        stream = Stream(client, "pair")
        server.sendall(struct.pack("<I", 32) + b"{\"id\":1}")
        server.close()
        with self.assertRaises(TruncatedFrame):
            stream.recv()

    def test_send_on_closed_socket_is_io_error(self):
        client, server = self._pair()
        stream = Stream(client, "pair")
        client.close()
        with self.assertRaises(BloxError) as ctx:
            stream.send({"id": 1})
        self.assertEqual(ctx.exception.code, "io_error")

    def test_send_loops_on_partial_writes(self):
        class Partial:
            def __init__(self):
                self.data = bytearray()
                self.calls = 0

            def write(self, payload):
                self.calls += 1
                chunk = payload[:3]
                self.data.extend(chunk)
                return len(chunk)

            def read(self, size):
                return b""

        raw = Partial()
        message = {"id": 1, "cmd": "ping", "note": "привет"}
        Stream(raw, "partial").send(message)
        self.assertEqual(bytes(raw.data), encode_frame(message))
        self.assertGreater(raw.calls, 1)

    def test_send_zero_write_is_io_error(self):
        class Stuck:
            def write(self, payload):
                return 0

            def read(self, size):
                return b""

        with self.assertRaises(BloxError) as ctx:
            Stream(Stuck(), "stuck").send({"id": 1})
        self.assertEqual(ctx.exception.code, "io_error")


if __name__ == "__main__":
    unittest.main()
