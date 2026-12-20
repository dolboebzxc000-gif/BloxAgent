"""Фрейминг, коды ошибок и транспортные примитивы протокола BloxAgent v1.

Контракт зафиксирован в docs/PROTOCOL.md: кадр — 4 байта little-endian uint32
(длина тела) плюс тело UTF-8 JSON, максимум 16 МиБ. Модуль платформенно-нейтрален:
пайп, сокеты и моки подключаются в client.py / injector.py / mock.py.
"""

from __future__ import annotations

import json
import struct
from typing import Any, Callable, Dict, Tuple

FRAME_MAX = 16 * 1024 * 1024
HEADER_SIZE = 4
PROTOCOL_VERSION = "1.0.0"
PROTOCOL_MAJOR = 1

EXEC_TIMEOUT_MIN_MS = 1
EXEC_TIMEOUT_MAX_MS = 120000
EXEC_TIMEOUT_DEFAULT_MS = 15000

CONSOLE_LIMIT_MIN = 1
CONSOLE_LIMIT_MAX = 512
CONSOLE_LIMIT_DEFAULT = 200

# Коды, которые отдаёт payload (PROTOCOL.md §3).
PAYLOAD_CODES = (
    "bad_request",
    "unknown_cmd",
    "executor_not_ready",
    "timeout",
    "internal",
    "not_found",
    "busy",
)

# Коды, которые отдаёт Python-сторона (транспорт, инжектор, аргументы).
CLIENT_CODES = (
    "connect_failed",
    "io_error",
    "unsupported_version",
    "not_connected",
    "injector_not_found",
    "injector_failed",
    "bad_request",
)


class ProtocolError(Exception):
    """Кадр или сообщение нарушает контракт PROTOCOL.md."""


class TruncatedFrame(ProtocolError):
    """Поток закрылся раньше, чем пришёл весь кадр."""


class FrameTooLarge(ProtocolError):
    """Заявленная длина тела больше FRAME_MAX."""


class BloxError(Exception):
    """Ошибка payload'а или транспорта: машинный код, текст и стадия.

    code   — bad_request / executor_not_ready / connect_failed / ...
    message — человекочитаемое описание после двоеточия.
    stage   — где случилось (exec, exec's payload-side stage, open_process, ...) либо None.
    response — исходный JSON-ответ, если ошибка пришла от payload'а.
    """

    def __init__(self, code: str, message: str = "", stage: str | None = None,
                 response: dict | None = None) -> None:
        self.code = str(code)
        self.message = str(message)
        self.stage = stage
        self.response = response
        text = self.code if not self.message else "%s: %s" % (self.code, self.message)
        if stage:
            text = "%s (stage=%s)" % (text, stage)
        super().__init__(text)

    @classmethod
    def from_response(cls, response: dict) -> "BloxError":
        raw = response.get("error")
        if not isinstance(raw, str) or not raw.strip():
            raw = "internal: payload ответил ok=false без поля error"
        code, message = split_error(raw)
        stage = response.get("stage")
        return cls(code, message, stage if isinstance(stage, str) and stage else None, response)

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.stage:
            data["stage"] = self.stage
        return data


def split_error(raw: str) -> Tuple[str, str]:
    """Разбирает "<код>: <описание>" из поля error."""
    text = raw.strip()
    if ":" in text:
        code, _, message = text.partition(":")
        return code.strip() or "internal", message.strip()
    return text or "internal", ""


def encode_frame(message: dict) -> bytes:
    """Сериализует сообщение в кадр: <uint32 LE длина><UTF-8 JSON>."""
    if not isinstance(message, dict):
        raise ProtocolError("сообщение должно быть JSON-объектом, получено %r" % type(message).__name__)
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if not body:
        raise ProtocolError("пустое тело кадра")
    if len(body) > FRAME_MAX:
        raise FrameTooLarge("тело %d байт больше лимита %d" % (len(body), FRAME_MAX))
    return struct.pack("<I", len(body)) + body


def decode_frame(body: bytes) -> dict:
    """Разбирает тело кадра в JSON-объект."""
    if not isinstance(body, (bytes, bytearray)):
        raise ProtocolError("тело кадра должно быть bytes")
    if not body:
        raise ProtocolError("пустое тело кадра")
    try:
        text = bytes(body).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("тело кадра не UTF-8: %s" % exc) from exc
    try:
        message = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError("тело кадра не JSON: %s" % exc) from exc
    if not isinstance(message, dict):
        raise ProtocolError("кадр должен содержать JSON-объект, а не %s" % type(message).__name__)
    return message


def read_exact(read: Callable[[int], bytes], size: int) -> bytes:
    """Читает ровно size байт через read(n); EOF — TruncatedFrame."""
    if size < 0:
        raise ProtocolError("отрицательный размер чтения: %d" % size)
    if size == 0:
        return b""
    chunks = []
    remaining = size
    while remaining > 0:
        try:
            chunk = read(remaining)
        except OSError as exc:
            raise BloxError("io_error", "чтение не удалось: %s" % exc, stage="io") from exc
        if not chunk:
            raise TruncatedFrame("поток закрыт после %d из %d байт" % (size - remaining, size))
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class Stream:
    """Поток кадров поверх сокета (recv/sendall) или файлового объекта (read/write).

    Один Stream = одно соединение с payload'ом. Потокобезопасность не гарантируется:
    протокол последовательный, клиент выставляет запросы по одному.
    """

    def __init__(self, rw: Any, description: str = "") -> None:
        self._rw = rw
        self.description = description or repr(rw)
        self._read = getattr(rw, "recv", None) or getattr(rw, "read", None)
        self._write = getattr(rw, "sendall", None) or getattr(rw, "write", None)
        if self._read is None or self._write is None:
            raise TypeError("нужен объект с recv/read и sendall/write, получено %r" % type(rw).__name__)
        self.closed = False

    def send(self, message: dict) -> None:
        frame = encode_frame(message)
        try:
            self._write_all(frame)
        except OSError as exc:
            raise BloxError("io_error", "отправка в %s не удалась: %s" % (self.description, exc),
                            stage="io") from exc

    def _write_all(self, frame: bytes) -> None:
        """Досылает кадр целиком: write() на пайпе может вернуть частичную запись.

        sendall() возвращает None и сам гарантирует полную отправку; у файлового
        объекта (пайп) write() возвращает число байт — остаток доcылается циклом.
        """
        sent = 0
        total = len(frame)
        while sent < total:
            written = self._write(frame[sent:])
            if written is None:
                return
            if not isinstance(written, int) or written <= 0:
                raise OSError("write() вернул %r после %d из %d байт"
                              % (written, sent, total))
            sent += written

    def recv(self) -> dict:
        header = read_exact(self._read, HEADER_SIZE)
        length = struct.unpack("<I", header)[0]
        if length > FRAME_MAX:
            raise FrameTooLarge("сервер заявил тело %d байт (лимит %d)" % (length, FRAME_MAX))
        if length == 0:
            raise ProtocolError("сервер прислал кадр нулевой длины")
        body = read_exact(self._read, length)
        return decode_frame(body)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self._rw.close()
        except OSError:
            pass

    def __enter__(self) -> "Stream":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

