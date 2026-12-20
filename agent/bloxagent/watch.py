"""Ожидание и стриминг лога console поверх Client — без новых команд протокола.

Payload уже отдаёт кольцевой буфер (console, до 512 строк). SDK хранит отпечаток
последней выданной строки и на каждом опросе отдаёт только хвост после неё: tail() и
wait_for() не дублируют строки, даже если кольцо успело провернуться. Новых кадров в
пайп не добавляется — только console и пауза между опросами.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Pattern, Tuple

from .protocol import CONSOLE_LIMIT_MAX, BloxError

WAIT_TIMEOUT_DEFAULT_MS = 15000
RUN_TIMEOUT_DEFAULT_MS = 30000
POLL_INTERVAL_DEFAULT_MS = 100
TAIL_DEFAULT = 50

# Строки, по которым видно, что чанк упал, даже если pattern не задан.
ERROR_PATTERN = (r"(?i)(runtime error|luau_load failed|stack traceback|"
                 r"attempt to (?:index|call)|executor_not_ready|error:)")

Line = Dict[str, Any]


def _int(value: Any, name: str, minimum: int = 0,
         maximum: Optional[int] = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s должен быть целым, пришло %r" % (name, value))
    if value < minimum:
        raise ValueError("%s должен быть >= %d, пришло %d" % (name, minimum, value))
    if maximum is not None and value > maximum:
        raise ValueError("%s должен быть <= %d, пришло %d" % (name, maximum, value))
    return value


def compile_pattern(pattern: Any) -> Pattern[str]:
    """Строка или готовая регулярка -> Pattern. Кривая регулярка — bad_request."""
    if hasattr(pattern, "search") and hasattr(pattern, "pattern"):
        return pattern  # type: ignore[return-value]
    if not isinstance(pattern, str) or not pattern:
        raise BloxError("bad_request", "pattern должен быть непустой строкой",
                        stage="wait")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise BloxError("bad_request", "кривая регулярка %r: %s" % (pattern, exc),
                        stage="wait") from exc


def line_key(line: Line) -> Tuple[Any, Any, Any]:
    return (line.get("t"), line.get("level"), line.get("text"))


def line_text(line: Line) -> str:
    text = line.get("text")
    return "" if text is None else str(text)


class ConsoleCursor:
    """Позиция чтения кольцевого лога: отпечаток последней выданной строки.

    Абсолютного индекса payload не отдаёт, поэтому курсор хранит (t, level, text)
    последней строки и ищет её в свежем окне. Так tail() не повторяет строки ни
    после добавления новых, ни после проворота кольца; после clear() или потери
    строки отдаётся всё окно заново, а флаг dropped в read() это показывает.
    """

    def __init__(self) -> None:
        self.seen = 0
        self.last: Optional[Tuple[Any, Any, Any]] = None

    def reset(self) -> None:
        self.seen = 0
        self.last = None

    def sync(self, window: List[Line]) -> None:
        """Сдвинуть курсор на конец окна, ничего не выдавая."""
        if window:
            self.last = line_key(window[-1])

    def read(self, window: List[Line],
             limit: Optional[int] = None) -> Tuple[List[Line], bool]:
        """Новые строки с прошлого чтения; True во втором поле — часть потеряна."""
        if not window:
            return [], False
        pending: List[Line]
        dropped = False
        if self.last is None:
            pending = list(window)
        else:
            for index in range(len(window) - 1, -1, -1):
                if line_key(window[index]) == self.last:
                    pending = list(window[index + 1:])
                    break
            else:
                # Кольцо провернулось или лог чистили: старых строк уже нет.
                pending = list(window)
                dropped = True
        if limit is not None and len(pending) > limit:
            pending = pending[-limit:]
            dropped = True
        self.last = line_key(window[-1])
        self.seen += len(pending)
        return pending, dropped


def _find(lines: List[Line], regex: Pattern[str]) -> Tuple[Optional[Line], Optional[str]]:
    for line in lines:
        found = regex.search(line_text(line))
        if found:
            return line, found.group(0)
    return None, None


def _result(ok: bool, pattern: Optional[str], lines: List[Line],
            matched: Optional[Line], match: Optional[str], started: float,
            timeout_ms: int, reason: Optional[str]) -> Dict[str, Any]:
    return {
        "ok": ok,
        "pattern": pattern,
        "matched": matched,
        "match": match,
        "lines": lines,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "timeout_ms": timeout_ms,
        "reason": reason,
    }


def tail(client: Any, n: int = TAIL_DEFAULT,
         limit: int = CONSOLE_LIMIT_MAX) -> List[Line]:
    """Новые строки лога с прошлого чтения: не больше n, без дублей."""
    n = _int(n, "n", 1, CONSOLE_LIMIT_MAX)
    limit = _int(limit, "limit", 1, CONSOLE_LIMIT_MAX)
    window = client.console(limit)
    lines, _dropped = client.console_cursor.read(window, limit=n)
    return lines


def wait_for(client: Any, pattern: Any, timeout_ms: int = WAIT_TIMEOUT_DEFAULT_MS,
             since_index: int = 0, poll_interval_ms: int = POLL_INTERVAL_DEFAULT_MS,
             limit: int = CONSOLE_LIMIT_MAX) -> Dict[str, Any]:
    """Поллинг console до совпадения регулярки с текстом строки.

    since_index — с какой строки текущего окна начинать (0 — вся история, которая
    сейчас лежит в кольце). Дольше timeout_ms не ждём: на таймауте ok=False,
    reason="timeout", а в lines — всё, что успело прийти.
    """
    regex = compile_pattern(pattern)
    timeout_ms = _int(timeout_ms, "timeout_ms", 0, 120000)
    since_index = _int(since_index, "since_index", 0)
    poll_interval_ms = _int(poll_interval_ms, "poll_interval_ms", 1, 60000)
    limit = _int(limit, "limit", 1, CONSOLE_LIMIT_MAX)
    started = time.monotonic()
    deadline = started + timeout_ms / 1000.0
    lines: List[Line] = []
    window = client.console(limit)
    lines.extend(window[since_index:])
    matched, match = _find(lines, regex)
    client.console_cursor.sync(window)
    while matched is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(poll_interval_ms / 1000.0, remaining))
        window = client.console(limit)
        fresh, _dropped = client.console_cursor.read(window)
        if fresh:
            lines.extend(fresh)
            matched, match = _find(fresh, regex)
    if matched is not None:
        return _result(True, regex.pattern, lines, matched, match, started,
                       timeout_ms, None)
    return _result(False, regex.pattern, lines, None, None, started, timeout_ms,
                   "timeout")


def _collect_output(client: Any, response: Dict[str, Any],
                    limit: int) -> Tuple[List[Line], bool]:
    """Строки, появившиеся за exec: console + то, что вернул сам exec."""
    window = client.console(limit)
    lines, dropped = client.console_cursor.read(window)
    known = [line_text(line) for line in lines]
    for item in response.get("output") or []:
        text = str(item)
        if text in known:
            known.remove(text)
            continue
        lines.append({"t": None, "level": "print", "text": text})
    return lines, dropped


def exec_and_wait(client: Any, script: str, pattern: Any = None,
                  timeout_ms: int = RUN_TIMEOUT_DEFAULT_MS,
                  poll_interval_ms: int = POLL_INTERVAL_DEFAULT_MS,
                  exec_timeout_ms: Optional[int] = None,
                  limit: int = CONSOLE_LIMIT_MAX) -> Dict[str, Any]:
    """exec + ожидание строки лога в одном вызове.

    pattern=None: не ждём (собираем строки, появившиеся за exec) и ставим
    ok=False, если среди них видна ошибка. pattern задан: поллинг до совпадения
    или таймаута. Ошибка exec (executor_not_ready/busy/timeout) не виснет:
    возвращается сразу с reason="exec_error", текстом в error и кодом в code.
    """
    if not isinstance(script, str):
        raise ValueError("script должен быть строкой")
    timeout_ms = _int(timeout_ms, "timeout_ms", 1, 120000)
    poll_interval_ms = _int(poll_interval_ms, "poll_interval_ms", 1, 60000)
    limit = _int(limit, "limit", 1, CONSOLE_LIMIT_MAX)
    regex = compile_pattern(pattern) if pattern not in (None, "") else None
    error_regex = re.compile(ERROR_PATTERN)
    started = time.monotonic()
    deadline = started + timeout_ms / 1000.0
    # Всё, что лежало в логе до exec, к этому вызову не относится.
    client.console_cursor.sync(client.console(limit))
    exec_timeout = timeout_ms if exec_timeout_ms is None else exec_timeout_ms
    try:
        response = client.exec(script, timeout_ms=exec_timeout)
    except BloxError as exc:
        return {
            "ok": False,
            "pattern": regex.pattern if regex is not None else None,
            "lines": [],
            "matched": None,
            "match": None,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "timeout_ms": timeout_ms,
            "reason": "exec_error",
            "error": str(exc),
            "code": getattr(exc, "code", None),
            "exec": None,
            "dropped": False,
        }
    lines, dropped = _collect_output(client, response, limit)
    matched: Optional[Line] = None
    match: Optional[str] = None
    if regex is not None:
        matched, match = _find(lines, regex)
    while regex is not None and matched is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(poll_interval_ms / 1000.0, remaining))
        window = client.console(limit)
        fresh, more_dropped = client.console_cursor.read(window)
        if fresh:
            lines.extend(fresh)
            dropped = dropped or more_dropped
            matched, match = _find(fresh, regex)
    exec_payload = {
        "output": response.get("output") or [],
        "result": response.get("result"),
        "duration_ms": response.get("duration_ms"),
    }
    if regex is not None:
        ok = matched is not None
        reason = None if ok else "timeout"
    else:
        err_line, err_match = _find(lines, error_regex)
        ok = err_line is None
        reason = None if ok else "error"
        if err_line is not None:
            matched, match = err_line, err_match
    result = _result(ok, regex.pattern if regex is not None else None, lines,
                     matched, match, started, timeout_ms, reason)
    result.update({"error": None, "code": None, "exec": exec_payload,
                   "dropped": dropped})
    return result

